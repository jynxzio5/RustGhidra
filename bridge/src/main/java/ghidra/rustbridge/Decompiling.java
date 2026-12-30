/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.rustbridge;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

import com.sun.management.OperatingSystemMXBean;

import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.*;

/**
 * Decompiles many functions at once, and keeps what came out for as long as it is right. A request
 * only waits for so long. Functions that take longer are finished in the background, for the next
 * one. Some can still use up all memory, so everything here has a limit.
 */
class Decompiling {

	/** The longest a function may take, unless a request wants to wait longer than that. */
	static final int MOST_SECONDS = 600;
	/** How often to start over with a function while the program is being changed. */
	private static final int MOST_ATTEMPTS = 4;
	private static final long DOUBTFUL = -1;

	/** What became of a function: its code, or why there is none after trying for some seconds. */
	record Result(String code, String error, boolean tooLarge, int seconds) {}

	/**
	 * A result, and what it depends on.
	 * @param answers null if that is not certain
	 * @param rightAt the last state of the program that this is certainly right for
	 */
	private record Kept(Result result, Answers answers, long rightAt) {
		Kept at(long modification) {
			return rightAt == modification ? this : new Kept(result, answers, modification);
		}

		long size() {
			return (result.code() == null ? 0 : result.code().length()) +
				(answers == null ? 0 : answers.size());
		}
	}

	/** The work on one program, and what came out of it. */
	private static class Work {
		private final Program program;
		private final Changes changes;
		private final Map<Address, Kept> results;
		private final AtomicLong size;
		private long lookedAt;
		private final Set<Address> unfinished = ConcurrentHashMap.newKeySet();
		private final TaskMonitor stopped = new TaskMonitorAdapter(true);
		private final ExecutorService pool = Executors.newCachedThreadPool(r -> {
			Thread t = new Thread(r, "Bridge-Decompiling");
			t.setDaemon(true);
			return t;
		});

		Work(Program program) {
			this.program = program;
			changes = new Changes(program);
			results = new ConcurrentHashMap<>();
			size = new AtomicLong();
			lookedAt = program.getModificationNumber();
		}

		/** Goes on where work that was stopped has ended. */
		Work(Work before) {
			program = before.program;
			changes = before.changes;
			results = before.results;
			size = before.size;
			lookedAt = before.lookedAt;
		}

		/**
		 * Finds out which results are still right without any doubt. The others stay, to be checked
		 * when someone needs them.
		 * @return the state of the program that results have to be right for
		 */
		long catchUp(TaskMonitor monitor) throws CancelledException {
			long before = lookedAt;
			if (before != program.getModificationNumber()) {
				Changes.Touched touched = new Changes.Touched();
				// Until nothing changes meanwhile. A result can come in at any time, and it has to
				// be compared with every change since then.
				do {
					monitor.checkCancelled();
					lookedAt = program.getModificationNumber();
					changes.take(touched);
				}
				while (lookedAt != program.getModificationNumber());
				results.replaceAll((entry, kept) -> kept
						.at(kept.rightAt() >= before && !touched.concerns(kept.answers()) ? lookedAt
								: DOUBTFUL));
			}
			if (size.get() > Runtime.getRuntime().maxMemory() / 8) {
				results.clear();
				size.set(0);
			}
			return lookedAt;
		}

		boolean isRight(Address entry, long modification) {
			Kept kept = results.get(entry);
			return kept != null && kept.rightAt() >= modification;
		}

		void keep(Address entry, Kept kept) {
			Kept before = kept == null ? results.remove(entry) : results.put(entry, kept);
			size.addAndGet((kept == null ? 0 : kept.size()) - (before == null ? 0 : before.size()));
		}

		void stop() {
			stopped.cancel();
			pool.shutdown();
			try {
				pool.awaitTermination(5, TimeUnit.SECONDS);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
		}
	}

	/** One call of {@link #all}. Its workers finish what they have begun after it is over. */
	private static class Request {
		private final Work work;
		private final Queue<Function> queue;
		private final TaskMonitor monitor;
		private final int limit;
		private int workers;
		private boolean over;
		private Exception failure;

		Request(Work work, Queue<Function> queue, TaskMonitor monitor, int limit, int workers) {
			this.work = work;
			this.queue = queue;
			this.monitor = monitor;
			this.limit = limit;
			this.workers = workers;
		}

		synchronized Function next() {
			Function function = over || work.stopped.isCancelled() ? null : queue.poll();
			if (function != null) {
				work.unfinished.add(function.getEntryPoint());
			}
			return function;
		}

		synchronized void finished(Function function) {
			work.unfinished.remove(function.getEntryPoint());
			if (!over) {
				monitor.incrementProgress(1);
			}
			notifyAll();
		}

		synchronized void workerEnds(Exception reason) {
			workers--;
			if (reason != null) {
				failure = reason;
			}
			notifyAll();
		}
	}

	private Work work;

	/**
	 * Decompiles on every core. Functions that were not finished in time are missing from the
	 * result. Asking again goes on with those.
	 * @param program the program
	 * @param functions the functions to decompile
	 * @param seconds how long to wait for them
	 * @param again whether to give another chance to functions that were too large
	 * @param monitor shows progress and stops the work
	 * @return what came out, by entry point
	 * @throws Exception if the work was stopped or the decompiler does not start
	 */
	Map<Address, Result> all(Program program, Collection<Function> functions, int seconds,
			boolean again, TaskMonitor monitor) throws Exception {
		long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
		if (work != null && work.program != program) {
			stop();
		}
		if (work == null) {
			work = new Work(program);
		}
		Work now = work;
		long modification = now.catchUp(monitor);
		int limit = Math.max(seconds, MOST_SECONDS);
		Set<Address> waiting = new HashSet<>();
		Map<Function, Long> missing = new HashMap<>();
		for (Function function : functions) {
			Address entry = function.getEntryPoint();
			// Looked at in this order, because it moves from one to the other when it is finished.
			boolean unfinished = now.unfinished.contains(entry);
			Kept known = now.results.get(entry);
			if (known != null && again && known.result().tooLarge() &&
				known.result().seconds() < limit) {
				now.keep(entry, null);
			}
			else if (now.isRight(entry, modification)) {
				continue;
			}
			waiting.add(entry);
			if (!unfinished) {
				missing.put(function, function.getBody().getNumAddresses());
			}
		}
		monitor.initialize(functions.size(), "Decompiling");
		monitor.setProgress(functions.size() - waiting.size());
		// With the largest first, no core is left alone with one at the end.
		Queue<Function> queue = new ArrayDeque<>(missing.keySet()
				.stream()
				.sorted(Comparator.comparing(missing::get, Comparator.reverseOrder()))
				.toList());
		int cores = Runtime.getRuntime().availableProcessors() - 1 - now.unfinished.size();
		int workers = Math.min(Math.max(cores, 1), missing.size());
		Request request = new Request(now, queue, monitor, limit, workers);
		for (int i = 0; i < workers; i++) {
			now.pool.execute(() -> work(request));
		}

		synchronized (request) {
			try {
				while (request.failure == null && !monitor.isCancelled()) {
					waiting.removeIf(entry -> now.isRight(entry, modification));
					long left = TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime());
					boolean ends = request.workers == 0 &&
						waiting.stream().noneMatch(now.unfinished::contains);
					if (waiting.isEmpty() || left <= 0 || ends) {
						break;
					}
					request.wait(Math.min(left, 100));
				}
			}
			finally {
				request.over = true;
			}
		}
		if (monitor.isCancelled() || request.failure != null) {
			now.stop();
			work = new Work(now);
			monitor.checkCancelled();
			throw request.failure;
		}
		Map<Address, Result> found = new HashMap<>();
		for (Function function : functions) {
			Kept kept = now.results.get(function.getEntryPoint());
			if (kept != null && kept.rightAt() >= modification) {
				found.put(function.getEntryPoint(), kept.result());
			}
		}
		return found;
	}

	/** {@return whether a function is being decompiled in the background} */
	boolean isWorkingOn(Function function) {
		return work != null && work.unfinished.contains(function.getEntryPoint());
	}

	/** Ends all work and waits for that, so that the program can be closed. */
	void stop() {
		Work old = work;
		work = null;
		if (old != null) {
			old.stop();
			old.changes.dispose();
		}
	}

	private static void work(Request request) {
		Exception failure = null;
		try (Worker worker = new Worker(request.work, request.limit)) {
			Function function;
			while ((function = request.next()) != null) {
				try {
					worker.finish(function);
				}
				finally {
					request.finished(function);
				}
			}
		}
		catch (Exception e) {
			failure = request.work.stopped.isCancelled() ? null : e;
		}
		finally {
			request.workerEnds(failure);
		}
	}

	/** What one thread works with. */
	private static class Worker implements AutoCloseable {
		private final Work work;
		private final int seconds;
		private final Questions questions;
		/** Only started when there is something to decompile. */
		private Decompiler decompiler;

		Worker(Work work, int seconds) throws IOException {
			this.work = work;
			this.seconds = seconds;
			questions = new Questions(work.program);
		}

		/** Sees to it that there is a result for a function that is right. */
		void finish(Function function) throws BridgeException {
			Address entry = function.getEntryPoint();
			Kept kept = work.results.get(entry);
			for (int i = 0; i < MOST_ATTEMPTS; i++) {
				long before = work.program.getModificationNumber();
				if (kept == null || kept.answers() == null ||
					!questions.areStillTrue(kept.answers(), function)) {
					kept = decompile(function);
				}
				if (kept == null) {
					break;
				}
				// After a change in the middle, it could be a mixture. So it has to be checked.
				if (work.program.getModificationNumber() == before) {
					work.keep(entry, kept.at(before));
					return;
				}
			}
			work.keep(entry, null);
		}

		private Kept decompile(Function function) throws BridgeException {
			if (work.stopped.isCancelled()) {
				return null;
			}
			if (decompiler == null) {
				decompiler = open(work.program, false, new DecompileOptions());
			}
			long start = System.nanoTime();
			Result result = null;
			try (Limits limits = new Limits(work.stopped, seconds)) {
				DecompileResults results =
					decompiler.decompileFunction(function, seconds + 5, limits);
				DecompiledFunction code = results.getDecompiledFunction();
				if (code != null) {
					result = new Result(code.getC(), null, false, seconds);
				}
				else if (limits.ranOutOfMemory()) {
					// The small ones that are stopped with a large one get another try.
					if (System.nanoTime() - start > 5_000_000_000L) {
						result = new Result(null, tooBig(function), true, 0);
					}
				}
				else if (limits.tookTooLong() || results.isTimedOut()) {
					result = new Result(null, tooSlow(function, seconds), true, seconds);
				}
				else if (!limits.isCancelled()) {
					String error = String.valueOf(results.getErrorMessage()).strip();
					result = new Result(null, error, false, seconds);
				}
			}
			return result == null ? null : new Kept(result, decompiler.answers(), DOUBTFUL);
		}

		@Override
		public void close() {
			if (decompiler != null) {
				decompiler.dispose();
			}
		}
	}

	static Decompiler open(Program program, boolean syntaxTree, DecompileOptions options)
			throws BridgeException {
		Decompiler decompiler = new Decompiler();
		decompiler.setOptions(options);
		decompiler.toggleCCode(true);
		decompiler.toggleSyntaxTree(syntaxTree);
		decompiler.setSimplificationStyle("decompile");
		if (!decompiler.openProgram(program)) {
			String message = decompiler.getLastMessage();
			decompiler.dispose();
			throw new BridgeException("decompiler", "Decompiler did not start: " + message);
		}
		return decompiler;
	}

	/**
	 * Decompiles one function.
	 * @param decompiler the decompiler
	 * @param function the function
	 * @param seconds how long it may take
	 * @param monitor stops the work
	 * @return results that have code
	 * @throws BridgeException if there is no code; of the kind "too_large" if more time could help
	 * @throws CancelledException if the work was stopped
	 */
	static DecompileResults one(DecompInterface decompiler, Function function, int seconds,
			TaskMonitor monitor) throws BridgeException, CancelledException {
		try (Limits limits = new Limits(monitor, seconds)) {
			// The limits come first, and they know more about the reason.
			DecompileResults results =
				decompiler.decompileFunction(function, seconds + 5, limits);
			if (results.getCCodeMarkup() != null || results.getHighFunction() != null) {
				return results;
			}
			monitor.checkCancelled();
			if (limits.ranOutOfMemory()) {
				throw new BridgeException("too_large", tooBig(function));
			}
			if (limits.isCancelled() || results.isTimedOut()) {
				throw new BridgeException("too_large", tooSlow(function, seconds));
			}
			throw new BridgeException("decompiler",
				String.valueOf(results.getErrorMessage()).strip());
		}
	}

	private static String tooSlow(Function function, int seconds) {
		return describe(function) + " The decompiler did not finish it in " +
			(seconds < 120 ? seconds + " seconds." : seconds / 60 + " minutes.");
	}

	private static String tooBig(Function function) {
		return describe(function) +
			" The decompiler was stopped because the computer was running out of memory.";
	}

	private static String describe(Function function) {
		int count = 0;
		for (@SuppressWarnings("unused") Instruction instruction : function.getProgram()
				.getListing()
				.getInstructions(function.getBody(), true)) {
			count++;
		}
		return String.format(Locale.ROOT, "%s has %,d instructions.", function.getName(true), count);
	}

	/** Stops work that takes too long, or that uses up the memory of the computer. */
	private static class Limits extends TaskMonitorAdapter implements AutoCloseable {
		private static final ScheduledExecutorService CLOCK =
			Executors.newSingleThreadScheduledExecutor(r -> {
				Thread t = new Thread(r, "Bridge-Limits");
				t.setDaemon(true);
				return t;
			});
		private static final OperatingSystemMXBean SYSTEM =
			(OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
		private static final Path LINUX = Path.of("/proc/meminfo");
		private static final long GIGABYTE = 1L << 30;
		private static final long LOW =
			Math.clamp(SYSTEM.getTotalMemorySize() / 16, GIGABYTE / 2, 2 * GIGABYTE);

		private final TaskMonitor parent;
		// The parent does not keep its listeners alive.
		private final CancelledListener follow = this::cancel;
		private final long start = System.nanoTime();
		private final long allowed;
		private final long memory = available();
		private final ScheduledFuture<?> watch;
		private volatile boolean outOfMemory;
		private volatile boolean outOfTime;

		Limits(TaskMonitor parent, int seconds) {
			super(true);
			this.parent = parent;
			allowed = TimeUnit.SECONDS.toNanos(seconds);
			parent.addCancelledListener(follow);
			if (parent.isCancelled()) {
				cancel();
			}
			watch = CLOCK.scheduleWithFixedDelay(this::look, 250, 250, TimeUnit.MILLISECONDS);
		}

		boolean ranOutOfMemory() {
			return outOfMemory;
		}

		boolean tookTooLong() {
			return outOfTime;
		}

		private void look() {
			long now = available();
			// If other programs use the memory, stopping would not help.
			if (now < LOW && memory - now > GIGABYTE) {
				outOfMemory = true;
				cancel();
			}
			if (System.nanoTime() - start > allowed) {
				outOfTime = true;
				cancel();
			}
		}

		private static long available() {
			if (Files.exists(LINUX)) {
				try (var lines = Files.lines(LINUX)) {
					// Free memory leaves out what Linux only uses until someone needs it.
					return lines.filter(line -> line.startsWith("MemAvailable:"))
							.mapToLong(line -> Long.parseLong(line.replaceAll("\\D", "")) * 1024)
							.findFirst()
							.orElseGet(SYSTEM::getFreeMemorySize);
				}
				catch (IOException | RuntimeException e) {
					return SYSTEM.getFreeMemorySize();
				}
			}
			return SYSTEM.getFreeMemorySize();
		}

		@Override
		public void close() {
			watch.cancel(false);
			parent.removeCancelledListener(follow);
		}
	}
}
