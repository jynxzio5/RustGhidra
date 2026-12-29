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
import java.util.function.BooleanSupplier;

import com.sun.management.OperatingSystemMXBean;

import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.*;

/**
 * Decompiles many functions at once, and keeps what came out until the program changes. A request
 * only waits for so long. Functions that take longer are finished in the background, for the next
 * one. Some can still use up all memory, so everything here has a limit.
 */
class Decompiling {

	/** The longest a function may take, unless a request wants to wait longer than that. */
	static final int MOST_SECONDS = 600;

	/** What became of a function: its code, or why there is none after trying for some seconds. */
	record Result(Function function, String code, String error, boolean tooLarge, int seconds) {}

	/** What is known about one state of the program, and the work on it. */
	private static class State {
		private final Program program;
		private final long modification;
		private final Map<Address, Result> results = new ConcurrentHashMap<>();
		private final Set<Address> unfinished = ConcurrentHashMap.newKeySet();
		private final AtomicLong characters = new AtomicLong();
		private final TaskMonitor work = new TaskMonitorAdapter(true);
		private final ExecutorService pool = Executors.newCachedThreadPool(r -> {
			Thread t = new Thread(r, "Bridge-Decompiling");
			t.setDaemon(true);
			return t;
		});

		State(Program program) {
			this.program = program;
			this.modification = program.getModificationNumber();
		}

		boolean isCurrent(Program now) {
			return program == now && modification == now.getModificationNumber();
		}

		boolean hasRoom() {
			return characters.get() < Runtime.getRuntime().maxMemory() / 8;
		}

		void remember(Result result) {
			results.put(result.function().getEntryPoint(), result);
			characters.addAndGet(result.code() == null ? 0 : result.code().length());
		}

		void stop() {
			work.cancel();
			pool.shutdown();
		}
	}

	/** One call of {@link #all}. Its workers finish what they have begun after it is over. */
	private static class Request {
		private final State state;
		private final Queue<Function> queue;
		private final TaskMonitor monitor;
		private final int limit;
		private int workers;
		private boolean over;
		private Exception failure;

		Request(State state, Queue<Function> queue, TaskMonitor monitor, int limit, int workers) {
			this.state = state;
			this.queue = queue;
			this.monitor = monitor;
			this.limit = limit;
			this.workers = workers;
		}

		synchronized Function next() {
			Function function = over || state.work.isCancelled() ? null : queue.poll();
			if (function != null) {
				state.unfinished.add(function.getEntryPoint());
			}
			return function;
		}

		synchronized void finished(Function function) {
			state.unfinished.remove(function.getEntryPoint());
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

	private State state;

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
		if (state != null && !(state.isCurrent(program) && state.hasRoom())) {
			stop();
		}
		if (state == null) {
			state = new State(program);
		}
		State now = state;
		int limit = Math.max(seconds, MOST_SECONDS);
		Set<Address> waiting = new HashSet<>();
		Map<Function, Long> missing = new HashMap<>();
		for (Function function : functions) {
			Address entry = function.getEntryPoint();
			// Looked at in this order, because it moves from one to the other when it is finished.
			boolean unfinished = now.unfinished.contains(entry);
			Result known = now.results.get(entry);
			if (known != null && !(again && known.tooLarge() && known.seconds() < limit)) {
				continue;
			}
			waiting.add(entry);
			if (!unfinished) {
				now.results.remove(entry);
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
			now.pool.execute(() -> work(now, request));
		}

		synchronized (request) {
			try {
				while (request.failure == null && !monitor.isCancelled()) {
					waiting.removeIf(now.results::containsKey);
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
			stop();
			monitor.checkCancelled();
			throw request.failure;
		}
		Map<Address, Result> found = new HashMap<>();
		for (Function function : functions) {
			Result result = now.results.get(function.getEntryPoint());
			if (result != null) {
				found.put(function.getEntryPoint(), result);
			}
		}
		return found;
	}

	/** {@return whether a function is being decompiled in the background} */
	boolean isWorkingOn(Function function) {
		return state != null && state.unfinished.contains(function.getEntryPoint());
	}

	/** Ends all work and waits for that, so that the program can be closed. */
	void stop() {
		State old = state;
		state = null;
		if (old == null) {
			return;
		}
		old.stop();
		try {
			old.pool.awaitTermination(5, TimeUnit.SECONDS);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}

	private static void work(State state, Request request) {
		Exception failure = null;
		DecompInterface decompiler = null;
		try {
			decompiler = open(state.program, false);
			Function function;
			while ((function = request.next()) != null) {
				try {
					decompile(state, decompiler, function, request.limit);
				}
				finally {
					request.finished(function);
				}
			}
		}
		catch (Exception e) {
			failure = state.work.isCancelled() ? null : e;
		}
		finally {
			if (decompiler != null) {
				decompiler.dispose();
			}
			request.workerEnds(failure);
		}
	}

	private static void decompile(State state, DecompInterface decompiler, Function function,
			int seconds) {
		long start = System.nanoTime();
		// What comes out after a change would be a mixture, and nobody would get to see it.
		try (Limits limits = new Limits(state.work, seconds,
			() -> !state.isCurrent(state.program))) {
			DecompileResults results =
				decompiler.decompileFunction(function, seconds + 5, limits);
			DecompiledFunction code = results.getDecompiledFunction();
			if (code != null) {
				state.remember(new Result(function, code.getC(), null, false, seconds));
			}
			else if (limits.ranOutOfMemory()) {
				// The small ones that are stopped with a large one get another try.
				if (System.nanoTime() - start > 5_000_000_000L) {
					state.remember(new Result(function, null, tooBig(function), true, 0));
				}
			}
			else if (limits.tookTooLong() || results.isTimedOut()) {
				state.remember(
					new Result(function, null, tooSlow(function, seconds), true, seconds));
			}
			else if (!limits.isCancelled()) {
				String error = String.valueOf(results.getErrorMessage()).strip();
				state.remember(new Result(function, null, error, false, seconds));
			}
		}
	}

	static DecompInterface open(Program program, boolean syntaxTree) throws BridgeException {
		DecompInterface decompiler = new DecompInterface();
		decompiler.setOptions(new DecompileOptions());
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
		try (Limits limits = new Limits(monitor, seconds, () -> false)) {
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
		private final BooleanSupplier isUseless;
		private volatile boolean outOfMemory;
		private volatile boolean outOfTime;

		Limits(TaskMonitor parent, int seconds, BooleanSupplier isUseless) {
			super(true);
			this.parent = parent;
			this.isUseless = isUseless;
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
			if (isUseless.getAsBoolean()) {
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
