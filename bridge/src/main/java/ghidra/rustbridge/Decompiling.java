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
 * Decompiles many functions at once, and keeps what came out until the program changes. A few huge
 * functions can take the decompiler hours and all memory, so everything here has a limit.
 */
class Decompiling {

	/** What became of a function: its code, or why there is none after trying for some seconds. */
	record Result(Function function, String code, String error, boolean tooLarge, int seconds) {}

	private final Map<Address, Result> cache = new ConcurrentHashMap<>();
	private final AtomicLong cachedCharacters = new AtomicLong();
	private Program cacheProgram;
	private long cacheModification;

	/**
	 * Decompiles on every core. Functions that were not reached in time are missing from the
	 * result. Asking again goes on with those.
	 * @param program the program
	 * @param functions the functions to decompile
	 * @param seconds how long one function may take
	 * @param total how many seconds all of them may take together
	 * @param monitor shows progress and stops the work
	 * @return what came out, by entry point
	 * @throws Exception if the work was stopped or the decompiler does not start
	 */
	Map<Address, Result> all(Program program, Collection<Function> functions, int seconds,
			int total, TaskMonitor monitor) throws Exception {
		if (cacheProgram != program || cacheModification != program.getModificationNumber() ||
			cachedCharacters.get() > Runtime.getRuntime().maxMemory() / 8) {
			cache.clear();
			cachedCharacters.set(0);
			cacheProgram = program;
			cacheModification = program.getModificationNumber();
		}
		Map<Function, Long> missing = new HashMap<>();
		for (Function function : functions) {
			Result known = cache.get(function.getEntryPoint());
			if (known == null || (known.tooLarge() && known.seconds() < seconds)) {
				missing.put(function, function.getBody().getNumAddresses());
			}
		}
		if (!missing.isEmpty()) {
			// With the largest first, no core is left alone with one at the end.
			Queue<Function> queue = new ConcurrentLinkedQueue<>(missing.keySet()
					.stream()
					.sorted(Comparator.comparing(missing::get, Comparator.reverseOrder()))
					.toList());
			monitor.initialize(functions.size(), "Decompiling");
			monitor.setProgress(functions.size() - missing.size());
			int threads = Math.clamp(Runtime.getRuntime().availableProcessors() - 1, 1, missing.size());
			try (Limits limits = new Limits(monitor, total);
					ExecutorService pool = Executors.newFixedThreadPool(threads)) {
				List<Future<?>> workers = new ArrayList<>();
				for (int i = 0; i < threads; i++) {
					workers.add(pool.submit(() -> {
						work(program, queue, seconds, limits, monitor);
						return null;
					}));
				}
				for (Future<?> worker : workers) {
					worker.get();
				}
			}
			catch (ExecutionException e) {
				throw e.getCause() instanceof Exception cause ? cause : e;
			}
			monitor.checkCancelled();
		}
		Map<Address, Result> found = new HashMap<>();
		for (Function function : functions) {
			Result result = cache.get(function.getEntryPoint());
			if (result != null) {
				found.put(function.getEntryPoint(), result);
			}
		}
		return found;
	}

	private void work(Program program, Queue<Function> queue, int seconds, Limits limits,
			TaskMonitor monitor) throws BridgeException {
		DecompInterface decompiler = open(program, false);
		try {
			Function function;
			while (!limits.isCancelled() && (function = queue.poll()) != null) {
				long start = System.nanoTime();
				DecompileResults results = decompiler.decompileFunction(function, seconds, limits);
				DecompiledFunction code = results.getDecompiledFunction();
				if (code != null) {
					remember(new Result(function, code.getC(), null, false, seconds));
				}
				else if (!limits.isCancelled()) {
					String error = results.isTimedOut() ? tooSlow(function, seconds)
							: String.valueOf(results.getErrorMessage()).strip();
					remember(new Result(function, null, error, results.isTimedOut(), seconds));
				}
				else {
					// Without this, the next try would run out of memory on the same functions.
					if (limits.ranOutOfMemory() && System.nanoTime() - start > 5_000_000_000L) {
						remember(new Result(function, null, tooBig(function), true, seconds));
					}
					return;
				}
				monitor.incrementProgress(1);
			}
		}
		finally {
			decompiler.dispose();
		}
	}

	private void remember(Result result) {
		cache.put(result.function().getEntryPoint(), result);
		cachedCharacters.addAndGet(result.code() == null ? 0 : result.code().length());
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

		private void look() {
			long now = available();
			// If other programs use the memory, stopping would not help.
			if (now < LOW && memory - now > GIGABYTE) {
				outOfMemory = true;
				cancel();
			}
			if (System.nanoTime() - start > allowed) {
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
