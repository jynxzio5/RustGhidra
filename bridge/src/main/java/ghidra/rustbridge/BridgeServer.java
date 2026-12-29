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

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

import com.google.gson.*;

import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/**
 * Reads requests, runs each on the lane it belongs to, and writes responses and events.
 * <p>
 * Request: <code>{"id":1,"method":"program.open","params":{...}}</code><br>
 * Response: <code>{"id":1,"result":...}</code> or
 * <code>{"id":1,"error":{"kind":"...","message":"..."}}</code><br>
 * Event: <code>{"event":"progress","data":{...}}</code><br>
 * Fields that are null, including <code>result</code>, are left out.
 */
class BridgeServer {

	/** Lanes keep quick queries responsive while an import, analysis or decompile is running. */
	enum Lane {
		QUERY, JOB, DECOMPILE
	}

	interface Handler {
		JsonElement handle(JsonObject params, TaskMonitor monitor) throws Exception;
	}

	record Route(Lane lane, Handler handler) {}

	private static final long PROGRESS_INTERVAL_MS = 100;
	/** After these, nobody waits for a function of the program that was open. */
	private static final Set<String> ENDS_DECOMPILING =
		Set.of("program.open", "program.close", "project.open", "project.create", "project.close");

	private final BufferedReader in;
	private final PrintStream out;
	private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();
	private final Map<Lane, ExecutorService> lanes = Map.of(
		Lane.QUERY, lane("Bridge-Query"),
		Lane.JOB, lane("Bridge-Job"),
		Lane.DECOMPILE, lane("Bridge-Decompile"));
	private final AtomicLong latestDecompile = new AtomicLong();
	private final Session session = new Session(this::sendEvent);
	private final Map<String, Route> routes = session.routes();
	private volatile JobMonitor currentJob;
	private volatile TaskMonitor currentDecompile;

	BridgeServer(InputStream in, PrintStream out) {
		this.in = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
		this.out = out;
	}

	private static ExecutorService lane(String name) {
		return Executors.newSingleThreadExecutor(r -> {
			Thread t = new Thread(r, name);
			t.setDaemon(true);
			return t;
		});
	}

	void run() throws IOException {
		sendEvent("ready", session.engineInfo());
		ScheduledExecutorService clock = Executors.newSingleThreadScheduledExecutor(r -> {
			Thread t = new Thread(r, "Bridge-Progress");
			t.setDaemon(true);
			return t;
		});
		clock.scheduleWithFixedDelay(() -> {
			JobMonitor job = currentJob;
			if (job != null) {
				job.report();
			}
		}, PROGRESS_INTERVAL_MS, PROGRESS_INTERVAL_MS, TimeUnit.MILLISECONDS);
		String line;
		while ((line = in.readLine()) != null) {
			if (!line.isBlank()) {
				accept(line);
			}
		}
		// The front end is gone. Stop the running job and let go of the project lock.
		JobMonitor job = currentJob;
		if (job != null) {
			job.cancel();
		}
		Future<?> closed = lanes.get(Lane.JOB).submit(session::dispose);
		try {
			closed.get(20, TimeUnit.SECONDS);
		}
		catch (InterruptedException | ExecutionException | TimeoutException e) {
			Msg.error(this, "Project did not close cleanly", e);
		}
	}

	private void accept(String line) {
		JsonElement id = JsonNull.INSTANCE;
		try {
			JsonObject request = JsonParser.parseString(line).getAsJsonObject();
			id = request.get("id");
			String method = request.get("method").getAsString();
			JsonObject params =
				request.has("params") ? request.getAsJsonObject("params") : new JsonObject();

			if (method.equals("job.cancel")) {
				JobMonitor job = currentJob;
				if (job != null) {
					job.cancel();
				}
				sendResult(id, new JsonPrimitive(job != null));
				return;
			}
			if (method.equals("decompile.cancel")) {
				sendResult(id, new JsonPrimitive(replaceDecompile() != null));
				return;
			}
			if (ENDS_DECOMPILING.contains(method)) {
				replaceDecompile();
			}

			Route route = routes.get(method);
			if (route == null) {
				sendError(id, "unknown_method", "Unknown method: " + method);
				return;
			}
			submit(id, method, params, route);
		}
		catch (RuntimeException e) {
			sendError(id, "bad_request", "Malformed request: " + e.getMessage());
		}
	}

	private void submit(JsonElement id, String method, JsonObject params, Route route) {
		boolean isDecompile = method.equals("decompile");
		if (isDecompile) {
			replaceDecompile();
		}
		long ticket = latestDecompile.get();
		lanes.get(route.lane()).submit(() -> {
			TaskMonitor monitor = TaskMonitor.DUMMY;
			JobMonitor job = null;
			if (route.lane() == Lane.JOB) {
				job = new JobMonitor(method);
				currentJob = job;
				monitor = job;
			}
			if (isDecompile) {
				monitor = new TaskMonitorAdapter(true);
				currentDecompile = monitor;
				// Someone clicking through functions only wants the last one.
				if (ticket != latestDecompile.get()) {
					sendError(id, "superseded", "A newer decompile request replaced this one");
					return;
				}
			}
			try {
				JsonElement result = route.handler().handle(params, monitor);
				if (job != null) {
					job.end();
				}
				sendResult(id, result);
			}
			catch (BridgeException e) {
				sendError(id, e.getKind(), e.getMessage());
			}
			catch (CancelledException e) {
				sendError(id, isDecompile ? "superseded" : "cancelled", "Cancelled");
			}
			catch (Throwable t) {
				Msg.error(this, "Request failed: " + method, t);
				String message = t.getMessage();
				sendError(id, "failed", message == null ? t.getClass().getSimpleName() : message);
			}
			finally {
				if (job != null) {
					job.end();
					currentJob = null;
				}
				if (isDecompile) {
					currentDecompile = null;
				}
			}
		});
	}

	/** Stops the function that is being decompiled, and drops the ones that wait for their turn. */
	private TaskMonitor replaceDecompile() {
		latestDecompile.incrementAndGet();
		TaskMonitor running = currentDecompile;
		if (running != null) {
			running.cancel();
		}
		return running;
	}

	private void sendResult(JsonElement id, JsonElement result) {
		JsonObject message = new JsonObject();
		message.add("id", id);
		message.add("result", result == null ? JsonNull.INSTANCE : result);
		send(message);
	}

	private void sendError(JsonElement id, String kind, String text) {
		JsonObject error = new JsonObject();
		error.addProperty("kind", kind);
		error.addProperty("message", text);
		JsonObject message = new JsonObject();
		message.add("id", id);
		message.add("error", error);
		send(message);
	}

	void sendEvent(String name, JsonElement data) {
		JsonObject message = new JsonObject();
		message.addProperty("event", name);
		message.add("data", data);
		send(message);
	}

	private void send(JsonObject message) {
		String line = gson.toJson(message);
		synchronized (out) {
			out.print(line);
			out.print('\n');
			out.flush();
		}
	}

	/** Tells the front end how far a job is. Ghidra's adapter forgets everything it is told. */
	private class JobMonitor extends TaskMonitorAdapter {
		private final String method;
		private String message;
		private long progress;
		private long maximum;
		private boolean changed;
		private boolean ended;

		JobMonitor(String method) {
			super(true);
			this.method = method;
		}

		@Override
		public synchronized void setMessage(String text) {
			changed |= !Objects.equals(message, text);
			message = text;
		}

		@Override
		public synchronized String getMessage() {
			return message;
		}

		@Override
		public synchronized void initialize(long max) {
			maximum = max;
			progress = 0;
			changed = true;
		}

		@Override
		public synchronized void setMaximum(long max) {
			maximum = max;
			changed = true;
		}

		@Override
		public synchronized long getMaximum() {
			return maximum;
		}

		@Override
		public synchronized void setProgress(long value) {
			progress = value;
			changed = true;
		}

		@Override
		public synchronized void incrementProgress(long amount) {
			setProgress(progress + amount);
		}

		@Override
		public synchronized long getProgress() {
			return progress;
		}

		/** Nothing is said about a job after its answer. */
		synchronized void end() {
			ended = true;
		}

		synchronized void report() {
			if (!changed || ended) {
				return;
			}
			changed = false;
			JsonObject data = new JsonObject();
			data.addProperty("job", method);
			data.addProperty("message", message);
			data.addProperty("progress", progress);
			data.addProperty("maximum", maximum);
			sendEvent("progress", data);
		}
	}
}
