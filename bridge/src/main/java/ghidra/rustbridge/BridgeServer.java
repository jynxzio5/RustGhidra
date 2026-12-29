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
import java.util.Map;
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
		long ticket = isDecompile ? latestDecompile.incrementAndGet() : 0;
		lanes.get(route.lane()).submit(() -> {
			// Someone clicking through functions only wants the last one.
			if (isDecompile && ticket != latestDecompile.get()) {
				sendError(id, "superseded", "A newer decompile request replaced this one");
				return;
			}
			TaskMonitor monitor = TaskMonitor.DUMMY;
			if (route.lane() == Lane.JOB) {
				JobMonitor job = new JobMonitor(method);
				currentJob = job;
				monitor = job;
			}
			try {
				sendResult(id, route.handler().handle(params, monitor));
			}
			catch (BridgeException e) {
				sendError(id, e.getKind(), e.getMessage());
			}
			catch (CancelledException e) {
				sendError(id, "cancelled", "Cancelled");
			}
			catch (Throwable t) {
				Msg.error(this, "Request failed: " + method, t);
				String message = t.getMessage();
				sendError(id, "failed", message == null ? t.getClass().getSimpleName() : message);
			}
			finally {
				if (route.lane() == Lane.JOB) {
					currentJob = null;
				}
			}
		});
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

	/** Forwards task progress as events, at most ten a second. */
	private class JobMonitor extends TaskMonitorAdapter {
		private final String method;
		private long lastSent;

		JobMonitor(String method) {
			super(true);
			this.method = method;
		}

		@Override
		public void setMessage(String message) {
			super.setMessage(message);
			report();
		}

		@Override
		public void setProgress(long value) {
			super.setProgress(value);
			report();
		}

		@Override
		public void incrementProgress(long amount) {
			super.incrementProgress(amount);
			report();
		}

		private void report() {
			long now = System.currentTimeMillis();
			synchronized (this) {
				if (now - lastSent < PROGRESS_INTERVAL_MS) {
					return;
				}
				lastSent = now;
			}
			JsonObject data = new JsonObject();
			data.addProperty("job", method);
			data.addProperty("message", getMessage());
			data.addProperty("progress", getProgress());
			data.addProperty("maximum", getMaximum());
			sendEvent("progress", data);
		}
	}
}
