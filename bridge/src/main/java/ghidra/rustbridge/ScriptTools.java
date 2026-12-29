package ghidra.rustbridge;

import static ghidra.rustbridge.Session.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.*;

import generic.jar.ResourceFile;
import ghidra.app.plugin.core.osgi.*;
import ghidra.app.script.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.rustbridge.BridgeServer.*;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Lists, saves and runs Ghidra scripts written in Java. */
final class ScriptTools {
	private static final int MOST_OUTPUT = 200_000;
	private static final Pattern CLASS = Pattern.compile("\\bpublic\\s+(?:final\\s+)?class\\s+(\\w+)");
	private static final Pattern ASKS = Pattern.compile("\\bask[A-Z]\\w*\\s*\\(");

	private static final Pattern QUESTION =
		Pattern.compile("^Error processing variable '(.*)' in headless mode");

	private final Session session;
	private final Map<String, Listed> listed = new ConcurrentHashMap<>();
	/** Holds the script that was sent as text, if there was one. */
	private Path sent;

	private record Listed(long modified, JsonObject row) {}

	ScriptTools(Session session) {
		this.session = session;
	}

	Map<String, Route> routes() {
		Map<String, Route> r = new HashMap<>();
		r.put("scripts", new Route(Lane.QUERY, (p, m) -> list()));
		r.put("script.source", new Route(Lane.QUERY, (p, m) -> source(p)));
		r.put("script.save", new Route(Lane.JOB, (p, m) -> save(p)));
		r.put("script.run", new Route(Lane.JOB, this::run));
		return r;
	}

	//==============================================================================================
	// Script files
	//==============================================================================================

	private static ResourceFile ownFolder() {
		return GhidraScriptUtil.getUserScriptDirectory();
	}

	private static List<ResourceFile> files() {
		List<ResourceFile> files = new ArrayList<>();
		Set<ResourceFile> folders = new LinkedHashSet<>(List.of(ownFolder()));
		folders.addAll(GhidraScriptUtil.getSystemScriptDirectories());
		for (ResourceFile folder : folders) {
			ResourceFile[] inside = folder.listFiles();
			for (ResourceFile file : inside == null ? new ResourceFile[0] : inside) {
				if (file.isFile() && file.getName().endsWith(".java")) {
					files.add(file);
				}
			}
		}
		return files;
	}

	private JsonElement list() {
		JsonArray rows = new JsonArray();
		for (ResourceFile file : files()) {
			Listed known = listed.get(file.getAbsolutePath());
			if (known == null || known.modified() != file.lastModified()) {
				known = new Listed(file.lastModified(), row(file));
				listed.put(file.getAbsolutePath(), known);
			}
			rows.add(known.row());
		}
		JsonObject o = new JsonObject();
		o.add("rows", rows);
		o.addProperty("truncated", false);
		return o;
	}

	private static JsonObject row(ResourceFile file) {
		JsonObject o = new JsonObject();
		o.addProperty("path", file.getAbsolutePath());
		o.addProperty("name", file.getName().replaceFirst("\\.java$", ""));
		o.addProperty("own", file.getParentFile().equals(ownFolder()));
		String category = "";
		String description = "";
		boolean asks = false;
		try {
			ScriptInfo info = GhidraScriptUtil.newScriptInfo(file);
			category = String.join(" / ", info.getCategory());
			description = info.getDescription().replaceAll("<[^<>]*>", " ").replaceAll("\\s+", " ");
			asks = ASKS.matcher(read(file)).find();
		}
		catch (Exception e) {
			Msg.warn(ScriptTools.class, "Could not read " + file, e);
		}
		o.addProperty("category", category);
		o.addProperty("description", description.trim());
		o.addProperty("asks", asks);
		return o;
	}

	private static String read(ResourceFile file) throws IOException {
		try (InputStream in = file.getInputStream()) {
			return new String(in.readAllBytes(), StandardCharsets.UTF_8);
		}
	}

	/** Finds a script by its path or its name. */
	private static ResourceFile find(String script) throws BridgeException {
		String name = script.trim().replaceFirst("\\.java$", "") + ".java";
		for (ResourceFile file : files()) {
			if (file.getAbsolutePath().equals(script) || file.getName().equals(name)) {
				return file;
			}
		}
		throw new BridgeException("not_found", "There is no script called " + script);
	}

	private JsonElement source(JsonObject p) throws Exception {
		ResourceFile file = find(string(p, "script"));
		JsonObject o = row(file);
		o.addProperty("source", read(file));
		return o;
	}

	private static String className(String source) throws BridgeException {
		Matcher matcher = CLASS.matcher(source);
		if (!matcher.find()) {
			throw new BridgeException("rejected",
				"A script needs a line such as \"public class MyScript extends GhidraScript {\"");
		}
		return matcher.group(1);
	}

	/** Saves a script in the user's own folder. "script" is the path of the one being edited. */
	private JsonElement save(JsonObject p) throws Exception {
		String source = string(p, "source");
		String name = className(source);
		Path folder = Files.createDirectories(Path.of(ownFolder().getAbsolutePath()));
		Path file = folder.resolve(name + ".java");
		Path edited = has(p, "script") ? Path.of(string(p, "script")) : null;
		if (Files.exists(file) && (edited == null || !Files.isSameFile(file, edited))) {
			throw new BridgeException("rejected",
				"You already have a script called " + name + ". Give the class another name");
		}
		Files.writeString(file, source);
		session.send("scripts.changed", new JsonObject());
		JsonObject o = new JsonObject();
		o.addProperty("path", new ResourceFile(file.toFile()).getAbsolutePath());
		o.addProperty("message", "Saved " + file);
		return o;
	}

	//==============================================================================================
	// Running
	//==============================================================================================

	/**
	 * Runs a "script", or the "source" of one, with "arguments". What a script changed stays only if
	 * it finishes.
	 */
	JsonObject run(JsonObject p, TaskMonitor monitor) throws Exception {
		Program program = session.requireEditable();
		ResourceFile file =
			has(p, "source") ? keep(string(p, "source")) : find(string(p, "script"));
		String name = file.getName().replaceFirst("\\.java$", "");
		List<String> arguments = new ArrayList<>();
		if (has(p, "arguments")) {
			p.getAsJsonArray("arguments").forEach(a -> arguments.add(a.getAsString()));
		}
		Output output = new Output();
		String problem = null;
		try (PrintWriter writer = new PrintWriter(output, true)) {
			monitor.setMessage("Compiling " + name);
			noticeOwnFolder();
			GhidraScript script = null;
			try {
				script = GhidraScriptUtil.getProvider(file).getScriptInstance(file, writer);
			}
			catch (GhidraScriptLoadException e) {
				problem = output.isEmpty() ? e.getMessage() : name + " does not compile";
			}
			if (script != null) {
				monitor.setMessage("Running " + name);
				script.setScriptArgs(arguments.toArray(String[]::new));
				Address cursor = has(p, "address") ? address(program, string(p, "address"))
						: start(program);
				GhidraState state = new GhidraState(null, session.project(), program,
					cursor == null ? null : new ProgramLocation(program, cursor), null, null);
				int transaction = program.startTransaction(name);
				boolean finished = false;
				try {
					script.execute(state, new ScriptControls(writer, writer, monitor));
					finished = true;
				}
				catch (CancelledException e) {
					problem = name + " was stopped";
				}
				catch (Throwable t) {
					problem = monitor.isCancelled() ? name + " was stopped" : describe(t, file);
				}
				finally {
					program.endTransaction(transaction, finished);
				}
				session.changed(program);
			}
		}
		JsonObject o = new JsonObject();
		o.addProperty("name", name);
		o.addProperty("output", output.toString());
		o.addProperty("truncated", output.truncated);
		o.addProperty("problem", problem);
		return o;
	}

	/** Many scripts count on a cursor. */
	private static Address start(Program program) {
		AddressIterator entries = program.getSymbolTable().getExternalEntryPointIterator();
		return entries.hasNext() ? entries.next() : program.getMinAddress();
	}

	/** Ghidra only looks for the user's folder when it starts. It may have been made since. */
	private static void noticeOwnFolder() {
		BundleHost host = GhidraScriptUtil.getBundleHost();
		ResourceFile folder = ownFolder();
		if (folder.isDirectory() &&
			!(host.getExistingGhidraBundle(folder) instanceof GhidraSourceBundle)) {
			host.remove(folder);
			host.add(folder, true, false);
		}
	}

	private static String describe(Throwable t, ResourceFile file) {
		Matcher question = QUESTION.matcher(String.valueOf(t.getMessage()));
		if (question.find()) {
			return "The script asks for \"" + question.group(1) +
				"\". Give the answer as an argument";
		}
		StringBuilder text = new StringBuilder(t.getClass().getSimpleName());
		if (t.getMessage() != null) {
			text.append(": ").append(t.getMessage());
		}
		for (Throwable cause = t; cause != null; cause = cause.getCause()) {
			for (StackTraceElement frame : cause.getStackTrace()) {
				if (file.getName().equals(frame.getFileName())) {
					return text + " (line " + frame.getLineNumber() + ")";
				}
			}
		}
		return text.toString();
	}

	/** Puts a script that was sent as text where it can be compiled. */
	private ResourceFile keep(String source) throws Exception {
		String name = className(source);
		if (sent == null) {
			sent = Files.createTempDirectory("rustghidra-script");
			GhidraScriptUtil.getBundleHost().add(new ResourceFile(sent.toFile()), true, false);
		}
		// Only the newest, so that mistakes in an earlier one are not reported again.
		try (DirectoryStream<Path> old = Files.newDirectoryStream(sent)) {
			for (Path file : old) {
				Files.delete(file);
			}
		}
		Path file = sent.resolve(name + ".java");
		Files.writeString(file, source);
		return new ResourceFile(file.toFile());
	}

	void dispose() {
		if (sent == null) {
			return;
		}
		ResourceFile folder = new ResourceFile(sent.toFile());
		if (GhidraScriptUtil.getBundleHost()
				.getExistingGhidraBundle(folder) instanceof GhidraSourceBundle bundle) {
			bundle.clean();
		}
		try (DirectoryStream<Path> files = Files.newDirectoryStream(sent)) {
			for (Path file : files) {
				Files.delete(file);
			}
			Files.delete(sent);
		}
		catch (IOException e) {
			Msg.warn(this, "Could not remove " + sent, e);
		}
	}

	/** Keeps the beginning of what a script prints, and shows it while the script runs. */
	private class Output extends Writer {
		private final StringBuilder text = new StringBuilder();
		private final StringBuilder unsent = new StringBuilder();
		private long lastSent;
		private boolean truncated;

		@Override
		public void write(char[] buffer, int offset, int length) {
			String more = new String(buffer, offset, length).replace("\r", "");
			int room = Math.min(more.length(), MOST_OUTPUT - text.length());
			truncated |= room < more.length();
			text.append(more, 0, room);
			unsent.append(more, 0, room);
		}

		@Override
		public void flush() {
			long now = System.currentTimeMillis();
			if (now - lastSent >= 100) {
				send(now);
			}
		}

		@Override
		public void close() {
			send(0);
		}

		private void send(long now) {
			if (!unsent.isEmpty()) {
				JsonObject data = new JsonObject();
				data.addProperty("text", unsent.toString());
				session.send("script.output", data);
				unsent.setLength(0);
				lastSent = now;
			}
		}

		boolean isEmpty() {
			return text.isEmpty();
		}

		@Override
		public String toString() {
			return text.toString();
		}
	}
}
