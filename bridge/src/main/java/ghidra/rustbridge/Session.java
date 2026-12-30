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
import java.util.*;
import java.util.function.BiConsumer;

import com.google.gson.*;

import db.DBChangeSet;

import ghidra.app.cmd.comments.SetCommentCmd;
import ghidra.app.cmd.function.SetFunctionNameCmd;
import ghidra.app.cmd.label.AddLabelCmd;
import ghidra.app.cmd.label.DeleteLabelCmd;
import ghidra.app.cmd.label.RenameLabelCmd;
import ghidra.app.decompiler.*;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.NamespaceUtils;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.*;
import ghidra.framework.Application;
import ghidra.framework.cmd.Command;
import ghidra.framework.cmd.CompoundCmd;
import ghidra.framework.model.*;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.Options;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.*;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.program.util.DefinedStringIterator;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.rustbridge.BridgeServer.*;
import ghidra.util.task.TaskMonitor;

/**
 * The open project and program, and every operation the front end can ask for.
 */
class Session {

	private static final int MAX_ROWS_PER_REQUEST = 2000;
	private static final int MAX_BYTES_PER_REQUEST = 1 << 16;
	private static final int MAX_BYTES_PER_ROW = 8;
	private static final int DEFAULT_LIMIT = 200_000;
	/** How many places to look at in one part of the overview, until something is there. */
	private static final int LOOKS = 4;

	/**
	 * How long the analysis looks for switches in one function. When it gives up, code is missing
	 * from the program without a word, so this has to be enough on a slow and busy computer. The
	 * largest function in a 240 MB program takes 13 seconds.
	 */
	private static final int SWITCH_SECONDS = 180;
	private static final String SWITCH_SECONDS_OPTION =
		"Decompiler Switch Analysis.Analysis Decompiler Timeout (sec)";

	/** The stock manager hides its constructor. */
	private static class BridgeProjectManager extends DefaultProjectManager {
	}

	/** How many functions stay ready to be shown again, and how large they may be together. */
	private static final int MOST_SHOWN = 32;
	private static final long MOST_SHOWN_INSTRUCTIONS = 100_000;

	private final BiConsumer<String, JsonElement> events;
	private final ScriptTools scripts = new ScriptTools(this);
	private final PatchTools patches = new PatchTools(this);
	private final AgentTools agents = new AgentTools(this, patches, scripts);
	private final ProjectManager projectManager = new BridgeProjectManager();

	private volatile Project project;
	private volatile Program program;
	/** Whether unsaved changes are meant to be kept when the front end goes away. */
	private volatile boolean saveOnExit;
	/** The state of the program that was put on disk last, while saveOnExit is set. */
	private volatile long keptModification;
	private volatile boolean analyzing;
	private volatile Style style = Style.GHIDRA;

	// Used only on the query lane.
	private volatile ListingIndex index;
	private volatile Program indexProgram;
	private long generation;

	// Used only on the decompile lane.
	private Decompiler decompiler;
	private Program decompilerProgram;
	private long decompilerModification;
	private Style decompilerStyle;
	private DecompileResults lastResults;
	/** How these are written, or null if they are written Ghidra's way. */
	private IdaCode lastCode;
	/** The numbers that variables have in this style, by function. */
	private final Map<Address, List<Integer>> variableNumbers = new HashMap<>();
	private long lastModification;
	/** The functions that were shown last, the newest at the end. */
	private final Map<Address, Shown> shown = new LinkedHashMap<>(16, 0.75f, true);
	private Questions questions;

	Session(BiConsumer<String, JsonElement> events) {
		this.events = events;
	}

	Map<String, Route> routes() {
		Map<String, Route> r = new HashMap<>();
		r.put("engine.info", query((p, m) -> engineInfo()));
		r.put("style.set", query((p, m) -> setStyle(p)));
		r.put("project.create", job((p, m) -> createProject(p)));
		r.put("project.open", job((p, m) -> openProject(p)));
		r.put("project.close", job(this::closeProject));
		r.put("project.files", query((p, m) -> projectFiles()));
		r.put("import.probe", job(this::probe));
		r.put("import.run", job(this::importFile));
		r.put("program.open", job(this::openProgram));
		r.put("program.close", job(this::closeProgram));
		r.put("program.save", job(this::saveProgram));
		r.put("program.info", query((p, m) -> programInfo()));
		r.put("analysis.options", query((p, m) -> analysisOptions()));
		r.put("analysis.run", job(this::analyze));
		r.put("listing.open", query((p, m) -> openListing()));
		r.put("listing.rows", query((p, m) -> listingRows(p)));
		r.put("listing.locate", query((p, m) -> locate(p)));
		r.put("listing.at", query((p, m) -> rowsAt(p)));
		r.put("goto", query((p, m) -> resolve(p)));
		r.put("function.at", query((p, m) -> functionAt(p)));
		r.put("place", query((p, m) -> place(p)));
		r.put("graph.function", query(this::graph));
		r.put("functions", query((p, m) -> functions(p)));
		r.put("symbols", query((p, m) -> symbols(p)));
		r.put("strings", query((p, m) -> strings(p)));
		r.put("segments", query((p, m) -> segments(p)));
		r.put("imports", query((p, m) -> imports(p)));
		r.put("exports", query((p, m) -> exports(p)));
		r.put("overview", query(this::overview));
		r.put("xrefs", query((p, m) -> xrefs(p)));
		r.put("bytes", query((p, m) -> bytes(p)));
		r.put("data.at", query((p, m) -> dataAt(p)));
		r.put("bytes.save", job(this::saveBytes));
		r.put("decompile", new Route(Lane.DECOMPILE, this::decompile));
		r.put("variable.update", new Route(Lane.DECOMPILE, (p, m) -> updateVariable(p)));
		r.put("variable.split", new Route(Lane.DECOMPILE, (p, m) -> splitVariable(p)));
		r.put("number.at", new Route(Lane.DECOMPILE,
			(p, m) -> Numbers.describe(requireProgram(), numberAt(requireProgram(), p))));
		r.put("number.name", new Route(Lane.DECOMPILE, (p, m) -> nameNumber(p)));
		r.put("rename.symbol", query((p, m) -> renameSymbol(p)));
		r.put("comment.set", query((p, m) -> setComment(p)));
		r.put("edit.undo", query((p, m) -> undoOrRedo(true)));
		r.put("edit.redo", query((p, m) -> undoOrRedo(false)));
		r.put("number.write", new Route(Lane.DECOMPILE, (p, m) -> writeNumber(p)));
		r.putAll(new EditTools(this).routes());
		r.putAll(new SearchTools(this).routes());
		r.putAll(new TypeTools(this).routes());
		r.putAll(patches.routes());
		r.putAll(scripts.routes());
		r.putAll(agents.routes());
		return r;
	}

	private static Route query(Handler handler) {
		return new Route(Lane.QUERY, handler);
	}

	private static Route job(Handler handler) {
		return new Route(Lane.JOB, handler);
	}

	JsonElement engineInfo() {
		JsonObject o = new JsonObject();
		o.addProperty("version", Application.getApplicationVersion());
		o.addProperty("java", System.getProperty("java.version"));
		o.addProperty("protocol", 1);
		return o;
	}

	/** Chooses how names, types and code are written from now on. The program does not change. */
	private JsonElement setStyle(JsonObject p) throws BridgeException {
		style = switch (string(p, "style")) {
			case "ghidra" -> Style.GHIDRA;
			case "ida" -> Style.IDA;
			default -> throw new BridgeException("bad_request", "There is no such style");
		};
		return JsonNull.INSTANCE;
	}

	Style style() {
		return style;
	}

	//==============================================================================================
	// Projects and program files
	//==============================================================================================

	private ProjectLocator locator(JsonObject p) throws BridgeException {
		File directory = new File(string(p, "directory"));
		if (!directory.isDirectory()) {
			throw new BridgeException("not_found", "No such folder: " + directory);
		}
		return new ProjectLocator(directory.getAbsolutePath(), string(p, "name"));
	}

	private JsonElement createProject(JsonObject p) throws Exception {
		requireNoProject();
		ProjectLocator locator = locator(p);
		if (locator.getMarkerFile().exists() || locator.getProjectDir().exists()) {
			throw new BridgeException("exists",
				"A project named \"" + locator.getName() + "\" already exists there");
		}
		project = projectManager.createProject(locator, null, false);
		return projectFiles();
	}

	private JsonElement openProject(JsonObject p) throws Exception {
		requireNoProject();
		ProjectLocator locator = locator(p);
		try {
			project = projectManager.openProject(locator, false, false);
		}
		catch (LockException e) {
			throw new BridgeException("in_use", "The project " + locator.getName() +
				" is in use. Close it in the other window or AI agent first.");
		}
		return projectFiles();
	}

	private void requireNoProject() throws BridgeException {
		if (project != null) {
			throw new BridgeException("project_open", "Close the current project first");
		}
	}

	private Project requireProject() throws BridgeException {
		Project current = project;
		if (current == null) {
			throw new BridgeException("no_project", "No project is open");
		}
		return current;
	}

	private JsonElement closeProject(JsonObject p, TaskMonitor monitor) throws Exception {
		closeProgram(p, monitor);
		if (project != null) {
			project.close();
			project = null;
		}
		return JsonNull.INSTANCE;
	}

	private JsonElement projectFiles() throws BridgeException {
		Project current = requireProject();
		JsonArray files = new JsonArray();
		collect(current.getProjectData().getRootFolder(), files);
		JsonObject o = new JsonObject();
		o.addProperty("name", current.getName());
		o.addProperty("directory", current.getProjectLocator().getLocation());
		o.add("files", files);
		return o;
	}

	private static void collect(DomainFolder folder, JsonArray files) {
		for (DomainFile file : folder.getFiles()) {
			JsonObject o = new JsonObject();
			o.addProperty("path", file.getPathname());
			o.addProperty("name", file.getName());
			o.addProperty("type", file.getContentType());
			o.addProperty("program", Program.class.isAssignableFrom(file.getDomainObjectClass()));
			o.addProperty("modified", file.getLastModifiedTime());
			files.add(o);
		}
		for (DomainFolder child : folder.getFolders()) {
			collect(child, files);
		}
	}

	private static File existingFile(JsonObject p) throws BridgeException {
		File file = new File(string(p, "file"));
		if (!file.isFile()) {
			throw new BridgeException("not_found", "No such file: " + file);
		}
		return file;
	}

	/** Lists the ways a file could be loaded, for the import dialog. */
	private JsonElement probe(JsonObject p, TaskMonitor monitor) throws Exception {
		File file = existingFile(p);
		JsonArray specs = new JsonArray();
		try (var provider = new ghidra.app.util.bin.FileByteProvider(file, null,
			java.nio.file.AccessMode.READ)) {
			LoaderMap loaders = LoaderService.getAllSupportedLoadSpecs(provider, monitor);
			for (Map.Entry<Loader, Collection<LoadSpec>> entry : loaders.entrySet()) {
				for (LoadSpec spec : entry.getValue()) {
					JsonObject o = new JsonObject();
					o.addProperty("loader", entry.getKey().getName());
					o.addProperty("loader_class", entry.getKey().getClass().getSimpleName());
					LanguageCompilerSpecPair pair = spec.getLanguageCompilerSpec();
					if (pair != null) {
						o.addProperty("language", pair.languageID.getIdAsString());
						o.addProperty("compiler", pair.compilerSpecID.getIdAsString());
					}
					o.addProperty("preferred", spec.isPreferred());
					specs.add(o);
				}
			}
		}
		return specs;
	}

	private JsonElement importFile(JsonObject p, TaskMonitor monitor) throws Exception {
		File file = existingFile(p);
		ProgramLoader.Builder builder = ProgramLoader.builder()
				.source(file)
				.project(requireProject())
				.projectFolderPath("/")
				.monitor(monitor);
		if (has(p, "loader_class")) {
			builder.loaders(string(p, "loader_class"));
		}
		if (has(p, "language")) {
			builder.language(string(p, "language"));
		}
		if (has(p, "compiler")) {
			builder.compiler(string(p, "compiler"));
		}
		if (!Libraries.needed(file)) {
			builder.addLoaderArg(Libraries.LOOKUP, "false");
		}
		try (LoadResults<Program> results = builder.load()) {
			results.save(monitor);
			JsonObject o = new JsonObject();
			o.addProperty("path", results.getPrimary().getSavedDomainFile().getPathname());
			o.addProperty("count", results.size());
			return o;
		}
	}

	private JsonElement openProgram(JsonObject p, TaskMonitor monitor) throws Exception {
		String path = string(p, "path");
		DomainFile file = requireProject().getProjectData().getFile(path);
		if (file == null) {
			throw new BridgeException("not_found", "No such file in the project: " + path);
		}
		if (!Program.class.isAssignableFrom(file.getDomainObjectClass())) {
			throw new BridgeException("not_a_program", path + " is not a program");
		}
		closeProgram(p, monitor);
		// Brings back edits from a session that was cut off. They count as unsaved changes.
		program = (Program) file.getDomainObject(this, true, file.canRecover(), monitor);
		return programInfo();
	}

	private JsonElement closeProgram(JsonObject p, TaskMonitor monitor) throws Exception {
		Program current = program;
		if (current == null) {
			return JsonNull.INSTANCE;
		}
		boolean goesBack = false;
		if (isUnsaved(current)) {
			// Never drop edits without being told to.
			if (!has(p, "save")) {
				throw new BridgeException("unsaved",
					current.getDomainFile().getName() + " has unsaved changes");
			}
			if (p.get("save").getAsBoolean()) {
				save(current, monitor);
			}
			goesBack = saveOnExit;
		}
		else {
			save(current, monitor);
		}
		agents.stop();
		program = null;
		saveOnExit = false;
		ListingIndex old = index;
		index = null;
		indexProgram = null;
		if (old != null) {
			old.dispose();
		}
		if (goesBack) {
			goBackToKept(current, monitor);
		}
		else {
			current.release(this);
		}
		return JsonNull.INSTANCE;
	}

	/** Saves the program. The undo history survives that only if the request says so. */
	JsonElement saveProgram(JsonObject p, TaskMonitor monitor) throws Exception {
		Program current = requireProgram();
		if (has(p, "keep_undo") && p.get("keep_undo").getAsBoolean()) {
			if (isUnsaved(current)) {
				keepChanges(monitor);
			}
		}
		else {
			save(current, monitor);
		}
		return editState(current);
	}

	private void save(Program current, TaskMonitor monitor) throws Exception {
		if (current.isChanged()) {
			current.getDomainFile().save(monitor);
		}
		saveOnExit = false;
	}

	/** {@return whether there are edits that would be lost if this process was killed} */
	private boolean isUnsaved(Program current) {
		return current.isChanged() &&
			!(saveOnExit && current.getModificationNumber() == keptModification);
	}

	/**
	 * Closes a program without the edits since {@link #keepChanges}. What was kept then is only in
	 * the recovery data so far, so this opens the program again with that and saves it.
	 */
	private void goBackToKept(Program current, TaskMonitor monitor) throws Exception {
		DomainFile file = current.getDomainFile();
		// Otherwise closing would delete the recovery data.
		((ProgramDB) current).getDBHandle().close(true);
		current.release(this);
		DomainObject kept = file.getDomainObject(this, true, true, monitor);
		try {
			if (kept.isChanged()) {
				kept.getDomainFile().save(monitor);
			}
		}
		finally {
			kept.release(this);
		}
	}

	/**
	 * Puts unsaved changes on disk without a save, which would clear the undo history. They come
	 * back if this process is killed, and are saved if it is only told to stop.
	 */
	void keepChanges(TaskMonitor monitor) throws Exception {
		Program current = requireProgram();
		long modification = current.getModificationNumber();
		if (takeSnapshot(current, monitor)) {
			keptModification = modification;
			saveOnExit = true;
		}
		else {
			save(current, monitor);
		}
	}

	/**
	 * DomainFile.takeRecoverySnapshot() does nothing without Ghidra's own windows, so this goes to
	 * the database. It refuses during a transaction. Program.lock() is no help here: it adds an
	 * undo step of its own.
	 */
	private static boolean takeSnapshot(Program program, TaskMonitor monitor) throws Exception {
		return program instanceof ProgramDB database && database.getDBHandle()
				.takeRecoverySnapshot((DBChangeSet) database.getChanges(), monitor);
	}

	void dispose() {
		scripts.dispose();
		agents.stop();
		Program current = program;
		program = null;
		if (current != null) {
			boolean unsaved = isUnsaved(current);
			if (unsaved) {
				ghidra.util.Msg.warn(this, "Front end left with unsaved changes; not saving them");
			}
			try {
				if (saveOnExit && unsaved) {
					goBackToKept(current, TaskMonitor.DUMMY);
				}
				else {
					if (saveOnExit && current.isChanged()) {
						current.getDomainFile().save(TaskMonitor.DUMMY);
					}
					current.release(this);
				}
			}
			catch (Exception e) {
				ghidra.util.Msg.error(this, "Could not save changes on exit", e);
			}
		}
		if (project != null) {
			project.close();
			project = null;
		}
	}

	//==============================================================================================
	// Program
	//==============================================================================================

	Program requireProgram() throws BridgeException {
		Program current = program;
		if (current == null) {
			throw new BridgeException("no_program", "No program is open");
		}
		return current;
	}

	JsonElement programInfo() throws BridgeException {
		Program current = requireProgram();
		JsonObject o = new JsonObject();
		o.addProperty("name", current.getName());
		o.addProperty("path", current.getDomainFile().getPathname());
		o.addProperty("format", current.getExecutableFormat());
		o.addProperty("executable_path", current.getExecutablePath());
		o.addProperty("sha256", current.getExecutableSHA256());
		o.addProperty("language", current.getLanguageID().getIdAsString());
		o.addProperty("compiler", current.getCompilerSpec().getCompilerSpecID().getIdAsString());
		o.addProperty("image_base", current.getImageBase().toString());
		o.addProperty("analyzed", GhidraProgramUtilities.isAnalyzed(current));
		int functions = current.getFunctionManager().getFunctionCount();
		FunctionIterator imported = current.getFunctionManager().getExternalFunctions();
		while (imported.hasNext()) {
			imported.next();
			functions--;
		}
		o.addProperty("functions", functions);
		o.addProperty("symbols", current.getSymbolTable().getNumSymbols());
		o.addProperty("entry", entryPoint(current));
		JsonArray blocks = new JsonArray();
		for (MemoryBlock block : current.getMemory().getBlocks()) {
			JsonObject b = new JsonObject();
			b.addProperty("name", block.getName());
			b.addProperty("start", block.getStart().toString());
			b.addProperty("end", block.getEnd().toString());
			b.addProperty("size", block.getSize());
			b.addProperty("read", block.isRead());
			b.addProperty("write", block.isWrite());
			b.addProperty("execute", block.isExecute());
			b.addProperty("initialized", block.isInitialized());
			blocks.add(b);
		}
		o.add("blocks", blocks);
		o.add("edit", editState(current));
		return o;
	}

	private static String entryPoint(Program program) {
		Address first = null;
		var entries = program.getSymbolTable().getExternalEntryPointIterator();
		while (entries.hasNext()) {
			Address entry = entries.next();
			Symbol symbol = program.getSymbolTable().getPrimarySymbol(entry);
			if (symbol != null && List.of("entry", "_start", "main").contains(symbol.getName())) {
				return entry.toString();
			}
			if (first == null) {
				first = entry;
			}
		}
		return first == null ? null : first.toString();
	}

	JsonObject editState(Program program) {
		JsonObject o = new JsonObject();
		o.addProperty("changed", isUnsaved(program));
		o.addProperty("can_undo", program.canUndo());
		o.addProperty("can_redo", program.canRedo());
		o.addProperty("undo_name", program.getUndoName());
		o.addProperty("redo_name", program.getRedoName());
		return o;
	}

	private JsonElement analysisOptions() throws BridgeException {
		Program current = requireProgram();
		if (!analyzing) {
			int transaction = current.startTransaction("Analysis Options");
			try {
				AutoAnalysisManager.getAnalysisManager(current).initializeOptions();
			}
			finally {
				current.endTransaction(transaction, true);
			}
		}
		Options options = current.getOptions(Program.ANALYSIS_PROPERTIES);
		JsonArray result = new JsonArray();
		List<String> names = new ArrayList<>(options.getOptionNames());
		Collections.sort(names);
		for (String name : names) {
			// Top-level switches turn analyzers on and off; dotted names are their settings.
			if (name.contains(".") || options.getType(name) != OptionType.BOOLEAN_TYPE) {
				continue;
			}
			JsonObject o = new JsonObject();
			o.addProperty("name", name);
			o.addProperty("enabled", options.getBoolean(name, false));
			o.addProperty("description", options.getDescription(name));
			result.add(o);
		}
		return result;
	}

	private JsonElement analyze(JsonObject p, TaskMonitor monitor) throws Exception {
		Program current = requireProgram();
		AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(current);
		analyzing = true;
		boolean cancelled;
		int transaction = current.startTransaction("Analysis");
		try {
			Options options = current.getOptions(Program.ANALYSIS_PROPERTIES);
			if (options.isDefaultValue(SWITCH_SECONDS_OPTION)) {
				options.setInt(SWITCH_SECONDS_OPTION, SWITCH_SECONDS);
			}
			manager.initializeOptions();
			if (has(p, "options")) {
				for (Map.Entry<String, JsonElement> e : p.getAsJsonObject("options").entrySet()) {
					options.setBoolean(e.getKey(), e.getValue().getAsBoolean());
				}
				manager.initializeOptions();
			}
			manager.reAnalyzeAll(null);
			manager.startAnalysis(monitor);
			cancelled = monitor.isCancelled();
			if (!cancelled) {
				GhidraProgramUtilities.markProgramAnalyzed(current);
			}
		}
		finally {
			current.endTransaction(transaction, true);
			analyzing = false;
		}
		changed(current);
		JsonObject o = new JsonObject();
		o.addProperty("cancelled", cancelled);
		o.addProperty("log", manager.getMessageLog().toString());
		return o;
	}

	void changed(Program current) {
		send("program.changed", editState(current));
	}

	void send(String event, JsonElement data) {
		events.accept(event, data);
	}

	Project project() {
		return project;
	}

	//==============================================================================================
	// Listing
	//==============================================================================================

	private JsonElement openListing() throws BridgeException {
		Program current = requireProgram();
		ListingIndex known = index;
		if (known != null && indexProgram == current && known.isDetailed() == style.isDetailed()) {
			known.update();
		}
		else {
			if (known != null && indexProgram == current) {
				known.dispose();
			}
			index = new ListingIndex(current, style.isDetailed());
			indexProgram = current;
		}
		generation++;
		JsonObject o = new JsonObject();
		o.addProperty("generation", generation);
		o.addProperty("total", index.size());
		return o;
	}

	private ListingIndex requireIndex() throws BridgeException {
		ListingIndex known = index;
		if (known == null || indexProgram != requireProgram()) {
			throw new BridgeException("stale", "The listing has to be reopened");
		}
		return known;
	}

	private JsonElement listingRows(JsonObject p) throws BridgeException {
		ListingIndex current = requireIndex();
		if (p.get("generation").getAsLong() != generation) {
			throw new BridgeException("stale", "The listing has changed");
		}
		int start = Math.max(0, p.get("start").getAsInt());
		int count = Math.min(MAX_ROWS_PER_REQUEST, p.get("count").getAsInt());
		int end = Math.min(current.size(), start + count);
		JsonArray rows = new JsonArray();
		for (int row = start; row < end; row++) {
			rows.add(renderRow(indexProgram, current, row, style));
		}
		JsonObject o = new JsonObject();
		o.addProperty("generation", generation);
		o.addProperty("start", start);
		o.add("rows", rows);
		return o;
	}

	private static JsonObject renderRow(Program program, ListingIndex index, int row,
			Style style) {
		Address address = index.address(row);
		Listing listing = program.getListing();
		JsonObject o = new JsonObject();
		o.addProperty("address", address.toString());
		o.addProperty("kind", index.kind(row).name().toLowerCase(Locale.ROOT));
		o.addProperty("length", index.length(row));
		switch (index.kind(row)) {
			case BLOCK -> {
				MemoryBlock block = program.getMemory().getBlock(address);
				o.addProperty("text", block == null ? "" : block.getName());
				o.addProperty("detail", block == null ? ""
						: block.getStart() + " - " + block.getEnd() + "  " +
							(block.isRead() ? "r" : "-") + (block.isWrite() ? "w" : "-") +
							(block.isExecute() ? "x" : "-"));
			}
			case FUNCTION -> {
				Function function = program.getFunctionManager().getFunctionAt(address);
				o.addProperty("text", function == null ? "" : style.name(function));
				o.addProperty("detail", function == null ? ""
						: style == Style.GHIDRA ? function.getPrototypeString(false, true)
								: style.signature(function));
				o.addProperty("xrefs", program.getReferenceManager().getReferenceCountTo(address));
			}
			case PRE_COMMENT -> o.addProperty("text", listing.getComment(CommentType.PRE, address));
			case LABEL -> {
				Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
				o.addProperty("text", symbol == null ? "" : style.name(symbol));
				o.addProperty("code", listing.getInstructionAt(address) != null);
				o.addProperty("xrefs", program.getReferenceManager().getReferenceCountTo(address));
			}
			case UNIT -> renderUnit(program, address, o, style);
			case SIGNATURE, END -> {
				Function function = program.getFunctionManager().getFunctionContaining(address);
				o.addProperty("text", function == null ? ""
						: index.kind(row) == ListingIndex.Kind.END ? style.name(function)
								: style.signature(function));
			}
			case VARIABLE -> {
				Function function = program.getFunctionManager().getFunctionAt(address);
				List<Variable> variables =
					function == null ? List.of() : ListingIndex.variables(function);
				int number = index.variable(row);
				if (number < variables.size()) {
					renderVariable(variables.get(number), o);
				}
			}
			case HEAD, BREAK, EMPTY -> {
				// The kind says it all.
			}
			case UNDEFINED -> {
				o.addProperty("bytes",
					hex(program, address, (int) Math.min(index.length(row),
						ListingIndex.UNDEFINED_BYTES_PER_ROW)));
				o.addProperty("comment", listing.getComment(CommentType.EOL, address));
			}
		}
		if (index.kind(row) != ListingIndex.Kind.BLOCK) {
			style.addTo(o, program, address);
		}
		return o;
	}

	static void renderVariable(Variable variable, JsonObject o) {
		o.addProperty("text", IdaAssembly.stackName(variable));
		o.addProperty("detail", IdaAssembly.place(variable));
	}

	static void renderUnit(Program program, Address address, JsonObject o, Style style) {
		CodeUnit unit = program.getListing().getCodeUnitAt(address);
		if (unit == null) {
			// Analysis can replace a unit between indexing and drawing.
			o.addProperty("mnemonic", "");
			return;
		}
		o.addProperty("bytes", hex(program, address, Math.min(unit.getLength(), MAX_BYTES_PER_ROW)));
		o.addProperty("comment", unit.getComment(CommentType.EOL));
		o.addProperty("patched",
			PatchTools.isPatched(program, unit.getMinAddress(), unit.getMaxAddress()));
		JsonArray operands = new JsonArray();
		if (unit instanceof Data data) {
			o.addProperty("code", false);
			o.addProperty("mnemonic", style.mnemonic(data));
			Reference reference = data.getPrimaryReference(0);
			operands.add(operand(program, style.value(data), reference));
		}
		else {
			o.addProperty("code", true);
			o.addProperty("mnemonic", style.mnemonic(unit));
			for (int i = 0; i < unit.getNumOperands(); i++) {
				operands.add(operand(program, style.operand((Instruction) unit, i),
					unit.getPrimaryReference(i)));
			}
		}
		o.add("operands", operands);
	}

	private static JsonObject operand(Program program, String text, Reference reference) {
		JsonObject o = new JsonObject();
		o.addProperty("text", text);
		if (reference != null) {
			Address target = reference.getToAddress();
			if (target.isMemoryAddress() && program.getMemory().contains(target)) {
				o.addProperty("target", target.toString());
			}
		}
		return o;
	}

	static String hex(Program program, Address address, int length) {
		byte[] buffer = new byte[length];
		int read;
		try {
			read = program.getMemory().getBytes(address, buffer);
		}
		catch (MemoryAccessException e) {
			return "";
		}
		return HexFormat.of().formatHex(buffer, 0, read);
	}

	/** Every row that belongs to one address, for dialogs that edit what is there. */
	private JsonElement rowsAt(JsonObject p) throws BridgeException {
		ListingIndex current = requireIndex();
		Address address = address(indexProgram, string(p, "address"));
		int start = current.locate(address);
		JsonArray rows = new JsonArray();
		for (int row = start; row >= 0 && row < current.size() &&
			current.address(row).equals(address); row++) {
			rows.add(renderRow(indexProgram, current, row, style));
		}
		JsonObject o = new JsonObject();
		o.addProperty("generation", generation);
		o.addProperty("start", Math.max(start, 0));
		o.add("rows", rows);
		return o;
	}

	private JsonElement locate(JsonObject p) throws BridgeException {
		return locateAddress(address(requireProgram(), string(p, "address")));
	}

	private JsonElement locateAddress(Address address) throws BridgeException {
		int row = requireIndex().locate(address);
		JsonObject o = new JsonObject();
		o.addProperty("address", address.toString());
		o.addProperty("row", row < 0 ? null : row);
		return o;
	}

	static Address address(Program program, String text) throws BridgeException {
		Address address = program.getAddressFactory().getAddress(text);
		if (address == null) {
			throw new BridgeException("bad_address", "Not an address: " + text);
		}
		return address;
	}

	/** Finds what someone typed in the Go To box: a symbol name first, then an address. */
	private JsonElement resolve(JsonObject p) throws BridgeException {
		Program current = requireProgram();
		String text = string(p, "text").trim();
		Address external = null;
		for (Symbol symbol : symbolsNamed(current, text)) {
			if (symbol.getAddress().isMemoryAddress()) {
				return locateAddress(symbol.getAddress());
			}
			if (symbol.isExternal() && external == null) {
				external = symbol.getAddress();
			}
		}
		Address address = external != null ? placeOf(current, external)
				: current.getAddressFactory().getAddress(text);
		if (address == null) {
			address = IdaNames.find(current, text);
		}
		if (address == null) {
			address = SymbolUtilities.parseDynamicName(current.getAddressFactory(), text);
		}
		if (address == null || !current.getMemory().contains(address)) {
			throw new BridgeException("not_found", "No symbol or address matches \"" + text + "\"");
		}
		return locateAddress(address);
	}

	/** Finds names with and without the namespace they are in. */
	static List<Symbol> symbolsNamed(Program program, String name) {
		List<Symbol> symbols = new ArrayList<>();
		program.getSymbolTable().getSymbols(name).forEach(symbols::add);
		if (symbols.isEmpty() && name.contains(Namespace.DELIMITER)) {
			symbols.addAll(NamespaceUtils.getSymbols(name, program, true));
		}
		if (symbols.isEmpty() && name.startsWith("thunk_")) {
			// Such names are made up for functions that only jump to the one in the name.
			Address target = SymbolUtilities.parseDynamicName(program.getAddressFactory(), name);
			Function function =
				target == null ? null : program.getFunctionManager().getFunctionAt(target);
			Address[] thunks = function == null ? null : function.getFunctionThunkAddresses(true);
			for (Address thunk : thunks == null ? new Address[0] : thunks) {
				symbols.add(program.getSymbolTable().getPrimarySymbol(thunk));
			}
		}
		return symbols;
	}

	/** Where the program itself has an import: the function that only jumps there, or its pointer. */
	private static Address placeOf(Program program, Address external) {
		Function function = program.getFunctionManager().getFunctionAt(external);
		Address[] thunks = function == null ? null : function.getFunctionThunkAddresses(false);
		if (thunks != null && thunks.length > 0) {
			return thunks[0];
		}
		for (Reference reference : program.getReferenceManager().getReferencesTo(external)) {
			if (reference.getFromAddress().isMemoryAddress()) {
				return reference.getFromAddress();
			}
		}
		return null;
	}

	//==============================================================================================
	// Tables
	//==============================================================================================

	/** Collects rows up to a limit and always says whether anything was left out. */
	private static class Rows {
		private final JsonArray rows = new JsonArray();
		private final int limit;
		private boolean truncated;

		Rows(JsonObject p) {
			limit = has(p, "limit") ? p.get("limit").getAsInt() : DEFAULT_LIMIT;
		}

		boolean add(JsonObject row) {
			if (rows.size() >= limit) {
				truncated = true;
				return false;
			}
			rows.add(row);
			return true;
		}

		JsonObject toJson() {
			JsonObject o = new JsonObject();
			o.add("rows", rows);
			o.addProperty("truncated", truncated);
			return o;
		}
	}

	/** Lets the front end tell whether a move stays inside the function it already shows. */
	private JsonElement graph(JsonObject p, TaskMonitor monitor) throws Exception {
		Program current = requireProgram();
		Function function = current.getFunctionManager()
				.getFunctionContaining(address(current, string(p, "address")));
		if (function == null) {
			throw new BridgeException("no_function", "The cursor is not in a function");
		}
		return FunctionGraph.of(current, function, style, monitor);
	}

	private JsonElement functionAt(JsonObject p) throws BridgeException {
		Program current = requireProgram();
		Address address = address(current, string(p, "address"));
		Function function = current.getFunctionManager().getFunctionContaining(address);
		if (function == null) {
			return JsonNull.INSTANCE;
		}
		JsonObject o = new JsonObject();
		o.addProperty("address", function.getEntryPoint().toString());
		o.addProperty("name", style.name(function));
		o.addProperty("size", function.getBody().getNumAddresses());
		return o;
	}

	/** Says where an address is: in which function, and in which part of the file. */
	private JsonElement place(JsonObject p) throws BridgeException {
		Program current = requireProgram();
		Address address = address(current, string(p, "address"));
		Function function = current.getFunctionManager().getFunctionContaining(address);
		String name;
		if (function == null) {
			Symbol symbol = current.getSymbolTable().getPrimarySymbol(address);
			name = symbol == null ? "" : style.name(symbol);
		}
		else {
			Address entry = function.getEntryPoint();
			long after = entry.hasSameAddressSpace(address) ? address.subtract(entry) : 0;
			name = style.name(function) + (after == 0 ? ""
					: (after < 0 ? "-" : "+") + Long.toHexString(Math.abs(after)).toUpperCase());
		}
		MemoryBlock block = current.getMemory().getBlock(address);
		long offset = PatchTools.fileOffset(current, address);
		JsonObject o = new JsonObject();
		o.addProperty("name", name);
		o.addProperty("segment", block == null ? "" : block.getName());
		o.addProperty("file_offset", offset < 0 ? null : offset);
		return o;
	}

	private JsonElement functions(JsonObject p) throws BridgeException {
		Rows rows = new Rows(p);
		Program current = requireProgram();
		Style style = this.style;
		for (Function function : current.getFunctionManager().getFunctions(true)) {
			JsonObject o = new JsonObject();
			o.addProperty("address", function.getEntryPoint().toString());
			o.addProperty("name", style.name(function));
			o.addProperty("signature", style.signature(function));
			MemoryBlock block = current.getMemory().getBlock(function.getEntryPoint());
			o.addProperty("segment", block == null ? "" : block.getName());
			o.addProperty("size", function.getBody().getNumAddresses());
			o.addProperty("thunk", function.isThunk());
			if (!rows.add(o)) {
				break;
			}
		}
		return rows.toJson();
	}

	private JsonElement symbols(JsonObject p) throws BridgeException {
		Program current = requireProgram();
		Rows rows = new Rows(p);
		SymbolIterator symbols = current.getSymbolTable().getAllSymbols(false);
		while (symbols.hasNext()) {
			Symbol symbol = symbols.next();
			SymbolType type = symbol.getSymbolType();
			if (type == SymbolType.PARAMETER || type == SymbolType.LOCAL_VAR) {
				continue;
			}
			JsonObject o = new JsonObject();
			o.addProperty("name", style.label(symbol));
			o.addProperty("namespace", symbol.getParentNamespace().getName(true));
			o.addProperty("address", symbol.getAddress().toString());
			o.addProperty("type", type.toString());
			o.addProperty("source", symbol.getSource().toString());
			o.addProperty("external", symbol.isExternal());
			o.addProperty("exported", symbol.isExternalEntryPoint());
			if (!rows.add(o)) {
				break;
			}
		}
		return rows.toJson();
	}

	private JsonElement strings(JsonObject p) throws BridgeException {
		Rows rows = new Rows(p);
		for (Data data : DefinedStringIterator.forProgram(requireProgram())) {
			StringDataInstance string = StringDataInstance.getStringDataInstance(data);
			JsonObject o = new JsonObject();
			o.addProperty("address", data.getMinAddress().toString());
			o.addProperty("value", string.getStringValue());
			o.addProperty("type", data.getDataType().getName());
			o.addProperty("length", data.getLength());
			if (!rows.add(o)) {
				break;
			}
		}
		return rows.toJson();
	}

	/** The parts of memory, with the first address after each. */
	private JsonElement segments(JsonObject p) throws BridgeException {
		Rows rows = new Rows(p);
		for (MemoryBlock block : requireProgram().getMemory().getBlocks()) {
			JsonObject o = new JsonObject();
			o.addProperty("name", block.getName());
			o.addProperty("start", block.getStart().toString());
			o.addProperty("end", block.getEnd().toString());
			o.addProperty("size", block.getSize());
			o.addProperty("access", (block.isRead() ? "R" : "-") + (block.isWrite() ? "W" : "-") +
				(block.isExecute() ? "X" : "-"));
			o.addProperty("class", block.isExecute() ? "CODE" : block.isInitialized() ? "DATA" : "BSS");
			o.addProperty("comment", block.getComment());
			if (!rows.add(o)) {
				break;
			}
		}
		return rows.toJson();
	}

	/** What the program takes from others, with the place that holds the address of each. */
	private JsonElement imports(JsonObject p) throws BridgeException {
		Program current = requireProgram();
		ExternalManager externals = current.getExternalManager();
		Rows rows = new Rows(p);
		for (Symbol symbol : current.getSymbolTable().getExternalSymbols()) {
			ExternalLocation location = externals.getExternalLocation(symbol);
			if (location == null) {
				continue;
			}
			Address place = IdaNames.pointerTo(current, symbol.getAddress());
			if (place == null) {
				place = placeOf(current, symbol.getAddress());
			}
			String original = location.getOriginalImportedName();
			int ordinal = SymbolUtilities.getOrdinalValue(original == null ? symbol.getName() : original);
			JsonObject o = new JsonObject();
			o.addProperty("address", (place == null ? symbol.getAddress() : place).toString());
			o.addProperty("name", symbol.getName());
			o.addProperty("library", location.getLibraryName());
			o.addProperty("ordinal", ordinal < 0 ? null : ordinal);
			if (!rows.add(o)) {
				break;
			}
		}
		return rows.toJson();
	}

	/** What others can take from the program. One place can have several names. */
	private JsonElement exports(JsonObject p) throws BridgeException {
		Program current = requireProgram();
		Rows rows = new Rows(p);
		for (Address address : current.getSymbolTable().getExternalEntryPointIterator()) {
			Integer ordinal = null;
			List<Symbol> names = new ArrayList<>();
			for (Symbol symbol : current.getSymbolTable().getSymbols(address)) {
				int number = SymbolUtilities.getOrdinalValue(symbol.getName());
				if (number >= 0) {
					ordinal = number;
				}
				else if (!symbol.isDynamic()) {
					names.add(symbol);
				}
			}
			if (names.isEmpty()) {
				names.add(current.getSymbolTable().getPrimarySymbol(address));
			}
			for (Symbol symbol : names) {
				JsonObject o = new JsonObject();
				o.addProperty("address", address.toString());
				o.addProperty("name", symbol == null ? address.toString() : style.name(symbol));
				o.addProperty("ordinal", ordinal);
				if (!rows.add(o)) {
					return rows.toJson();
				}
			}
		}
		return rows.toJson();
	}

	/**
	 * Says for places all over the program what is there, for a picture of the whole. A block that is
	 * a hundred times as large as another gets ten times as much of it, or else the code of a packed
	 * program could not be seen.
	 */
	private JsonElement overview(JsonObject p, TaskMonitor monitor) throws Exception {
		Program current = requireProgram();
		int count = Math.clamp(p.get("count").getAsLong(), 1, 4096);
		List<MemoryBlock> blocks = Arrays.stream(current.getMemory().getBlocks())
				.filter(block -> block.isLoaded() && block.isInitialized())
				.toList();
		double all = blocks.stream().mapToDouble(block -> Math.sqrt(block.getSize())).sum();
		JsonArray parts = new JsonArray();
		double before = 0;
		for (MemoryBlock block : blocks) {
			long length = block.getSize();
			double width = Math.sqrt(length) / all;
			// Every block gets a part of its own, however small it is.
			int share = (int) Math.min(length, Math.max(1, Math.round(count * width)));
			for (int i = 0; i < share; i++) {
				monitor.checkCancelled();
				long from = (long) ((double) length * i / share);
				long to = Math.max(from + 1, (long) ((double) length * (i + 1) / share));
				String kind = "unknown";
				for (int look = 0; look < LOOKS && kind.equals("unknown"); look++) {
					kind = kindOf(current, block.getStart().add(from + (to - from) * look / LOOKS));
				}
				if (kind.equals("unknown")) {
					kind = kindIn(current, new AddressSet(block.getStart().add(from),
						block.getStart().add(to - 1)));
				}
				JsonObject o = new JsonObject();
				o.addProperty("address", block.getStart().add(from).toString());
				o.addProperty("kind", kind);
				o.addProperty("start", before + width * i / share);
				parts.add(o);
			}
			before += width;
		}
		return parts;
	}

	/** Finds what is too small to be seen by looking here and there. */
	private static String kindIn(Program program, AddressSetView part) {
		if (program.getFunctionManager().getFunctions(part, true).hasNext()) {
			return "function";
		}
		if (program.getListing().getInstructions(part, true).hasNext()) {
			return "code";
		}
		DataIterator data = program.getListing().getDefinedData(part, true);
		return !data.hasNext() ? "unknown" : data.next().hasStringValue() ? "text" : "data";
	}

	private static String kindOf(Program program, Address address) {
		CodeUnit unit = program.getListing().getCodeUnitContaining(address);
		if (unit instanceof Instruction) {
			Function function = program.getFunctionManager().getFunctionContaining(address);
			return function == null ? "code" : isFromLibrary(function) ? "library" : "function";
		}
		if (!(unit instanceof Data data) || !data.isDefined()) {
			return "unknown";
		}
		return data.hasStringValue() ? "text" : isExternal(data) ? "external" : "data";
	}

	/** {@return whether this is known to come from a library that was linked into the program} */
	static boolean isFromLibrary(Function function) {
		return function.getProgram()
				.getBookmarkManager()
				.getBookmark(function.getEntryPoint(), BookmarkType.ANALYSIS,
					"Function ID Analyzer") != null;
	}

	private static boolean isExternal(Data data) {
		Reference reference = data.isPointer() ? data.getPrimaryReference(0) : null;
		return reference != null && reference.isExternalReference();
	}

	private JsonElement xrefs(JsonObject p) throws BridgeException {
		Program current = requireProgram();
		Address address = address(current, string(p, "address"));
		Rows rows = new Rows(p);
		for (Reference reference : current.getReferenceManager().getReferencesTo(address)) {
			Address from = reference.getFromAddress();
			Function function = current.getFunctionManager().getFunctionContaining(from);
			CodeUnit unit = current.getListing().getCodeUnitContaining(from);
			JsonObject o = new JsonObject();
			o.addProperty("from", from.toString());
			o.addProperty("type", reference.getReferenceType().getName());
			o.addProperty("function", function == null ? null : style.name(function));
			o.addProperty("text", unit == null ? null : style.line(unit));
			if (!rows.add(o)) {
				break;
			}
		}
		return rows.toJson();
	}

	/** Reads memory one byte at a time across gaps; unreadable bytes come back as null. */
	JsonElement bytes(JsonObject p) throws BridgeException {
		Program current = requireProgram();
		Address start = address(current, string(p, "address"));
		int length = Math.min(MAX_BYTES_PER_REQUEST, p.get("length").getAsInt());
		MemoryBlock block = current.getMemory().getBlock(start);
		if (block == null) {
			throw new BridgeException("not_found", "No memory at " + start);
		}
		length = (int) Math.min(length, block.getEnd().subtract(start) + 1);
		JsonObject o = new JsonObject();
		o.addProperty("address", start.toString());
		o.addProperty("length", length);
		o.addProperty("bytes", block.isInitialized() ? hex(current, start, length) : null);
		return o;
	}

	/** The whole data item at an address, such as a resource. */
	private JsonElement dataAt(JsonObject p) throws BridgeException {
		Program current = requireProgram();
		Data data = data(current, address(current, string(p, "address")));
		Symbol symbol = data.getPrimarySymbol();
		JsonObject o = new JsonObject();
		o.addProperty("address", data.getMinAddress().toString());
		o.addProperty("name",
			symbol == null ? data.getMinAddress().toString() : style.label(symbol));
		o.addProperty("length", data.getLength());
		return o;
	}

	private static Data data(Program program, Address address) throws BridgeException {
		Data data = program.getListing().getDefinedDataContaining(address);
		if (data == null) {
			throw new BridgeException("no_data", "There is no data item at " + address);
		}
		return data;
	}

	private JsonElement saveBytes(JsonObject p, TaskMonitor monitor) throws Exception {
		return saveBytes(address(requireProgram(), string(p, "address")), p, monitor);
	}

	/** Writes memory to a file: a number of bytes, or the whole data item if there is no length. */
	JsonElement saveBytes(Address start, JsonObject p, TaskMonitor monitor) throws Exception {
		Program current = requireProgram();
		long length;
		if (has(p, "length")) {
			length = p.get("length").getAsLong();
		}
		else {
			Data data = data(current, start);
			start = data.getMinAddress();
			length = data.getLength();
		}
		Memory memory = current.getMemory();
		boolean exists = length > 0;
		try {
			exists = exists && memory.getAllInitializedAddressSet()
					.contains(start, start.addNoWrap(length - 1));
		}
		catch (AddressOverflowException e) {
			exists = false;
		}
		if (!exists) {
			throw new BridgeException("rejected",
				"There are no " + length + " bytes to save at " + start);
		}
		File file = newFile(current, p);
		monitor.initialize(length, "Saving");
		boolean done = false;
		try (OutputStream out = new FileOutputStream(file)) {
			byte[] buffer = new byte[1 << 20];
			for (long at = 0; at < length; at += buffer.length) {
				monitor.checkCancelled();
				int count = (int) Math.min(buffer.length, length - at);
				memory.getBytes(start.add(at), buffer, 0, count);
				out.write(buffer, 0, count);
				monitor.incrementProgress(count);
			}
			done = true;
		}
		finally {
			if (!done) {
				file.delete();
			}
		}
		JsonObject o = new JsonObject();
		o.addProperty("file", file.toString());
		o.addProperty("address", start.toString());
		o.addProperty("length", length);
		return o;
	}

	/** {@return the file a request wants written, after checking that nothing gets lost} */
	static File newFile(Program program, JsonObject p) throws BridgeException, IOException {
		File file = new File(string(p, "file"));
		if (file.getCanonicalFile().equals(imported(program).getCanonicalFile())) {
			throw new BridgeException("rejected",
				"This is the file the program was imported from. Choose another name");
		}
		File folder = file.getAbsoluteFile().getParentFile();
		if (folder == null || !folder.isDirectory()) {
			throw new BridgeException("rejected", "There is no folder " + folder);
		}
		if (file.exists() && !(has(p, "replace") && p.get("replace").getAsBoolean())) {
			throw new BridgeException("exists", file + " exists already");
		}
		return file;
	}

	/** {@return where the program was imported from} */
	static File imported(Program program) {
		return new File(program.getExecutablePath().replaceFirst("^/(?=[A-Za-z]:)", ""));
	}

	//==============================================================================================
	// Decompiler
	//==============================================================================================

	/** A function that was shown, and what its code depends on. */
	private record Shown(DecompileResults results, Answers answers) {}

	/** Starts over for another program, and for code that is written in another way. */
	private void forgetOthers(Program current, Style wanted) {
		if (decompilerProgram != current || decompilerStyle != wanted) {
			if (decompiler != null) {
				decompiler.dispose();
			}
			decompiler = null;
			if (decompilerProgram != current) {
				variableNumbers.clear();
			}
			decompilerProgram = current;
			decompilerStyle = wanted;
			lastResults = null;
			lastCode = null;
			shown.clear();
			questions = null;
		}
	}

	private Decompiler decompilerFor(Program current) throws BridgeException {
		if (decompiler == null) {
			decompiler = Decompiling.open(current, true, decompilerStyle.options());
			decompilerModification = current.getModificationNumber();
		}
		else if (decompilerModification != current.getModificationNumber()) {
			// The native process does not notice database edits by itself.
			decompiler.flushCache();
			decompilerModification = current.getModificationNumber();
		}
		return decompiler;
	}

	/** {@return how long a request may take, if it says so} */
	static int seconds(JsonObject p, int otherwise) {
		return has(p, "seconds") ? Math.clamp(p.get("seconds").getAsLong(), 1, 3600) : otherwise;
	}

	private JsonElement decompile(JsonObject p, TaskMonitor monitor) throws Exception {
		Program current = requireProgram();
		Address address = address(current, string(p, "address"));
		Function function = current.getFunctionManager().getFunctionContaining(address);
		if (function == null) {
			throw new BridgeException("no_function", "No function at " + address);
		}
		Style style = this.style;
		forgetOthers(current, style);
		long modification = current.getModificationNumber();
		DecompileResults results = shownBefore(current, function);
		if (results == null) {
			try {
				results = Decompiling.one(decompilerFor(current), function,
					seconds(p, Decompiling.MOST_SECONDS), monitor);
			}
			catch (BridgeException e) {
				throw new BridgeException(e.getKind(), style.text(current, e.getMessage()));
			}
		}
		ClangTokenGroup markup = results.getCCodeMarkup();
		if (markup == null) {
			throw new BridgeException("decompiler", results.getErrorMessage());
		}
		if (!shown.containsKey(function.getEntryPoint())) {
			keepShown(function, results, decompiler.answers());
		}
		lastResults = results;
		lastCode = style.code(results, variableNumbers);
		lastModification = modification;

		JsonArray lines = new JsonArray();
		for (ClangLine line : DecompilerUtils.toLines(markup)) {
			JsonArray tokens = new JsonArray();
			for (ClangToken token : line.getAllTokens()) {
				tokens.add(renderToken(current, results.getHighFunction(), token));
			}
			String comment = lastCode == null ? null : lastCode.comment(lines.size());
			if (comment != null) {
				JsonObject o = new JsonObject();
				o.addProperty("text", comment);
				o.addProperty("color", "comment");
				tokens.add(o);
			}
			JsonObject l = new JsonObject();
			l.addProperty("indent", line.getIndentString().length());
			l.add("tokens", tokens);
			lines.add(l);
		}
		JsonObject o = new JsonObject();
		o.addProperty("address", function.getEntryPoint().toString());
		o.addProperty("name", style.name(function));
		o.addProperty("signature", style.signature(function));
		o.addProperty("warning", style.text(current, results.getErrorMessage()));
		o.add("lines", lines);
		return o;
	}

	/** {@return the results from when the function was shown before, if they are still right} */
	private DecompileResults shownBefore(Program current, Function function) throws IOException {
		Shown before = shown.get(function.getEntryPoint());
		if (before == null) {
			return null;
		}
		if (questions == null) {
			questions = new Questions(current);
		}
		if (before.results().getFunction().equals(function) &&
			questions.areStillTrue(before.answers(), function)) {
			return before.results();
		}
		shown.remove(function.getEntryPoint());
		return null;
	}

	private void keepShown(Function function, DecompileResults results, Answers answers) {
		if (answers == null) {
			return;
		}
		shown.put(function.getEntryPoint(), new Shown(results, answers));
		long instructions = 0;
		for (Shown one : shown.values()) {
			instructions += one.answers().instructions().length;
		}
		Iterator<Shown> oldest = shown.values().iterator();
		while (shown.size() > 1 &&
			(shown.size() > MOST_SHOWN || instructions > MOST_SHOWN_INSTRUCTIONS)) {
			instructions -= oldest.next().answers().instructions().length;
			oldest.remove();
		}
	}

	private JsonObject renderToken(Program program, HighFunction high, ClangToken token) {
		IdaCode code = lastCode;
		JsonObject o = new JsonObject();
		o.addProperty("text", code == null ? token.getText() : code.text(token));
		o.addProperty("color", colorName(token.getSyntaxType()));
		Address address = token.getMinAddress();
		if (address != null) {
			o.addProperty("address", address.toString());
		}
		if (token instanceof ClangFuncNameToken name) {
			Function target = DecompilerUtils.getFunction(program, name);
			if (target != null && target.getEntryPoint().isMemoryAddress()) {
				o.addProperty("target", target.getEntryPoint().toString());
			}
		}
		if (Numbers.of(token) != null) {
			o.addProperty("number", true);
			return o;
		}
		HighSymbol symbol = high == null ? null : token.getHighSymbol(high);
		if (symbol != null) {
			if (symbol.isGlobal()) {
				Address storage = symbol.getStorage().getMinAddress();
				if (storage != null && storage.isMemoryAddress()) {
					o.addProperty("target", storage.toString());
				}
			}
			else {
				o.addProperty("variable",
					code == null ? symbol.getName() : code.shown(symbol.getName()));
				if (Splitting.isPossible(token)) {
					o.addProperty("splits", true);
				}
				if (symbol.getDataType() != null) {
					o.addProperty("variable_type", decompilerStyle.exactType(symbol.getDataType()));
				}
			}
		}
		return o;
	}

	private static String colorName(int syntaxType) {
		return switch (syntaxType) {
			case ClangToken.KEYWORD_COLOR -> "keyword";
			case ClangToken.COMMENT_COLOR -> "comment";
			case ClangToken.TYPE_COLOR -> "type";
			case ClangToken.FUNCTION_COLOR -> "function";
			case ClangToken.VARIABLE_COLOR -> "variable";
			case ClangToken.CONST_COLOR -> "constant";
			case ClangToken.PARAMETER_COLOR -> "parameter";
			case ClangToken.GLOBAL_COLOR -> "global";
			case ClangToken.ERROR_COLOR -> "error";
			case ClangToken.SPECIAL_COLOR -> "special";
			default -> "default";
		};
	}

	//==============================================================================================
	// Edits
	//==============================================================================================

	Program requireEditable() throws BridgeException {
		Program current = requireProgram();
		if (analyzing) {
			throw new BridgeException("busy", "Wait for analysis to finish before editing");
		}
		return current;
	}

	private JsonElement apply(Program current, String name, Command<Program> command)
			throws BridgeException {
		boolean applied = false;
		int transaction = current.startTransaction(name);
		try {
			applied = command.applyTo(current);
		}
		finally {
			current.endTransaction(transaction, applied);
		}
		if (!applied) {
			throw new BridgeException("rejected", command.getStatusMsg());
		}
		changed(current);
		return editState(current);
	}

	private JsonElement renameSymbol(JsonObject p) throws BridgeException {
		Program current = requireEditable();
		Address address = address(current, string(p, "address"));
		String name = string(p, "name").trim();
		Command<Program> command = style == Style.IDA && IdaNames.isMadeFor(current, address, name)
				? unnameCommand(current, address)
				: renameCommand(current, address, name);
		return apply(current, command.getName(), command);
	}

	/** Renames the function or label at an address, or adds a label where there is none. */
	static Command<Program> renameCommand(Program program, Address address, String name) {
		if (program.getFunctionManager().getFunctionAt(address) != null) {
			return new SetFunctionNameCmd(address, name, SourceType.USER_DEFINED);
		}
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
		if (symbol == null || symbol.isDynamic()) {
			return new AddLabelCmd(address, name, SourceType.USER_DEFINED);
		}
		return new RenameLabelCmd(symbol, name, SourceType.USER_DEFINED);
	}

	/** Lets a place have the name again that it had before anyone gave it one. */
	private static Command<Program> unnameCommand(Program program, Address address) {
		if (program.getFunctionManager().getFunctionAt(address) != null) {
			return new SetFunctionNameCmd(address, SymbolUtilities.getDefaultFunctionName(address),
				SourceType.DEFAULT);
		}
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
		return symbol == null || symbol.isDynamic() ? new CompoundCmd<>("Rename")
				: new DeleteLabelCmd(address, symbol.getName(), symbol.getParentNamespace());
	}

	/**
	 * Changes the name or type of a variable, or both. Null keeps what is there.
	 * @param renamed the new names of variables since the function was decompiled. Gets this one too
	 * @return what else had to change, or null
	 */
	static String updateVariable(HighSymbol symbol, String name, DataType type,
			Map<HighSymbol, String> renamed) throws Exception {
		HighFunction high = symbol.getHighFunction();
		if (symbol.isParameter() && !hasStoredParameters(high)) {
			// The decompiler worked these parameters out; the database has to know them first.
			HighFunctionDBUtil.commitParamsToDatabase(high, type != null,
				HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT,
				high.getFunction().getSignatureSource());
		}
		String also = name == null ? null : freeName(symbol, name, renamed);
		HighFunctionDBUtil.updateDBVariable(symbol, name, type, SourceType.USER_DEFINED);
		if (name != null) {
			renamed.put(symbol, name);
		}
		return also;
	}

	/**
	 * A name can belong to a variable that is no longer in the code, for example after a patch. It
	 * gets another one then, so that nobody has to look for something that is not shown.
	 */
	static String freeName(HighSymbol symbol, String name,
			Map<HighSymbol, String> renamed) throws Exception {
		if (name.equals(renamed.getOrDefault(symbol, symbol.getName())) || symbol.isGlobal()) {
			return null;
		}
		HighFunction high = symbol.getHighFunction();
		Function function = high.getFunction();
		Set<String> taken = new HashSet<>();
		Iterator<HighSymbol> shown = high.getLocalSymbolMap().getSymbols();
		while (shown.hasNext()) {
			HighSymbol other = shown.next();
			taken.add(renamed.getOrDefault(other, other.getName()));
		}
		if (taken.contains(name)) {
			throw new BridgeException("rejected",
				"This function already has a variable called " + name);
		}
		Variable old = null;
		for (Variable variable : function.getAllVariables()) {
			taken.add(variable.getName());
			if (variable.getName().equals(name)) {
				old = variable;
			}
		}
		if (old == null || old.getSource() == SourceType.DEFAULT) {
			return null;
		}
		if (old instanceof Parameter) {
			throw new BridgeException("rejected",
				"The signature of this function already has a parameter called " + name);
		}
		int number = 1;
		while (taken.contains(name + "_" + number)) {
			number++;
		}
		old.setName(name + "_" + number, old.getSource());
		return "A variable that is not in the code any more was called " + name + ". It is now " +
			old.getName();
	}

	private static boolean hasStoredParameters(HighFunction high) {
		Parameter[] stored = high.getFunction().getParameters();
		LocalSymbolMap symbols = high.getLocalSymbolMap();
		if (symbols.getNumParams() != stored.length) {
			return false;
		}
		for (int i = 0; i < stored.length; i++) {
			HighSymbol symbol = symbols.getParamSymbol(i);
			if (symbol.getCategoryIndex() != i ||
				symbol.getStorage().compareTo(stored[i].getVariableStorage()) != 0) {
				return false;
			}
		}
		return true;
	}

	private JsonElement setComment(JsonObject p) throws BridgeException {
		Program current = requireEditable();
		Address address = address(current, string(p, "address"));
		String text = string(p, "text");
		CommentType type;
		try {
			type = CommentType.valueOf(string(p, "type").toUpperCase(Locale.ROOT));
		}
		catch (IllegalArgumentException e) {
			throw new BridgeException("bad_request", "Unknown comment type");
		}
		return apply(current, "Set Comment",
			new SetCommentCmd(address, type, text.isBlank() ? null : text));
	}

	/** {@return the function that was decompiled last, if it is this one and still the same} */
	private DecompileResults lastShown(Program current, Address entry) throws BridgeException {
		DecompileResults results = lastResults;
		if (results == null || results.getHighFunction() == null ||
			decompilerProgram != current ||
			lastModification != current.getModificationNumber() ||
			!results.getFunction().getEntryPoint().equals(entry)) {
			throw new BridgeException("stale", "Decompile the function again first");
		}
		return results;
	}

	/** Finds something by its place in the code. */
	private ClangToken tokenAt(Program current, JsonObject p) throws BridgeException {
		DecompileResults results =
			lastShown(current, address(current, string(p, "function")));
		ClangToken token =
			Splitting.at(results, p.get("line").getAsInt(), p.get("token").getAsInt());
		if (token == null || !string(p, "text")
				.equals(lastCode == null ? token.getText() : lastCode.text(token))) {
			throw new BridgeException("stale", "Decompile the function again first");
		}
		return token;
	}

	private Varnode numberAt(Program current, JsonObject p) throws BridgeException {
		ClangToken token = tokenAt(current, p);
		Varnode number = Numbers.of(token);
		if (number == null) {
			throw new BridgeException("rejected", token.getText() + " is not a number");
		}
		return number;
	}

	/** Writes a number in the C code in another way, such as 64 instead of 0x40. */
	private JsonElement writeNumber(JsonObject p) throws Exception {
		Program current = requireEditable();
		Varnode number = numberAt(current, p);
		return nameNumber(current, number,
			Numbers.written(tokenAt(current, p), number, string(p, "format")));
	}

	private JsonElement nameNumber(JsonObject p) throws Exception {
		Program current = requireEditable();
		return nameNumber(current, numberAt(current, p), string(p, "name").trim());
	}

	private JsonElement nameNumber(Program current, Varnode number, String name) throws Exception {
		boolean applied = false;
		int transaction = current.startTransaction("Name Number");
		try {
			Numbers.name(lastResults.getHighFunction(), number, name);
			applied = true;
		}
		finally {
			current.endTransaction(transaction, applied);
		}
		changed(current);
		return editState(current);
	}

	/** Makes one of the things that a variable is used for a variable of its own. */
	private JsonElement splitVariable(JsonObject p) throws Exception {
		Program current = requireEditable();
		ClangToken token = tokenAt(current, p);
		// This changes the results, so they are of no use afterwards.
		shown.remove(lastResults.getFunction().getEntryPoint());
		lastResults = null;
		String also;
		boolean applied = false;
		int transaction = current.startTransaction("Split Variable");
		try {
			also = Splitting.split(token, string(p, "name").trim(), null, new HashMap<>());
			applied = true;
		}
		finally {
			current.endTransaction(transaction, applied);
		}
		changed(current);
		JsonObject o = editState(current);
		if (also != null) {
			o.addProperty("message", also);
		}
		return o;
	}

	/** Gives a local variable or parameter a new name, a new type, or both. */
	private JsonElement updateVariable(JsonObject p) throws Exception {
		Program current = requireEditable();
		Address entry = address(current, string(p, "function"));
		DecompileResults results = lastShown(current, entry);
		String shown = string(p, "variable");
		String from = lastCode == null ? shown : lastCode.original(shown);
		HighSymbol target = null;
		Iterator<HighSymbol> symbols =
			results.getHighFunction().getLocalSymbolMap().getSymbols();
		while (symbols.hasNext()) {
			HighSymbol symbol = symbols.next();
			if (symbol.getName().equals(from)) {
				target = symbol;
				break;
			}
		}
		if (target == null) {
			throw new BridgeException("not_found", "No variable named " + shown);
		}
		String name = has(p, "name") ? string(p, "name").trim() : null;
		DataType type = has(p, "type") ? TypeTools.parse(current, string(p, "type").trim()) : null;
		String also;
		boolean applied = false;
		int transaction =
			current.startTransaction(type == null ? "Rename Variable" : "Set Variable Type");
		try {
			also = updateVariable(target, name, type, new HashMap<>());
			applied = true;
		}
		finally {
			current.endTransaction(transaction, applied);
		}
		changed(current);
		JsonObject o = editState(current);
		if (also != null) {
			o.addProperty("message", also);
		}
		return o;
	}

	JsonElement undoOrRedo(boolean undo) throws Exception {
		Program current = requireEditable();
		if (undo ? !current.canUndo() : !current.canRedo()) {
			throw new BridgeException("nothing", undo ? "Nothing to undo" : "Nothing to redo");
		}
		if (undo) {
			current.undo();
		}
		else {
			current.redo();
		}
		changed(current);
		return editState(current);
	}

	//==============================================================================================
	// Parameters
	//==============================================================================================

	static boolean has(JsonObject p, String name) {
		return p.has(name) && !p.get(name).isJsonNull();
	}

	static String string(JsonObject p, String name) throws BridgeException {
		if (!has(p, name)) {
			throw new BridgeException("bad_request", "Missing parameter: " + name);
		}
		return p.get(name).getAsString();
	}
}
