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

import static ghidra.rustbridge.Session.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.*;

import com.google.gson.*;

import ghidra.app.cmd.comments.SetCommentCmd;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.*;
import ghidra.app.decompiler.*;
import ghidra.framework.cmd.Command;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.*;
import ghidra.program.util.DefinedStringIterator;
import ghidra.rustbridge.BridgeServer.*;
import ghidra.util.task.TaskMonitor;

/**
 * Operations shaped for programs rather than people: things are found by name or address, one
 * request covers many items, and questions can span the whole program.
 */
class AgentTools {

	private static final int MAX_INSTRUCTIONS = 3000;
	private static final int MAX_CALL_DEPTH = 6;

	private record SizedFunction(Function function, long size, int references) {
	}

	private interface Edit {
		/** @return what was done, for the report */
		String apply(JsonObject item) throws Exception;
	}

	private final Session session;
	private final PatchTools patches;
	private final ScriptTools scripts;

	// Used only on the job lane.
	/** Many agents give up on a call after a minute, so none of these comes close to one. */
	private static final int DECOMPILE_SECONDS = 45;

	private static final int LARGE_DATA = 4096;
	private static final Map<String, String> FILE_STARTS = Map.ofEntries(
		Map.entry("MZ", "Windows program"), Map.entry("\u007fELF", "ELF program"),
		Map.entry("PK\u0003\u0004", "ZIP archive"), Map.entry("7z\u00bc\u00af", "7z archive"),
		Map.entry("Rar!", "RAR archive"), Map.entry("MSCF", "cabinet archive"),
		Map.entry("\u001f\u008b", "gzip data"), Map.entry("(\u00b5/\u00fd", "zstd data"),
		Map.entry("\u00fd7zXZ", "xz data"), Map.entry("\u0089PNG", "PNG picture"),
		Map.entry("\u00ff\u00d8\u00ff", "JPEG picture"), Map.entry("GIF8", "GIF picture"),
		Map.entry("DDS ", "DDS texture"), Map.entry("OggS", "Ogg sound"),
		Map.entry("RIFF", "RIFF sound or video"), Map.entry("%PDF", "PDF document"),
		Map.entry("SQLite format", "SQLite database"), Map.entry("<?xml", "XML"),
		Map.entry("\u0000\u0001\u0000\u0000", "TrueType font"), Map.entry("OTTO", "OpenType font"),
		Map.entry("DXBC", "compiled shader"));

	private final Decompiling decompiling = new Decompiling();
	private Export export;

	AgentTools(Session session, PatchTools patches, ScriptTools scripts) {
		this.session = session;
		this.patches = patches;
		this.scripts = scripts;
	}

	/** Ends work that goes on in the background, before the program is closed. */
	void stop() {
		decompiling.stop();
	}

	Map<String, Route> routes() {
		Map<String, Route> r = new HashMap<>();
		r.put("agent.overview", new Route(Lane.QUERY, (p, m) -> overview()));
		r.put("agent.functions", new Route(Lane.QUERY, (p, m) -> functions(p)));
		r.put("agent.disassemble", new Route(Lane.QUERY, (p, m) -> disassemble(p)));
		r.put("agent.xrefs", new Route(Lane.QUERY, (p, m) -> xrefs(p)));
		r.put("agent.calls", new Route(Lane.QUERY, (p, m) -> calls(p)));
		r.put("agent.memory", new Route(Lane.QUERY, (p, m) -> memory(p)));
		r.put("agent.types", new Route(Lane.QUERY, (p, m) -> types(p)));
		r.put("agent.decompile", new Route(Lane.JOB, this::decompile));
		r.put("agent.search", new Route(Lane.JOB, this::search));
		r.put("agent.find_bytes", new Route(Lane.JOB, this::findBytes));
		r.put("agent.edit", new Route(Lane.JOB, this::edit));
		r.put("agent.undo", new Route(Lane.JOB, (p, m) -> undo(m)));
		r.put("agent.define_types", new Route(Lane.JOB, this::defineTypes));
		r.put("agent.script", new Route(Lane.JOB, (p, m) -> {
			JsonObject result = scripts.run(p, m);
			// The work of a script that was stopped has been taken back, and saving still has to work.
			finish(session.requireProgram(), TaskMonitor.DUMMY);
			return result;
		}));
		r.put("agent.export", new Route(Lane.JOB, this::export));
		r.put("agent.save_bytes", new Route(Lane.JOB, (p, m) -> session.saveBytes(
			resolve(session.requireProgram(), string(p, "at")), p, m)));
		return r;
	}

	//==============================================================================================
	// Finding things
	//==============================================================================================

	/**
	 * Accepts a name, a qualified name, a generated name such as FUN_00401000 or sub_401000, or an
	 * address.
	 */
	private static Address resolve(Program program, String text) throws BridgeException {
		String name = text.trim();
		Set<Address> inMemory = new LinkedHashSet<>();
		Address external = null;
		for (Symbol symbol : symbolsNamed(program, name)) {
			if (symbol.getAddress().isMemoryAddress()) {
				inMemory.add(symbol.getAddress());
			}
			else if (symbol.isExternal() && external == null) {
				external = symbol.getAddress();
			}
		}
		if (inMemory.size() > 1) {
			StringJoiner places = new StringJoiner(", ");
			inMemory.stream().limit(20).forEach(address -> places.add(address.toString()));
			throw new BridgeException("ambiguous",
				"\"" + name + "\" is at more than one address; use one of these: " + places);
		}
		if (!inMemory.isEmpty()) {
			return inMemory.iterator().next();
		}
		if (external != null) {
			return external;
		}
		Address address = IdaNames.find(program, name);
		if (address == null) {
			address = SymbolUtilities.parseDynamicName(program.getAddressFactory(), name);
		}
		if (address == null) {
			address = program.getAddressFactory().getAddress(name.replaceFirst("^0[xX]", ""));
		}
		if (address == null || !program.getMemory().contains(address)) {
			throw new BridgeException("not_found",
				"Nothing in this program is named \"" + name + "\", and it is not an address in it");
		}
		return address;
	}

	private static Function functionAt(Program program, Address address) {
		FunctionManager functions = program.getFunctionManager();
		return address.isExternalAddress() ? functions.getFunctionAt(address)
				: functions.getFunctionContaining(address);
	}

	private static Function function(Program program, String text) throws BridgeException {
		Address address = resolve(program, text);
		Function function = functionAt(program, address);
		if (function == null) {
			throw new BridgeException("no_function", "There is no function at " + address);
		}
		return function;
	}

	private static Pattern pattern(JsonObject p, String name) throws BridgeException {
		boolean exact = has(p, "case_sensitive") && p.get("case_sensitive").getAsBoolean();
		try {
			return Pattern.compile(string(p, name),
				exact ? 0 : Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
		}
		catch (PatternSyntaxException e) {
			throw new BridgeException("bad_request", "Not a valid regular expression: " +
				e.getDescription() + " near position " + e.getIndex());
		}
	}

	private static int number(JsonObject p, String name, int otherwise) {
		return has(p, name) ? Math.max(0, p.get(name).getAsInt()) : otherwise;
	}

	private static JsonObject reference(Function function) {
		JsonObject o = new JsonObject();
		o.addProperty("address", function.getEntryPoint().toString());
		o.addProperty("name", function.getName(true));
		return o;
	}

	/** The best name for an address: its label, or the function around it with an offset. */
	private static String nameOf(Program program, Address address) {
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
		if (symbol != null) {
			return symbol.getName(true);
		}
		Function function = functionAt(program, address);
		return function == null ? null
				: function.getName(true) + "+0x" +
					Long.toHexString(address.subtract(function.getEntryPoint()));
	}

	private static String stringAt(Program program, Address address) {
		Data data = program.getListing().getDefinedDataContaining(address);
		if (data == null) {
			return null;
		}
		StringDataInstance string = StringDataInstance.getStringDataInstance(data);
		return string == StringDataInstance.NULL_INSTANCE ? null : string.getStringValue();
	}

	//==============================================================================================
	// Overview
	//==============================================================================================

	private JsonElement overview() throws Exception {
		Program program = session.requireProgram();
		JsonObject o = session.programInfo().getAsJsonObject();

		JsonArray imports = new JsonArray();
		ExternalManager externals = program.getExternalManager();
		for (String library : externals.getExternalLibraryNames()) {
			JsonArray names = new JsonArray();
			ExternalLocationIterator locations = externals.getExternalLocations(library);
			while (locations.hasNext()) {
				names.add(locations.next().getLabel());
			}
			if (!names.isEmpty()) {
				JsonObject entry = new JsonObject();
				entry.addProperty("library", library);
				entry.add("names", names);
				imports.add(entry);
			}
		}
		o.add("imports", imports);

		JsonArray exports = new JsonArray();
		for (Address address : program.getSymbolTable().getExternalEntryPointIterator()) {
			Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
			JsonObject export = new JsonObject();
			export.addProperty("address", address.toString());
			export.addProperty("name", symbol == null ? null : symbol.getName(true));
			exports.add(export);
		}
		o.add("exports", exports);

		List<SizedFunction> functions = new ArrayList<>();
		int named = 0;
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			functions.add(sized(program, function));
			if (function.getSymbol().getSource() != SourceType.DEFAULT) {
				named++;
			}
		}
		o.addProperty("named_functions", named);
		o.add("largest", top(functions, Comparator.comparingLong(SizedFunction::size)));
		o.add("most_used", top(functions, Comparator.comparingInt(SizedFunction::references)));

		int strings = 0;
		for (@SuppressWarnings("unused") Data data : DefinedStringIterator.forProgram(program)) {
			strings++;
		}
		o.addProperty("strings", strings);
		o.add("large_data", largeData(program));
		return o;
	}

	/** Resources and other large items, which are often files of their own. */
	private static JsonArray largeData(Program program) throws Exception {
		List<Data> large = new ArrayList<>();
		for (Data data : program.getListing().getDefinedData(true)) {
			if (data.getLength() >= LARGE_DATA) {
				large.add(data);
			}
		}
		large.sort(Comparator.comparingInt(Data::getLength).reversed());
		JsonArray rows = new JsonArray();
		for (Data data : large.subList(0, Math.min(10, large.size()))) {
			Symbol symbol = data.getPrimarySymbol();
			byte[] start = new byte[16];
			boolean readable = data.getBytes(start, 0) == start.length;
			JsonObject o = new JsonObject();
			o.addProperty("address", data.getMinAddress().toString());
			o.addProperty("name", symbol == null ? null : symbol.getName(true));
			o.addProperty("length", data.getLength());
			o.addProperty("start", readable ? HexFormat.ofDelimiter(" ").formatHex(start) : null);
			o.addProperty("looks_like", readable ? looksLike(start) : null);
			rows.add(o);
		}
		return rows;
	}

	private static String looksLike(byte[] start) {
		String text = new String(start, StandardCharsets.ISO_8859_1);
		for (Map.Entry<String, String> known : FILE_STARTS.entrySet()) {
			if (text.startsWith(known.getKey())) {
				return known.getValue();
			}
		}
		return null;
	}

	private static SizedFunction sized(Program program, Function function) {
		return new SizedFunction(function, function.getBody().getNumAddresses(),
			program.getReferenceManager().getReferenceCountTo(function.getEntryPoint()));
	}

	private static JsonArray top(List<SizedFunction> functions, Comparator<SizedFunction> by) {
		JsonArray rows = new JsonArray();
		functions.stream().sorted(by.reversed()).limit(12).forEach(f -> rows.add(row(f)));
		return rows;
	}

	private static JsonObject row(SizedFunction f) {
		JsonObject o = reference(f.function());
		o.addProperty("size", f.size());
		o.addProperty("references", f.references());
		o.addProperty("signature", f.function().getPrototypeString(false, false));
		o.addProperty("thunk", f.function().isThunk());
		return o;
	}

	private JsonElement functions(JsonObject p) throws BridgeException {
		Program program = session.requireProgram();
		Pattern filter = has(p, "filter") ? pattern(p, "filter") : null;
		boolean ida = filter != null && IdaNames.isMeantBy(filter.pattern());
		boolean unnamed = has(p, "unnamed") && p.get("unnamed").getAsBoolean();
		List<SizedFunction> matches = new ArrayList<>();
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			if (unnamed && function.getSymbol().getSource() != SourceType.DEFAULT ||
				filter != null && !filter.matcher(function.getName(true)).find() &&
					!(ida && filter.matcher(IdaNames.of(function)).find())) {
				continue;
			}
			matches.add(sized(program, function));
		}
		switch (has(p, "sort") ? string(p, "sort") : "address") {
			case "size" -> matches.sort(Comparator.comparingLong(SizedFunction::size).reversed());
			case "references" -> matches
					.sort(Comparator.comparingInt(SizedFunction::references).reversed());
			default -> {
				// Already in address order.
			}
		}
		int offset = Math.min(number(p, "offset", 0), matches.size());
		int end = Math.min(matches.size(), offset + number(p, "limit", 200));
		JsonArray rows = new JsonArray();
		matches.subList(offset, end).forEach(f -> rows.add(row(f)));
		JsonObject o = new JsonObject();
		o.addProperty("total", matches.size());
		o.addProperty("offset", offset);
		o.add("rows", rows);
		return o;
	}

	//==============================================================================================
	// Decompiled code
	//==============================================================================================

	private JsonElement decompile(JsonObject p, TaskMonitor monitor) throws Exception {
		Program program = session.requireProgram();
		JsonArray rows = new JsonArray();
		Map<JsonObject, Function> wanted = new LinkedHashMap<>();
		List<JsonObject> order = new ArrayList<>();
		for (JsonElement item : p.getAsJsonArray("functions")) {
			JsonObject row = new JsonObject();
			row.addProperty("asked", item.getAsString());
			order.add(row);
			try {
				Function function = function(program, item.getAsString());
				if (function.isExternal()) {
					throw new BridgeException("external",
						function.getName(true) + " is imported, so its code is not in this program");
				}
				wanted.put(row, function);
			}
			catch (BridgeException e) {
				row.addProperty("error", e.getMessage());
			}
		}
		Map<Address, Decompiling.Result> results = decompiling.all(program,
			new LinkedHashSet<>(wanted.values()), seconds(p, DECOMPILE_SECONDS), true, monitor);
		for (JsonObject row : order) {
			Function function = wanted.get(row);
			if (function != null) {
				Decompiling.Result result = results.get(function.getEntryPoint());
				row.addProperty("address", function.getEntryPoint().toString());
				row.addProperty("name", function.getName(true));
				row.addProperty("code", result == null ? null : result.code());
				row.addProperty("error", result != null ? result.error()
						: decompiling.isWorkingOn(function)
								? "This large function is still being decompiled, in the background. " +
									"Ask for it again to get the code."
								: "There was no time left for this one. Ask for it again.");
				row.addProperty("too_large", result != null && result.tooLarge());
				JsonArray callers = new JsonArray();
				function.getCallingFunctions(monitor)
						.stream()
						.sorted(Comparator.comparing(Function::getEntryPoint))
						.forEach(caller -> callers.add(reference(caller)));
				row.add("callers", callers);
			}
			rows.add(row);
		}
		return rows;
	}

	//==============================================================================================
	// Search
	//==============================================================================================

	/** Keeps the first hits of one kind and counts the rest. */
	private static class Hits {
		private final JsonArray rows = new JsonArray();
		private final int limit;
		private int total;

		Hits(int limit) {
			this.limit = limit;
		}

		boolean wantsMore() {
			total++;
			return rows.size() < limit;
		}

		JsonObject toJson() {
			JsonObject o = new JsonObject();
			o.addProperty("total", total);
			o.add("rows", rows);
			return o;
		}
	}

	private JsonElement search(JsonObject p, TaskMonitor monitor) throws Exception {
		Program program = session.requireProgram();
		Pattern pattern = pattern(p, "pattern");
		int limit = number(p, "limit", 50);
		JsonObject result = new JsonObject();
		for (JsonElement kind : p.getAsJsonArray("in")) {
			Hits hits = new Hits(limit);
			switch (kind.getAsString()) {
				case "names" -> searchNames(program, pattern, hits, monitor);
				case "strings" -> searchStrings(program, pattern, hits, monitor);
				case "comments" -> searchComments(program, pattern, hits, monitor);
				case "instructions" -> searchInstructions(program, pattern, hits, monitor);
				case "code" -> {
					result.add("code", searchCode(program, pattern, hits, monitor));
					continue;
				}
				default -> throw new BridgeException("bad_request",
					"Cannot search in \"" + kind.getAsString() + "\"");
			}
			result.add(kind.getAsString(), hits.toJson());
		}
		return result;
	}

	private static JsonObject hit(Program program, Address address, String text) {
		JsonObject o = new JsonObject();
		o.addProperty("address", address.toString());
		o.addProperty("text", text);
		Function function = functionAt(program, address);
		o.addProperty("function", function == null ? null : function.getName(true));
		return o;
	}

	private static void searchNames(Program program, Pattern pattern, Hits hits,
			TaskMonitor monitor) throws Exception {
		boolean ida = IdaNames.isMeantBy(pattern.pattern());
		SymbolIterator symbols = program.getSymbolTable().getAllSymbols(ida);
		while (symbols.hasNext()) {
			monitor.checkCancelled();
			Symbol symbol = symbols.next();
			SymbolType type = symbol.getSymbolType();
			if (type == SymbolType.PARAMETER || type == SymbolType.LOCAL_VAR ||
				!pattern.matcher(symbol.getName(true)).find() &&
					!(ida && pattern.matcher(IdaNames.of(symbol)).find())) {
				continue;
			}
			if (hits.wantsMore()) {
				JsonObject o = new JsonObject();
				o.addProperty("address", symbol.getAddress().toString());
				o.addProperty("text", symbol.getName(true));
				o.addProperty("type", type.toString());
				hits.rows.add(o);
			}
		}
	}

	private static void searchStrings(Program program, Pattern pattern, Hits hits,
			TaskMonitor monitor) throws Exception {
		for (Data data : DefinedStringIterator.forProgram(program)) {
			monitor.checkCancelled();
			String value = StringDataInstance.getStringDataInstance(data).getStringValue();
			if (value == null || !pattern.matcher(value).find() || !hits.wantsMore()) {
				continue;
			}
			JsonObject o = new JsonObject();
			o.addProperty("address", data.getMinAddress().toString());
			o.addProperty("text", value);
			Set<String> users = new LinkedHashSet<>();
			for (Reference reference : program.getReferenceManager()
					.getReferencesTo(data.getMinAddress())) {
				Function user = functionAt(program, reference.getFromAddress());
				if (user != null) {
					users.add(user.getName(true));
				}
			}
			JsonArray usedBy = new JsonArray();
			users.forEach(usedBy::add);
			o.add("used_by", usedBy);
			hits.rows.add(o);
		}
	}

	private static void searchComments(Program program, Pattern pattern, Hits hits,
			TaskMonitor monitor) throws Exception {
		Listing listing = program.getListing();
		for (Address address : listing.getCommentAddressIterator(program.getMemory(), true)) {
			monitor.checkCancelled();
			for (CommentType type : CommentType.values()) {
				String text = listing.getComment(type, address);
				if (text != null && pattern.matcher(text).find() && hits.wantsMore()) {
					hits.rows.add(hit(program, address, text));
				}
			}
		}
	}

	private static void searchInstructions(Program program, Pattern pattern, Hits hits,
			TaskMonitor monitor) throws Exception {
		boolean ida = IdaNames.isMeantBy(pattern.pattern());
		for (Instruction instruction : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			String text = CodeUnitFormat.DEFAULT.getRepresentationString(instruction);
			if (matches(program, pattern, text, ida) && hits.wantsMore()) {
				hits.rows.add(hit(program, instruction.getMinAddress(), text));
			}
		}
	}

	/** Someone who writes sub_401000 means what is called FUN_00401000 in a text. */
	private static boolean matches(Program program, Pattern pattern, String text, boolean ida) {
		return pattern.matcher(text).find() ||
			ida && pattern.matcher(IdaNames.in(program, text)).find();
	}

	private static List<Function> functionsWithCode(Program program) {
		List<Function> functions = new ArrayList<>();
		for (Function function : program.getFunctionManager().getFunctions(true)) {
			if (!function.isThunk()) {
				functions.add(function);
			}
		}
		return functions;
	}

	private JsonObject searchCode(Program program, Pattern pattern, Hits hits,
			TaskMonitor monitor) throws Exception {
		List<Function> functions = functionsWithCode(program);
		Map<Address, Decompiling.Result> results = decompiling.all(program, functions,
			DECOMPILE_SECONDS, false, monitor);
		boolean ida = IdaNames.isMeantBy(pattern.pattern());
		int waiting = 0;
		JsonArray failed = new JsonArray();
		for (Function function : functions) {
			Decompiling.Result result = results.get(function.getEntryPoint());
			if (result == null) {
				waiting++;
				continue;
			}
			if (result.code() == null) {
				failed.add(function.getName(true));
				continue;
			}
			int number = 0;
			for (String line : result.code().split("\n")) {
				number++;
				if (matches(program, pattern, line, ida) && hits.wantsMore()) {
					JsonObject o = hit(program, function.getEntryPoint(), line.strip());
					o.addProperty("line", number);
					hits.rows.add(o);
				}
			}
		}
		JsonObject o = hits.toJson();
		o.addProperty("waiting", waiting);
		o.add("failed", failed);
		return o;
	}

	private static boolean matches(byte[] buffer, int at, byte[] bytes, byte[] mask) {
		for (int i = 0; i < bytes.length; i++) {
			if ((buffer[at + i] & mask[i]) != bytes[i]) {
				return false;
			}
		}
		return true;
	}

	private JsonElement findBytes(JsonObject p, TaskMonitor monitor) throws Exception {
		Program program = session.requireProgram();
		String[] parts = string(p, "bytes").trim().split("[\\s,]+");
		if (parts.length == 1 && parts[0].length() > 2) {
			parts = parts[0].split("(?<=\\G..)");
		}
		byte[] bytes = new byte[parts.length];
		byte[] mask = new byte[parts.length];
		for (int i = 0; i < parts.length; i++) {
			if (parts[i].matches("\\?{1,2}")) {
				continue;
			}
			if (!parts[i].matches("[0-9a-fA-F]{2}")) {
				throw new BridgeException("bad_request", "\"" + parts[i] +
					"\" is not a byte. Write bytes as two hex digits, and ?? for any byte.");
			}
			bytes[i] = (byte) Integer.parseInt(parts[i], 16);
			mask[i] = (byte) 0xff;
		}
		int first = 0;
		while (first < mask.length && mask[first] == 0) {
			first++;
		}
		if (first == mask.length) {
			throw new BridgeException("bad_request", "Give at least one byte that is not ??.");
		}
		Hits hits = new Hits(number(p, "limit", 50));
		// Memory.findBytes reads one byte at a time, which takes long in a large program.
		int step = 1 << 20;
		byte[] buffer = new byte[step + bytes.length - 1];
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!block.isInitialized()) {
				continue;
			}
			for (long from = 0; from < block.getSize(); from += step) {
				monitor.checkCancelled();
				int count = block.getBytes(block.getStart().add(from), buffer, 0,
					(int) Math.min(buffer.length, block.getSize() - from));
				for (int at = 0; at < step && at + bytes.length <= count; at++) {
					if (buffer[at + first] == bytes[first] && matches(buffer, at, bytes, mask) &&
						hits.wantsMore()) {
						Address found = block.getStart().add(from + at);
						hits.rows.add(hit(program, found, hex(program, found, bytes.length)));
					}
				}
			}
		}
		return hits.toJson();
	}

	//==============================================================================================
	// Listing, references and memory
	//==============================================================================================

	private JsonElement disassemble(JsonObject p) throws BridgeException {
		Program program = session.requireProgram();
		Listing listing = program.getListing();
		Address start = resolve(program, string(p, "at"));
		if (!start.isMemoryAddress()) {
			throw new BridgeException("external",
				"\"" + string(p, "at") + "\" is imported, so its code is not in this program");
		}
		Function function = program.getFunctionManager().getFunctionAt(start);
		boolean whole = function != null && !has(p, "count");
		int limit = Math.min(MAX_INSTRUCTIONS, whole ? MAX_INSTRUCTIONS : number(p, "count", 40));
		CodeUnit containing = listing.getCodeUnitContaining(start);
		CodeUnitIterator units = whole ? listing.getCodeUnits(function.getBody(), true)
				: listing.getCodeUnits(containing == null ? start : containing.getMinAddress(),
					true);
		JsonArray rows = new JsonArray();
		Address next = null;
		while (units.hasNext()) {
			CodeUnit unit = units.next();
			if (rows.size() >= limit) {
				next = unit.getMinAddress();
				break;
			}
			rows.add(line(program, unit));
		}
		JsonObject o = new JsonObject();
		o.addProperty("function", function == null ? null : function.getName(true));
		o.addProperty("signature",
			function == null ? null : function.getPrototypeString(false, true));
		o.add("rows", rows);
		o.addProperty("next", next == null ? null : next.toString());
		return o;
	}

	private static JsonObject line(Program program, CodeUnit unit) {
		Address address = unit.getMinAddress();
		JsonObject o = new JsonObject();
		o.addProperty("address", address.toString());
		o.addProperty("bytes", hex(program, address, Math.min(unit.getLength(), 16)));
		o.addProperty("text", CodeUnitFormat.DEFAULT.getRepresentationString(unit));
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
		o.addProperty("label", symbol == null ? null : symbol.getName(true));
		StringJoiner notes = new StringJoiner(" | ");
		for (CommentType type : CommentType.values()) {
			String comment = unit.getComment(type);
			if (comment != null) {
				notes.add(comment);
			}
		}
		if (unit instanceof Instruction) {
			for (Reference reference : unit.getReferencesFrom()) {
				String value = reference.getToAddress().isMemoryAddress()
						? stringAt(program, reference.getToAddress())
						: null;
				if (value != null) {
					notes.add('"' + value + '"');
				}
			}
		}
		o.addProperty("note", notes.length() == 0 ? null : notes.toString());
		return o;
	}

	private JsonElement xrefs(JsonObject p) throws BridgeException {
		Program program = session.requireProgram();
		int limit = number(p, "limit", 100);
		String direction = has(p, "direction") ? string(p, "direction") : "to";
		JsonArray result = new JsonArray();
		for (JsonElement item : p.getAsJsonArray("targets")) {
			JsonObject o = new JsonObject();
			o.addProperty("asked", item.getAsString());
			result.add(o);
			try {
				Address address = resolve(program, item.getAsString());
				o.addProperty("address", address.toString());
				o.addProperty("name", nameOf(program, address));
				if (!direction.equals("from")) {
					o.add("to", referencesTo(program, address, limit));
				}
				if (!direction.equals("to")) {
					o.add("from", referencesFrom(program, address, limit));
				}
			}
			catch (BridgeException e) {
				o.addProperty("error", e.getMessage());
			}
		}
		return result;
	}

	private static JsonObject referencesTo(Program program, Address address, int limit) {
		Hits hits = new Hits(limit);
		for (Reference reference : program.getReferenceManager().getReferencesTo(address)) {
			if (!hits.wantsMore()) {
				continue;
			}
			Address from = reference.getFromAddress();
			CodeUnit unit = from.isMemoryAddress()
					? program.getListing().getCodeUnitContaining(from)
					: null;
			JsonObject o = hit(program, from,
				unit == null ? null : CodeUnitFormat.DEFAULT.getRepresentationString(unit));
			o.addProperty("type", reference.getReferenceType().getName());
			hits.rows.add(o);
		}
		return hits.toJson();
	}

	/** What an address refers to. For the start of a function, what its whole body refers to. */
	private static JsonObject referencesFrom(Program program, Address address, int limit) {
		ReferenceManager references = program.getReferenceManager();
		Function function = program.getFunctionManager().getFunctionAt(address);
		AddressSetView from =
			function == null ? new AddressSet(address, address) : function.getBody();
		Hits hits = new Hits(limit);
		Set<Address> seen = new HashSet<>();
		for (Address source : references.getReferenceSourceIterator(from, true)) {
			for (Reference reference : references.getReferencesFrom(source)) {
				Address to = reference.getToAddress();
				if (!to.isMemoryAddress() && !to.isExternalAddress() || from.contains(to) ||
					!seen.add(to) || !hits.wantsMore()) {
					continue;
				}
				JsonObject o = new JsonObject();
				o.addProperty("address", to.toString());
				o.addProperty("function", nameOf(program, to));
				o.addProperty("type", reference.getReferenceType().getName());
				String value = to.isMemoryAddress() ? stringAt(program, to) : null;
				o.addProperty("text", value == null ? null : '"' + value + '"');
				hits.rows.add(o);
			}
		}
		return hits.toJson();
	}

	/** Follows calls outward from one function, nearest first. */
	private JsonElement calls(JsonObject p) throws BridgeException {
		Program program = session.requireProgram();
		Function start = function(program, string(p, "function"));
		boolean callers = has(p, "direction") && string(p, "direction").equals("callers");
		int depth = Math.min(MAX_CALL_DEPTH, Math.max(1, number(p, "depth", 2)));
		int limit = number(p, "limit", 300);
		JsonArray edges = new JsonArray();
		boolean truncated = false;
		Set<Function> seen = new HashSet<>(Set.of(start));
		List<Function> level = List.of(start);
		for (int distance = 1; distance <= depth && !truncated; distance++) {
			List<Function> next = new ArrayList<>();
			for (Function function : level) {
				List<Function> linked = new ArrayList<>(
					callers ? function.getCallingFunctions(TaskMonitor.DUMMY)
							: function.getCalledFunctions(TaskMonitor.DUMMY));
				linked.sort(Comparator.comparing(Function::getEntryPoint));
				for (Function other : linked) {
					if (edges.size() >= limit) {
						truncated = true;
						break;
					}
					JsonObject edge = new JsonObject();
					edge.addProperty("depth", distance);
					edge.add("from", reference(callers ? other : function));
					edge.add("to", reference(callers ? function : other));
					edges.add(edge);
					if (seen.add(other)) {
						next.add(other);
					}
				}
			}
			level = next;
		}
		JsonObject o = reference(start);
		o.add("edges", edges);
		o.addProperty("truncated", truncated);
		return o;
	}

	private JsonElement memory(JsonObject p) throws BridgeException {
		Address address = resolve(session.requireProgram(), string(p, "at"));
		JsonObject range = new JsonObject();
		range.addProperty("address", address.toString());
		range.addProperty("length", number(p, "length", 256));
		return session.bytes(range);
	}

	//==============================================================================================
	// Types
	//==============================================================================================

	private JsonElement types(JsonObject p) throws Exception {
		Program program = session.requireProgram();
		Pattern filter = has(p, "filter") ? pattern(p, "filter") : null;
		int limit = number(p, "limit", 100);
		Hits hits = new Hits(limit);
		List<DataType> shown = new ArrayList<>();
		Iterator<DataType> types = program.getDataTypeManager().getAllDataTypes();
		while (types.hasNext()) {
			DataType type = types.next();
			if (type instanceof Pointer || type instanceof Array ||
				filter != null && !filter.matcher(type.getName()).find() || !hits.wantsMore()) {
				continue;
			}
			JsonObject o = new JsonObject();
			o.addProperty("name", type.getName());
			o.addProperty("category", type.getCategoryPath().getPath());
			o.addProperty("size", type.getLength());
			hits.rows.add(o);
			shown.add(type);
		}
		JsonObject o = hits.toJson();
		if (has(p, "definitions") && p.get("definitions").getAsBoolean()) {
			StringBuilder source = new StringBuilder();
			shown.forEach(type -> source.append(TypeTools.source(type)));
			o.addProperty("definitions", source.toString());
		}
		return o;
	}

	private JsonElement defineTypes(JsonObject p, TaskMonitor monitor) throws Exception {
		Program program = session.requireEditable();
		JsonArray names = new JsonArray();
		boolean applied = false;
		int transaction = program.startTransaction("Define Types");
		try {
			for (DataType type : TypeTools.define(program, string(p, "source"), null)) {
				names.add(type.getName() + " (" + type.getLength() + " bytes)");
			}
			applied = true;
		}
		finally {
			program.endTransaction(transaction, applied);
		}
		finish(program, monitor);
		JsonObject o = new JsonObject();
		o.add("defined", names);
		return o;
	}

	//==============================================================================================
	// Edits
	//==============================================================================================

	/** Agents can be stopped at any moment, so every change goes to disk straight away. */
	private void finish(Program program, TaskMonitor monitor) throws Exception {
		session.changed(program);
		session.keepChanges(monitor);
	}

	private JsonElement undo(TaskMonitor monitor) throws Exception {
		String name = session.requireProgram().getUndoName();
		session.undoOrRedo(true);
		session.keepChanges(monitor);
		JsonObject o = new JsonObject();
		o.addProperty("undone", name);
		return o;
	}

	/** Applies a batch as one undo step. An item that fails is reported and the rest go on. */
	private JsonElement edit(JsonObject p, TaskMonitor monitor) throws Exception {
		Program program = session.requireEditable();
		JsonArray results = new JsonArray();
		// Every name means what it meant when the request was made, whatever is renamed first.
		Map<String, Address> places = resolveAll(program, p);
		Map<Address, DecompileResults> decompiled = new HashMap<>();
		Map<HighSymbol, String> renamed = new HashMap<>();
		DecompInterface decompiler = new DecompInterface();
		int transaction = program.startTransaction("Agent Edits");
		try {
			each(p, "create_functions", results, item -> {
				Address address = place(program, places, string(item, "address"));
				if (program.getListing().getInstructionAt(address) == null) {
					run(program, new DisassembleCommand(address, null, true));
				}
				run(program, new CreateFunctionCmd(address));
				if (has(item, "name")) {
					run(program, renameCommand(program, address, string(item, "name").trim()));
				}
				return "created " + nameOf(program, address) + " at " + address;
			});
			each(p, "variables", results, item -> {
				Address address = place(program, places, string(item, "function"));
				Function function = functionAt(program, address);
				if (function == null) {
					throw new BridgeException("no_function", "There is no function at " + address);
				}
				DecompileResults code = decompiled.get(function.getEntryPoint());
				if (code == null) {
					code = results(decompiler, function, monitor);
					decompiled.put(function.getEntryPoint(), code);
				}
				String name = has(item, "name") ? string(item, "name").trim() : null;
				DataType type = has(item, "type") ? TypeTools.parse(program, string(item, "type")) : null;
				String variable = string(item, "variable");
				if (has(item, "split_at")) {
					Address at = resolve(program, string(item, "split_at"));
					String also = Splitting.split(Splitting.find(code, variable, at),
						string(item, "name").trim(), type, renamed);
					return function.getName(true) + ": what " + variable + " is at " + at +
						" is now " + name + (also == null ? "" : ". " + also);
				}
				String also =
					updateVariable(variable(code.getHighFunction(), variable), name, type, renamed);
				return function.getName(true) + ": " + variable +
					(name == null ? "" : " is now " + name) +
					(type == null ? "" : " with type " + type.getDisplayName()) +
					(also == null ? "" : ". " + also);
			});
			each(p, "numbers", results, item -> {
				Address address = place(program, places, string(item, "function"));
				Function function = functionAt(program, address);
				if (function == null) {
					throw new BridgeException("no_function", "There is no function at " + address);
				}
				Address at = has(item, "at") ? resolve(program, string(item, "at")) : null;
				String value = string(item, "value").trim();
				String name = string(item, "name").trim();
				int count = Numbers.nameAll(results(decompiler, function, monitor), value, at, name);
				return function.getName(true) + ": " + value +
					(name.isEmpty() ? " has no name any more" : " is now " + name) + ", in " +
					count + (count == 1 ? " place" : " places");
			});
			each(p, "signatures", results, item -> {
				Address address = place(program, places, string(item, "function"));
				Function function = functionAt(program, address);
				if (function == null) {
					throw new BridgeException("no_function", "There is no function at " + address);
				}
				TypeTools.applySignature(program, function, string(item, "signature"));
				return function.getEntryPoint() + " is now " +
					function.getPrototypeString(false, false);
			});
			each(p, "data", results, item -> {
				Address address = place(program, places, string(item, "address"));
				DataType type = TypeTools.applyData(program, address, string(item, "type"));
				return address + " is now " + type.getDisplayName();
			});
			each(p, "patches", results, item -> patches.patch(program,
				place(program, places, string(item, "address")), item));
			each(p, "comments", results, item -> {
				Address address = place(program, places, string(item, "address"));
				String kind = has(item, "kind") ? string(item, "kind") : "pre";
				String text = string(item, "text");
				run(program, new SetCommentCmd(address,
					CommentType.valueOf(kind.toUpperCase(Locale.ROOT)),
					text.isBlank() ? null : text));
				return (text.isBlank() ? "cleared" : "set") + " the comment at " + address;
			});
			each(p, "renames", results, item -> {
				Address address = place(program, places, string(item, "target"));
				run(program, renameCommand(program, address, string(item, "name").trim()));
				return address + " is now " + nameOf(program, address);
			});
		}
		finally {
			program.endTransaction(transaction, true);
			decompiler.dispose();
		}
		finish(program, monitor);
		return results;
	}

	private static void each(JsonObject p, String list, JsonArray results, Edit edit) {
		if (!has(p, list)) {
			return;
		}
		for (JsonElement item : p.getAsJsonArray(list)) {
			JsonObject result = new JsonObject();
			result.addProperty("list", list);
			try {
				result.addProperty("message", edit.apply(item.getAsJsonObject()));
				result.addProperty("ok", true);
			}
			catch (Exception e) {
				String message = e.getMessage();
				result.addProperty("message",
					item + ": " + (message == null ? e.getClass().getSimpleName() : message));
				result.addProperty("ok", false);
			}
			results.add(result);
		}
	}

	private static void run(Program program, Command<? super Program> command)
			throws BridgeException {
		if (!command.applyTo(program)) {
			String message = command.getStatusMsg();
			throw new BridgeException("rejected", message == null ? "Not possible here" : message);
		}
	}

	private static Map<String, Address> resolveAll(Program program, JsonObject p) {
		Map<String, Address> places = new HashMap<>();
		for (String list : p.keySet()) {
			if (!p.get(list).isJsonArray()) {
				continue;
			}
			for (JsonElement item : p.getAsJsonArray(list)) {
				for (String key : List.of("address", "function", "target")) {
					if (item.isJsonObject() && has(item.getAsJsonObject(), key)) {
						String text = item.getAsJsonObject().get(key).getAsString();
						try {
							places.put(text, resolve(program, text));
						}
						catch (BridgeException e) {
							// Reported when the item is applied; an earlier item may create it.
						}
					}
				}
			}
		}
		return places;
	}

	private static Address place(Program program, Map<String, Address> places, String text)
			throws BridgeException {
		Address address = places.get(text);
		return address != null ? address : resolve(program, text);
	}

	private static DecompileResults results(DecompInterface decompiler, Function function,
			TaskMonitor monitor) throws Exception {
		if (decompiler.getProgram() == null) {
			decompiler.setOptions(new DecompileOptions());
			decompiler.toggleSyntaxTree(true);
			if (!decompiler.openProgram(function.getProgram())) {
				throw new BridgeException("decompiler", decompiler.getLastMessage());
			}
		}
		DecompileResults results =
			Decompiling.one(decompiler, function, Decompiling.MOST_SECONDS, monitor);
		if (results.getHighFunction() == null || results.getCCodeMarkup() == null) {
			throw new BridgeException("decompiler",
				"Could not decompile " + function.getName(true) + " to find its variables");
		}
		return results;
	}

	private static HighSymbol variable(HighFunction high, String name) throws BridgeException {
		StringJoiner known = new StringJoiner(", ");
		Iterator<HighSymbol> symbols = high.getLocalSymbolMap().getSymbols();
		while (symbols.hasNext()) {
			HighSymbol symbol = symbols.next();
			if (symbol.getName().equals(name)) {
				return symbol;
			}
			known.add(symbol.getName());
		}
		throw new BridgeException("not_found",
			"No variable named " + name + ". This function has: " + known);
	}

	//==============================================================================================
	// Export
	//==============================================================================================

	/** An export that takes more than one request. */
	private record Export(Path folder, Program program, long modification,
			Map<Address, String> files) {}

	/** Writes the whole program as text files, for tools that work on files. */
	private JsonElement export(JsonObject p, TaskMonitor monitor) throws Exception {
		Program program = session.requireProgram();
		Path folder = Path.of(string(p, "directory"));
		boolean goesOn = export != null && export.folder().equals(folder) &&
			export.program() == program;
		if (goesOn && export.modification() != program.getModificationNumber()) {
			export = null;
			throw new BridgeException("changed",
				"The program has changed since this export began. Start again in a new folder.");
		}
		if (!goesOn) {
			if (Files.exists(folder)) {
				try (var entries = Files.newDirectoryStream(folder)) {
					if (entries.iterator().hasNext()) {
						throw new BridgeException("exists", folder + " is not empty");
					}
				}
			}
			export = new Export(folder, program, program.getModificationNumber(), new HashMap<>());
		}
		Map<Address, String> files = export.files();
		Path code = Files.createDirectories(folder.resolve("functions"));
		List<Function> functions = functionsWithCode(program);
		List<Function> missing = new ArrayList<>(functions);
		missing.removeIf(function -> files.containsKey(function.getEntryPoint()));
		Map<Address, Decompiling.Result> results = decompiling.all(program, missing,
			DECOMPILE_SECONDS, false, monitor);
		for (Function function : missing) {
			Decompiling.Result result = results.get(function.getEntryPoint());
			if (result == null) {
				continue;
			}
			String file = "";
			if (result.code() != null) {
				// Names come from the program being studied, so only plain characters are kept.
				String name = function.getName().replaceAll("[^A-Za-z0-9_]", "_");
				file = function.getEntryPoint().toString().replaceAll("[^A-Za-z0-9_]", "_") + "_" +
					name.substring(0, Math.min(80, name.length())) + ".c";
				Files.writeString(code.resolve(file), result.code());
			}
			files.put(function.getEntryPoint(), file);
		}
		JsonObject o = new JsonObject();
		o.addProperty("directory", folder.toString());
		o.addProperty("functions", functions.size());
		o.addProperty("written", files.values().stream().filter(file -> !file.isEmpty()).count());
		o.addProperty("waiting", functions.size() - files.size());
		if (files.size() < functions.size()) {
			return o;
		}
		try (PrintWriter index = writer(folder.resolve("functions.tsv"))) {
			index.println("address\tname\tsize\treferences\tsignature\tfile");
			for (Function function : functions) {
				SizedFunction f = sized(program, function);
				index.println(String.join("\t", function.getEntryPoint().toString(),
					function.getName(true), Long.toString(f.size()),
					Integer.toString(f.references()), function.getPrototypeString(false, false),
					files.get(function.getEntryPoint())));
			}
		}
		int strings = 0;
		try (PrintWriter out = writer(folder.resolve("strings.tsv"))) {
			out.println("address\ttext");
			for (Data data : DefinedStringIterator.forProgram(program)) {
				String value = StringDataInstance.getStringDataInstance(data).getStringValue();
				out.println(data.getMinAddress() + "\t" + new JsonPrimitive(
					value == null ? "" : value));
				strings++;
			}
		}
		export = null;
		o.addProperty("strings", strings);
		return o;
	}

	private static PrintWriter writer(Path file) throws IOException {
		return new PrintWriter(Files.newBufferedWriter(file, StandardCharsets.UTF_8));
	}
}
