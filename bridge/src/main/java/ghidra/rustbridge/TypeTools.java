package ghidra.rustbridge;

import static ghidra.rustbridge.Session.*;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.*;

import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.FunctionRenameOption;
import ghidra.app.util.cparser.C.CParser;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.docking.settings.Settings;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.rustbridge.BridgeServer.*;
import ghidra.util.data.DataTypeParser;
import ghidra.util.data.DataTypeParser.AllowedDataTypes;

/** Lists, writes and applies structures, enums and other types. C source is the common language. */
final class TypeTools {
	private static final Pattern KEYWORDS =
		Pattern.compile("\\b(?:struct|union|enum|const|volatile)\\b\\s*");
	/** Stands for bytes of a structure that nobody has given a meaning yet. */
	private static final String GAP = "gap_0x";
	private static final Pattern NAME = Pattern.compile("[A-Za-z_]\\w*");
	private static final int MOST_TYPES = 200_000;

	private final Session session;

	TypeTools(Session session) {
		this.session = session;
	}

	/** One thing to change inside a transaction. */
	private interface Change {
		void make() throws Exception;
	}

	Map<String, Route> routes() {
		Map<String, Route> r = new HashMap<>();
		r.put("types", new Route(Lane.QUERY, (p, m) -> list()));
		r.put("type.source", new Route(Lane.QUERY, (p, m) -> source(p)));
		r.put("type.define", new Route(Lane.QUERY, (p, m) -> define(p)));
		r.put("type.delete", new Route(Lane.QUERY, (p, m) -> delete(p)));
		r.put("type.at", new Route(Lane.QUERY, (p, m) -> typeAt(p)));
		r.put("type.apply", new Route(Lane.QUERY, (p, m) -> apply(p)));
		return r;
	}

	private JsonElement change(String name, Change change) throws Exception {
		Program program = session.requireEditable();
		boolean applied = false;
		int transaction = program.startTransaction(name);
		try {
			change.make();
			applied = true;
		}
		finally {
			program.endTransaction(transaction, applied);
		}
		session.changed(program);
		return session.editState(program);
	}

	//==============================================================================================
	// Listing and writing
	//==============================================================================================

	/** What sort of type this is, or null if it is not one that people define. */
	private static String kind(DataType type) {
		return switch (type) {
			case BuiltInDataType b -> null;
			case Structure s -> "struct";
			case Union u -> "union";
			case Enum e -> "enum";
			case TypeDef t -> "typedef";
			case FunctionDefinition f -> "function";
			default -> null;
		};
	}

	private JsonElement list() throws BridgeException {
		JsonArray rows = new JsonArray();
		boolean truncated = false;
		Iterator<DataType> types =
			session.requireProgram().getDataTypeManager().getAllDataTypes();
		while (types.hasNext()) {
			DataType type = types.next();
			String kind = kind(type);
			if (kind == null) {
				continue;
			}
			if (rows.size() == MOST_TYPES) {
				truncated = true;
				break;
			}
			JsonObject o = new JsonObject();
			o.addProperty("path", type.getPathName());
			o.addProperty("name", type.getName());
			o.addProperty("kind", kind);
			o.addProperty("category", type.getCategoryPath().getPath());
			o.addProperty("size", Math.max(0, type.getLength()));
			rows.add(o);
		}
		JsonObject o = new JsonObject();
		o.add("rows", rows);
		o.addProperty("truncated", truncated);
		return o;
	}

	private static DataType find(Program program, String path) throws BridgeException {
		DataType type = program.getDataTypeManager().getDataType(path);
		if (type == null) {
			throw new BridgeException("not_found", "There is no type " + path);
		}
		return type;
	}

	private JsonElement source(JsonObject p) throws BridgeException {
		DataType type = find(session.requireProgram(), string(p, "path"));
		JsonObject o = new JsonObject();
		o.addProperty("name", type.getName());
		o.addProperty("source", session.style().source(type, source(type)));
		return o;
	}

	/**
	 * Writes a type as C with offsets. Parsing it gives the same layout again: gaps are written
	 * out, and packing is stated.
	 */
	static String source(DataType type) {
		StringBuilder out = new StringBuilder();
		if (type instanceof Composite composite) {
			boolean loose = !composite.isPackingEnabled();
			if (loose || composite.hasExplicitPackingValue()) {
				out.append("#pragma pack(%d)\n"
						.formatted(loose ? 1 : composite.getExplicitPackingValue()));
			}
			out.append(composite instanceof Union ? "union " : "struct ")
					.append(cName(type.getName()))
					.append(" {\n");
			int end = 0;
			for (DataTypeComponent field : composite.getDefinedComponents()) {
				if (loose && composite instanceof Structure) {
					gap(out, end, field.getOffset());
				}
				String name = field.getFieldName();
				out.append("    /* 0x%x */ %s;".formatted(field.getOffset(),
					declaration(field.getDataType(), field.getLength(),
						name == null ? field.getDefaultFieldName() : cName(name))));
				out.append(comment(field.getComment())).append('\n');
				end = field.getOffset() + field.getLength();
			}
			if (loose && composite instanceof Structure && !composite.isZeroLength()) {
				gap(out, end, composite.getLength());
			}
			out.append("};\n");
		}
		else if (type instanceof Enum values) {
			out.append("enum ").append(cName(type.getName())).append(" {\n");
			for (String name : values.getNames()) {
				long value = values.getValue(name);
				out.append((value < 0 ? "    %s = %d," : "    %s = 0x%x,").formatted(name, value));
				out.append(comment(values.getComment(name))).append('\n');
			}
			out.append("};\n");
		}
		else if (type instanceof TypeDef definition) {
			DataType target = definition.getDataType();
			out.append("typedef %s;\n"
					.formatted(declaration(target, target.getLength(), cName(type.getName()))));
		}
		else if (type instanceof FunctionDefinition function) {
			out.append("typedef ").append(function.getPrototypeString()).append(";\n");
		}
		return out.toString();
	}

	/** Ghidra allows names such as {@code vector<int>} and {@code reserved[4]}. C does not. */
	private static String cName(String name) {
		if (NAME.matcher(name).matches()) {
			return name;
		}
		String clean = name.replaceFirst("(\\[\\d*\\])+$", "").replaceAll("\\W", "_");
		return clean.isEmpty() || Character.isDigit(clean.charAt(0)) ? "_" + clean : clean;
	}

	private static String comment(String text) {
		return text == null || text.isBlank() ? "" : " // " + text.trim().replaceAll("\\s+", " ");
	}

	private static void gap(StringBuilder out, int from, int to) {
		if (to > from) {
			out.append("    /* 0x%x */ undefined %s%x[%d];\n".formatted(from, GAP, from, to - from));
		}
	}

	private static String declaration(DataType type, int length, String name) {
		if (type instanceof BitFieldDataType bits) {
			return bits.getBaseDataType().getDisplayName() + " " + name + ":" +
				bits.getDeclaredBitSize();
		}
		StringBuilder counts = new StringBuilder();
		while (type instanceof Array array) {
			counts.append('[').append(array.getNumElements()).append(']');
			type = array.getDataType();
		}
		if (counts.isEmpty() && type.getLength() < 0 && length > 0) {
			// Strings have no size of their own.
			return "char " + name + "[" + length + "]";
		}
		String target = type.getDisplayName();
		return target + (target.endsWith("*") ? "" : " ") + name + counts;
	}

	//==============================================================================================
	// Defining
	//==============================================================================================

	/**
	 * Adds the types in C source to a program, inside the caller's transaction. Ones that exist
	 * already are replaced everywhere they are used.
	 *
	 * @param edited the type this is a new version of, or null to go by name
	 */
	static List<DataType> define(Program program, String source, DataType edited)
			throws BridgeException {
		DataTypeManager types = program.getDataTypeManager();
		List<DataType> parsed = read(types, IdaTypes.toGhidra(types, source));
		boolean named = edited != null &&
			parsed.stream().anyMatch(type -> type.getName().equals(cName(edited.getName())));
		// Editing one type under a new name is a rename, not a second type.
		boolean renamed = edited != null && !named && parsed.size() == 1 &&
			(kind(edited).equals(kind(parsed.get(0))) || functionOf(parsed.get(0)) != null);

		Map<DataType, DataType> old = new IdentityHashMap<>();
		SourceNotes notes = new SourceNotes(source);
		for (int i = 0; i < parsed.size(); i++) {
			DataType type = parsed.get(i);
			String name = type.getName();
			boolean isEdited = renamed || named && name.equals(cName(edited.getName()));
			DataType known = isEdited ? edited : existing(types, type);
			FunctionDefinition function = functionOf(type);
			if (function != null && !isEdited) {
				DataType other = existing(types, function);
				known = known == null ? other : known;
			}
			if (known instanceof FunctionDefinition && function != null) {
				type = function;
				parsed.set(i, type);
			}
			checkExpressible(type, known);
			notes.apply(type);
			if (known != null) {
				try {
					takeOver(type, known, renamed);
				}
				catch (Exception e) {
					throw new BridgeException("rejected", "Could not replace " +
						known.getPathName() + ": " + e.getMessage());
				}
				old.put(type, known);
			}
		}

		// Structures from analysis have fields at fixed places. Keep them that way.
		Set<DataType> loose = Collections.newSetFromMap(new IdentityHashMap<>());
		old.forEach((type, known) -> {
			if (known instanceof Structure structure && !structure.isPackingEnabled()) {
				loose.add(type);
			}
		});
		List<DataType> defined = new ArrayList<>();
		for (DataType type : parsed) {
			DataType stored;
			try {
				stored = types.addDataType(type, DataTypeConflictHandler.REPLACE_HANDLER);
			}
			catch (RuntimeException e) {
				throw new BridgeException("rejected",
					"Could not define " + type.getName() + ": " + e.getMessage());
			}
			if (stored instanceof Structure structure) {
				if (loose.contains(type)) {
					structure.setPackingEnabled(false);
				}
				if (!structure.isPackingEnabled()) {
					clearGaps(structure);
				}
			}
			defined.add(stored);
		}
		return defined;
	}

	private static List<DataType> read(DataTypeManager types, String source)
			throws BridgeException {
		CParser parser = new CParser(types, false, null);
		try {
			parser.parse(source);
		}
		catch (ghidra.app.util.cparser.C.ParseException e) {
			var found = e.currentToken == null ? null : e.currentToken.next;
			if (found == null) {
				throw new BridgeException("rejected", String.valueOf(e.getMessage()).trim());
			}
			// The parser's own message goes on to list every token it would have accepted.
			throw new BridgeException("rejected", found.kind == 0 ? "The text ends too early"
					: "Did not expect \"%s\" at line %d, column %d".formatted(found.image,
						found.beginLine, found.beginColumn));
		}
		catch (StackOverflowError | RuntimeException | ghidra.app.util.cparser.C.TokenMgrError e) {
			throw new BridgeException("rejected", "This is not C that can be read: " + e.getMessage());
		}
		if (!parser.didParseSucceed()) {
			throw new BridgeException("rejected", parser.getParseMessages().trim());
		}
		List<DataType> parsed = new ArrayList<>(parser.getComposites().values());
		parsed.addAll(parser.getEnums().values());
		parsed.addAll(parser.getTypes().values());
		parsed.removeIf(type -> kind(type) == null);
		return parsed;
	}

	/** The function type in {@code typedef int name(void)}, which defines both. */
	private static FunctionDefinition functionOf(DataType type) {
		return type instanceof TypeDef definition &&
			definition.getDataType() instanceof FunctionDefinition function &&
			function.getName().equals(type.getName()) ? function : null;
	}

	private static void checkExpressible(DataType type, DataType known) throws BridgeException {
		if (known instanceof TypeDef) {
			Settings settings = known.getDefaultSettings();
			for (TypeDefSettingsDefinition setting : known.getTypeDefSettingsDefinitions()) {
				if (setting.hasValue(settings)) {
					throw new BridgeException("rejected",
						known.getName() + " has special settings that C cannot express");
				}
			}
		}
		if (type instanceof TypeDef definition) {
			DataType target = definition.getDataType();
			while (target instanceof Pointer pointer && pointer.getDataType() != null) {
				target = pointer.getDataType();
			}
			if (!(target instanceof Composite) && target.getName().equals(type.getName()) &&
				functionOf(type) == null) {
				throw new BridgeException("rejected", type.getName() +
					" refers to another type with the same name, which C cannot express");
			}
		}
	}

	/** Puts a parsed type in the place of a known one, with what C has no words for. */
	private static void takeOver(DataType type, DataType known, boolean renamed) throws Exception {
		if (renamed) {
			known.setName(type.getName());
		}
		else if (!type.getName().equals(known.getName())) {
			type.setName(known.getName());
		}
		if (!type.getCategoryPath().equals(known.getCategoryPath())) {
			type.setCategoryPath(known.getCategoryPath());
		}
		if (type instanceof Composite && known instanceof Composite ||
			type instanceof Enum && known instanceof Enum) {
			type.setDescription(known.getDescription());
		}
		if (type instanceof EnumDataType values && known instanceof Enum) {
			values.setLength(Math.max(known.getLength(), values.getMinimumPossibleLength()));
		}
	}

	private static void clearGaps(Structure structure) {
		DataTypeComponent[] fields = structure.getDefinedComponents();
		for (int i = fields.length - 1; i >= 0; i--) {
			String name = fields[i].getFieldName();
			if (name != null && name.startsWith(GAP)) {
				structure.clearComponent(fields[i].getOrdinal());
			}
		}
	}

	/** The type that a parsed one is a new version of, if that is clear. */
	private static DataType existing(DataTypeManager types, DataType parsed) {
		List<DataType> found = new ArrayList<>();
		types.findDataTypes(parsed.getName(), found);
		found.removeIf(type -> !Objects.equals(kind(type), kind(parsed)));
		return found.size() == 1 ? found.get(0) : types.getDataType(parsed.getDataTypePath());
	}

	/** What the C parser drops or misreads: comments on members, and large enum values. */
	private static class SourceNotes {
		private static final String COMMENT = "\\s*(?://\\s*(.*?)|/\\*\\s*(.*?)\\s*\\*/)\\s*$";
		private static final Pattern FIELD = Pattern.compile(
			"(?:\\(\\s*\\*\\s*(\\w+)\\s*\\).*|(\\w+)\\s*(?:\\[[^\\]]*\\]\\s*)*(?::\\s*\\w+\\s*)?);" +
				COMMENT);
		private static final Pattern VALUE =
			Pattern.compile("^\\s*(\\w+)\\s*(?:=[^,/]*)?,?" + COMMENT);
		private static final Pattern OPENING =
			Pattern.compile("\\b(?:struct|union|enum)\\b\\s*(\\w+)?\\s*\\{");
		private static final Pattern CLOSING = Pattern.compile("^\\s*\\}\\s*(\\w+)?");
		private static final Pattern LITERAL =
			Pattern.compile("\\b(\\w+)\\s*=\\s*(0[xX][0-9a-fA-F]+|\\d+)[uUlL]*\\s*(?=[,}/\\r\\n])");

		private final Map<String, Map<String, String>> comments = new HashMap<>();
		private final Map<String, Long> literals = new HashMap<>();

		SourceNotes(String source) {
			Deque<Map<String, String>> open = new ArrayDeque<>();
			for (String line : source.split("\\R")) {
				Matcher opening = OPENING.matcher(line);
				Matcher closing = CLOSING.matcher(line);
				if (opening.find() && line.indexOf('}') < 0) {
					Map<String, String> members = new HashMap<>();
					open.push(members);
					if (opening.group(1) != null) {
						comments.put(opening.group(1), members);
					}
				}
				else if (closing.find() && !open.isEmpty()) {
					Map<String, String> members = open.pop();
					if (closing.group(1) != null) {
						comments.putIfAbsent(closing.group(1), members);
					}
				}
				else if (!open.isEmpty()) {
					Matcher field = FIELD.matcher(line);
					Matcher value = VALUE.matcher(line);
					if (field.find()) {
						put(open.peek(), field.group(1) == null ? field.group(2) : field.group(1),
							field.group(3), field.group(4));
					}
					else if (value.find()) {
						put(open.peek(), value.group(1), value.group(2), value.group(3));
					}
				}
			}
			Matcher literal = LITERAL.matcher(source + "\n");
			while (literal.find()) {
				String digits = literal.group(2);
				boolean hex = digits.length() > 1 && Character.toLowerCase(digits.charAt(1)) == 'x';
				try {
					literals.put(literal.group(1), hex
							? Long.parseUnsignedLong(digits.substring(2), 16)
							: Long.decode(digits));
				}
				catch (NumberFormatException e) {
					// Too large for any enum. The parser has its own answer to that.
				}
			}
		}

		private static void put(Map<String, String> members, String name, String line,
				String block) {
			members.put(name, line == null ? block : line);
		}

		void apply(DataType type) {
			Map<String, String> members = comments.getOrDefault(type.getName(), Map.of());
			if (type instanceof Composite composite) {
				for (DataTypeComponent field : composite.getDefinedComponents()) {
					field.setComment(members.get(field.getFieldName()));
				}
			}
			else if (type instanceof EnumDataType values) {
				Map<String, Long> all = new LinkedHashMap<>();
				for (String name : values.getNames()) {
					long value = values.getValue(name);
					Long literal = literals.get(name);
					all.put(name, value < 0 && literal != null ? literal : value);
				}
				all.keySet().forEach(values::remove);
				all.forEach((name, value) -> values.add(name, value, members.get(name)));
			}
		}
	}

	private JsonElement define(JsonObject p) throws Exception {
		Program program = session.requireEditable();
		DataType edited = has(p, "path") ? find(program, string(p, "path")) : null;
		return change(edited == null ? "Define Types" : "Edit Type", () -> {
			if (define(program, string(p, "source"), edited).isEmpty()) {
				throw new BridgeException("rejected",
					"Write at least one enum, typedef, or struct or union with a field. " +
						"Names that are built in cannot be redefined");
			}
		});
	}

	private JsonElement delete(JsonObject p) throws Exception {
		Program program = session.requireEditable();
		DataType type = find(program, string(p, "path"));
		return change("Delete Type", () -> {
			if (!program.getDataTypeManager().remove(type)) {
				throw new BridgeException("rejected", type.getName() + " cannot be deleted");
			}
		});
	}

	//==============================================================================================
	// Applying
	//==============================================================================================

	/** What {@link #apply} would change at an address, as text to edit. */
	private JsonElement typeAt(JsonObject p) throws BridgeException {
		Program program = session.requireProgram();
		Address address = address(program, string(p, "address"));
		JsonObject o = new JsonObject();
		Function function = program.getFunctionManager().getFunctionAt(address);
		o.addProperty("function", function != null);
		if (function != null) {
			String name = function.getName();
			String prototype = session.style().exactSignature(function);
			o.addProperty("text", NAME.matcher(name).matches() ? prototype
					: prototype.replace(name, "name"));
			return o;
		}
		if (program.getListing().getInstructionContaining(address) != null) {
			throw new BridgeException("rejected",
				"This is code. Go to the start of the function to change its signature");
		}
		Data data = program.getListing().getDefinedDataContaining(address);
		o.addProperty("text", data == null ? ""
				: session.style().exactType(data.getDataType()));
		return o;
	}

	private JsonElement apply(JsonObject p) throws Exception {
		Program program = session.requireEditable();
		Address address = address(program, string(p, "address"));
		String text = string(p, "text").trim();
		Function function = program.getFunctionManager().getFunctionAt(address);
		return change(function == null ? "Set Data Type" : "Set Signature", () -> {
			if (function != null) {
				applySignature(program, function, session.style().readSignature(function, text));
			}
			else {
				applyData(program, address, text);
			}
		});
	}

	private interface Reader<T> {
		T read(String text) throws Exception;
	}

	/** Ghidra knows types only by their names, and does not understand "const struct node *". */
	private static <T> T readC(String text, Reader<T> reader) throws Exception {
		String names = KEYWORDS.matcher(text).replaceAll("");
		try {
			return reader.read(text);
		}
		catch (Exception e) {
			if (names.equals(text)) {
				throw e;
			}
			return reader.read(names);
		}
	}

	static DataType parse(Program program, String text) throws BridgeException {
		DataTypeManager types = program.getDataTypeManager();
		try {
			return readC(IdaTypes.toGhidra(types, text),
				c -> new DataTypeParser(types, types, null, AllowedDataTypes.FIXED_LENGTH).parse(c));
		}
		catch (Exception e) {
			throw new BridgeException("rejected", e.getMessage() == null
					? "There is no type " + text
					: e.getMessage());
		}
	}

	static void applySignature(Program program, Function function, String text) throws Exception {
		String convention = IdaCode.wantedConvention(function, text);
		FunctionDefinitionDataType signature = readC(
			IdaTypes.toGhidra(program.getDataTypeManager(), IdaCode.withoutConvention(text)),
			c -> new FunctionSignatureParser(program.getDataTypeManager(), null)
					.parse(function.getSignature(), c));
		var command = new ApplyFunctionSignatureCmd(function.getEntryPoint(), signature,
			SourceType.USER_DEFINED, true, false, DataTypeConflictHandler.DEFAULT_HANDLER,
			FunctionRenameOption.RENAME);
		if (!command.applyTo(program)) {
			throw new BridgeException("rejected", command.getStatusMsg());
		}
		if (convention != null) {
			function.setCallingConvention(convention);
		}
	}

	static DataType applyData(Program program, Address address, String text) throws Exception {
		DataType type = parse(program, text);
		if (program.getListing().getInstructionContaining(address) != null) {
			throw new BridgeException("rejected", address + " is code, not data");
		}
		DataUtilities.createData(program, address, type, -1,
			DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
		return type;
	}
}
