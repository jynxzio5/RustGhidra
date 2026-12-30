package ghidra.rustbridge;

import static ghidra.rustbridge.Session.*;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.*;

import ghidra.app.plugin.assembler.*;
import ghidra.app.plugin.assembler.sleigh.sem.*;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.disassemble.DisassemblerMessageListener;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.util.IntPropertyMap;
import ghidra.rustbridge.BridgeServer.*;
import ghidra.util.task.TaskMonitor;

/**
 * Changes instructions and bytes, and writes changed copies of the program file. Every changed byte
 * keeps its original value in a property, so patches can be listed and taken back at any time.
 */
final class PatchTools {
	/** Projects have this name in them, so it stays as it was before the app became RustGhidra. */
	private static final String ORIGINALS = "rustGhidra.original";
	private static final int MOST_BYTES = 1 << 16;
	private static final int MOST_ROWS = 100_000;

	private final Session session;

	// Making an assembler takes seconds, and one serves a whole program. Used on the job lane.
	private Assembler assembler;
	private Program assemblerProgram;
	private final Encodings encodings = new Encodings();

	PatchTools(Session session) {
		this.session = session;
	}

	Map<String, Route> routes() {
		Map<String, Route> r = new HashMap<>();
		r.put("patch.at", new Route(Lane.QUERY, (p, m) -> patchable(p)));
		r.put("patch.prepare", new Route(Lane.JOB, (p, m) -> {
			assemblerFor(session.requireProgram());
			return JsonNull.INSTANCE;
		}));
		r.put("patch.apply", new Route(Lane.JOB, (p, m) -> apply(p)));
		r.put("patch.revert", new Route(Lane.JOB, (p, m) -> revert(p)));
		r.put("patches", new Route(Lane.QUERY, (p, m) -> list(session.requireProgram(),
			session.style())));
		r.put("patch.save", new Route(Lane.JOB, this::save));
		return r;
	}

	/** What is at an address now, as text to edit. */
	private JsonElement patchable(JsonObject p) throws BridgeException {
		Program program = session.requireProgram();
		Address address = address(program, string(p, "address"));
		CodeUnit unit = program.getListing().getCodeUnitContaining(address);
		if (unit == null || !hasBytes(program, address)) {
			throw new BridgeException("rejected", "There are no bytes to change at " + address);
		}
		JsonObject o = new JsonObject();
		o.addProperty("address", unit.getMinAddress().toString());
		if (unit instanceof Instruction instruction) {
			o.addProperty("assembly", instruction.toString());
		}
		int length = Math.min(unit.getLength(), 64);
		o.addProperty("bytes", spaced(hex(program, unit.getMinAddress(), length)));
		return o;
	}

	private static boolean hasBytes(Program program, Address address) {
		MemoryBlock block = program.getMemory().getBlock(address);
		return block != null && block.isInitialized();
	}

	private static String spaced(String hex) {
		return hex.replaceAll("(..)(?=.)", "$1 ");
	}

	//==============================================================================================
	// Changing bytes
	//==============================================================================================

	private JsonElement apply(JsonObject p) throws Exception {
		Program program = session.requireEditable();
		Address address = address(program, string(p, "address"));
		return change(program, "Patch", () -> patch(program, address, p));
	}

	private interface Change {
		String make() throws Exception;
	}

	private JsonElement change(Program program, String name, Change change) throws Exception {
		String message;
		boolean applied = false;
		int transaction = program.startTransaction(name);
		try {
			message = change.make();
			applied = true;
		}
		finally {
			program.endTransaction(transaction, applied);
		}
		session.changed(program);
		JsonObject o = new JsonObject();
		o.addProperty("message", message);
		return o;
	}

	/**
	 * Applies the "assembly" or "bytes" of a request inside the caller's transaction, and says what
	 * it did.
	 */
	String patch(Program program, Address address, JsonObject p) throws Exception {
		if (has(p, "assembly") == has(p, "bytes")) {
			throw new BridgeException("bad_request", "Give either assembly or bytes");
		}
		if (has(p, "bytes")) {
			byte[] bytes = parseBytes(string(p, "bytes"));
			write(program, address, bytes, null);
			return bytes.length + (bytes.length == 1 ? " byte" : " bytes") + " changed at " +
				address + warning(program, address, bytes.length);
		}
		Instruction old = program.getListing().getInstructionContaining(address);
		if (old != null && !old.getMinAddress().equals(address)) {
			throw new BridgeException("rejected",
				address + " is inside the instruction at " + old.getMinAddress());
		}
		if (!hasBytes(program, address)) {
			throw new BridgeException("rejected", "There are no bytes to change at " + address);
		}
		byte[] code = assemble(program, address, string(p, "assembly"));
		byte[] filler = null;
		try {
			filler = assemble(program, address, "NOP");
		}
		catch (BridgeException e) {
			// Not every processor has one. What is left over then stays as it is.
		}
		int replaced = write(program, address, code, filler);
		Instruction now = program.getListing().getInstructionAt(address);
		return "%s is now %s (%s)%s%s".formatted(address,
			now == null ? "changed" : now.toString(), spaced(HexFormat.of().formatHex(code)),
			replaced > 1 ? ". It took the place of " + replaced + " instructions" : "",
			warning(program, address, code.length));
	}

	private static String warning(Program program, Address start, int length) {
		String caution = caution(program, start, start.add(length - 1L));
		return caution == null ? "" : ". Careful: " + caution;
	}

	/** Why changed bytes may not work in a saved copy of the program file, or null. */
	private static String caution(Program program, Address start, Address end) {
		int pointer = program.getDefaultPointerSize();
		Address from = start;
		try {
			from = start.subtractNoWrap(2L * pointer);
		}
		catch (AddressOverflowException e) {
			// It starts right at the beginning of memory.
		}
		var relocations = program.getRelocationTable().getRelocations(new AddressSet(from, end));
		while (relocations.hasNext()) {
			Relocation relocation = relocations.next();
			boolean padding =
				relocation.getStatus() == Relocation.Status.SKIPPED && relocation.getType() == 0;
			// The length is only known where Ghidra has changed the bytes itself.
			int length = relocation.getLength() > 0 ? relocation.getLength() : pointer;
			if (!padding && relocation.getAddress().add(length - 1L).compareTo(start) >= 0) {
				return "the system writes an address here when it starts the program";
			}
		}
		for (Address at = start; at.compareTo(end) <= 0; at = at.next()) {
			if (fileOffset(program, at) < 0) {
				return "this memory is not part of the program file";
			}
			if (at.equals(end)) {
				break;
			}
		}
		return null;
	}

	/** Where a byte is in the file the program was imported from, or -1. */
	static long fileOffset(Program program, Address address) {
		Memory memory = program.getMemory();
		List<FileBytes> files = memory.getAllFileBytes();
		AddressSourceInfo source = memory.getAddressSourceInfo(address);
		if (source == null || files.isEmpty()) {
			return -1;
		}
		// A copy only has the first file.
		boolean first = source.getMemoryBlockSourceInfo()
				.getFileBytes()
				.filter(files.get(0)::equals)
				.isPresent();
		return first ? source.getFileOffset() : -1;
	}

	//==============================================================================================
	// Assembling
	//==============================================================================================

	private Assembler assemblerFor(Program program) {
		if (assembler == null || assemblerProgram != program) {
			assembler = Assemblers.getAssembler(program, encodings);
			assemblerProgram = program;
		}
		return assembler;
	}

	private static boolean isX86(Program program) {
		return program.getLanguage().getProcessor().toString().equals("x86");
	}

	/** Assembles instructions on separate lines, or separated by semicolons. */
	private byte[] assemble(Program program, Address address, String text) throws Exception {
		ByteArrayOutputStream code = new ByteArrayOutputStream();
		// Processors with more than one instruction set, such as ARM, keep the current one here.
		AssemblyPatternBlock context = AssemblyPatternBlock
				.fromRegisterValue(program.getProgramContext().getDisassemblyContext(address))
				.fillMask();
		for (String line : text.split("[;\\r\\n]+")) {
			if (!line.isBlank()) {
				code.write(assembleLine(program, address.addNoWrap(code.size()), line.trim(),
					context));
			}
		}
		if (code.size() == 0) {
			throw new BridgeException("rejected", "Write an instruction");
		}
		return code.toByteArray();
	}

	private byte[] assembleLine(Program program, Address address, String line,
			AssemblyPatternBlock context) throws Exception {
		Assembler assembler = assemblerFor(program);
		encodings.prepare(program, address, line);
		String spelled = spell(program, line);
		for (String attempt : new LinkedHashSet<>(List.of(line, spelled))) {
			try {
				return assembler.assembleLine(address, attempt, context);
			}
			catch (AssemblySyntaxException e) {
				// Try the next spelling.
			}
			catch (AssemblySemanticException | AssemblySelectionError e) {
				throw new BridgeException("rejected", "\"" + line +
					"\" cannot be encoded here. An operand may be too large or too far away");
			}
		}
		int memory = spelled.indexOf('[');
		if (isX86(program) && memory > 0 && !spelled.contains(" ptr ")) {
			// "MOV RAX,[RCX]" can only mean eight bytes. "MOV [RCX],1" could mean anything.
			List<byte[]> meanings = new ArrayList<>();
			for (String size : SIZES) {
				String attempt =
					spelled.substring(0, memory) + size + " ptr " + spelled.substring(memory);
				try {
					meanings.add(assembler.assembleLine(address, attempt, context));
				}
				catch (AssemblySyntaxException | AssemblySemanticException |
						AssemblySelectionError e) {
					// Not this size.
				}
			}
			if (meanings.size() == 1) {
				return meanings.get(0);
			}
			if (meanings.size() > 1) {
				throw new BridgeException("rejected", "\"" + line +
					"\" does not say how many bytes. Write for example \"dword ptr [\"");
			}
		}
		throw new BridgeException("rejected", "\"" + line + "\" is not an instruction of this " +
			"processor, or not written the way the listing writes it");
	}

	static final List<String> SIZES =
		List.of("byte", "word", "dword", "qword", "tbyte", "xmmword", "ymmword", "zmmword");
	private static final Pattern WORD = Pattern.compile("0[xX][0-9a-fA-F]+|[A-Za-z_][\\w.$@?]*");

	/** The assembler only knows words the way the listing writes them. */
	private static String spell(Program program, String line) {
		boolean upper = isX86(program);
		String known = upper ? IdaAssembly.toGhidra(program, line) : line;
		return WORD.matcher(known).replaceAll(match -> {
			String word = match.group();
			String lower = word.toLowerCase(Locale.ROOT);
			boolean keep = program.getSymbolTable().getSymbols(word).hasNext();
			boolean always = lower.startsWith("0x") || lower.equals("ptr") || SIZES.contains(lower);
			return Matcher.quoteReplacement(keep ? word
					: upper && !always ? word.toUpperCase(Locale.ROOT) : lower);
		});
	}

	/** Chooses between the ways to encode an instruction. */
	private static class Encodings extends AssemblySelector {
		private byte[] current = {};
		private boolean x86;
		private boolean nop;

		void prepare(Program program, Address address, String line) {
			nop = line.toLowerCase(Locale.ROOT).startsWith("nop");
			x86 = isX86(program) && program.getDefaultPointerSize() >= 4;
			byte[] bytes = new byte[16];
			try {
				int read = program.getMemory().getBytes(address, bytes);
				current = Arrays.copyOf(bytes, read);
			}
			catch (MemoryAccessException e) {
				current = new byte[0];
			}
		}

		@Override
		public Selection select(AssemblyResolutionResults results, AssemblyPatternBlock context)
				throws AssemblySemanticException {
			AssemblyResolvedPatterns best = null;
			for (AssemblyResolvedPatterns one : filterCompatibleAndSort(results, context)) {
				byte[] bytes = one.getInstruction().fillMask().getVals();
				if (x86 && (isShortBranch(bytes) || nop && isHint(bytes))) {
					continue;
				}
				if (current.length >= bytes.length &&
					Arrays.equals(current, 0, bytes.length, bytes, 0, bytes.length)) {
					best = one;
					break;
				}
				best = best == null ? one : best;
			}
			if (best == null) {
				throw new AssemblySemanticException(Set.of());
			}
			return new Selection(best.getInstruction().fillMask(), best.getContext());
		}

		/** Ghidra shows some of these as NOP, but newer processors give them a meaning. */
		private static boolean isHint(byte[] bytes) {
			for (int i = 0; i + 1 < bytes.length && i < 4; i++) {
				if (bytes[i] == 0x0f) {
					return bytes[i + 1] >= 0x18 && bytes[i + 1] < 0x1f;
				}
			}
			return false;
		}

		/**
		 * Branches with an operand size prefix. Ghidra reads them as shorter, but Intel processors
		 * ignore the prefix in 64-bit code, and in 32-bit code they cut the address to 16 bits.
		 */
		private static boolean isShortBranch(byte[] bytes) {
			boolean prefixed = false;
			for (int i = 0; i < bytes.length; i++) {
				int b = bytes[i] & 0xff;
				if (b == 0x66) {
					prefixed = true;
				}
				else if (b != 0xf2 && b != 0xf3 && b != 0x67 && (b & 0xf0) != 0x40) {
					int next = i + 1 < bytes.length ? bytes[i + 1] & 0xff : 0;
					return prefixed && (b >= 0x70 && b <= 0x7f || b >= 0xe0 && b <= 0xe3 ||
						b == 0xe8 || b == 0xe9 || b == 0xeb || b == 0xc2 || b == 0xc3 ||
						b == 0x0f && next >= 0x80 && next <= 0x8f ||
						b == 0xff && ((next >> 3 & 7) == 2 || (next >> 3 & 7) == 4));
				}
			}
			return false;
		}
	}

	private static byte[] parseBytes(String text) throws BridgeException {
		String digits = text.replaceAll("0[xX]|[\\s,]", "");
		if (digits.isEmpty() || digits.length() % 2 != 0 || !digits.matches("[0-9a-fA-F]+")) {
			throw new BridgeException("rejected",
				"Write bytes as pairs of hexadecimal digits, such as 90 90 c3");
		}
		if (digits.length() / 2 > MOST_BYTES) {
			throw new BridgeException("rejected", "At most " + MOST_BYTES + " bytes at a time");
		}
		return HexFormat.of().parseHex(digits);
	}

	/**
	 * Writes bytes. Code they touch is read again, and where a filler is given, the rest of
	 * instructions that were only partly overwritten is filled with it. Returns how many
	 * instructions were there before.
	 */
	private static int write(Program program, Address address, byte[] bytes, byte[] filler)
			throws Exception {
		Memory memory = program.getMemory();
		Listing listing = program.getListing();
		MemoryBlock block = memory.getBlock(address);
		if (block == null || !block.isInitialized()) {
			throw new BridgeException("rejected", "There are no bytes to change at " + address);
		}
		Address end;
		try {
			end = address.addNoWrap(bytes.length - 1L);
		}
		catch (AddressOverflowException e) {
			end = null;
		}
		if (end == null || !block.contains(end)) {
			throw new BridgeException("rejected",
				"This does not fit before the end of " + block.getName());
		}
		AddressSet code = new AddressSet();
		int instructions = 0;
		Instruction first = listing.getInstructionContaining(address);
		Instruction next = first != null ? first : listing.getInstructionAfter(address);
		while (next != null && next.getMinAddress().compareTo(end) <= 0) {
			code.add(next.getMinAddress(), next.getMaxAddress());
			instructions++;
			next = listing.getInstructionAfter(next.getMaxAddress());
		}
		if (filler != null && !code.isEmpty() && code.getMaxAddress().compareTo(end) > 0) {
			int left = (int) code.getMaxAddress().subtract(end);
			if (left % filler.length == 0) {
				int written = bytes.length;
				bytes = Arrays.copyOf(bytes, written + left);
				for (int i = written; i < bytes.length; i++) {
					bytes[i] = filler[(i - written) % filler.length];
				}
				end = code.getMaxAddress();
			}
		}
		if (filler != null) {
			// Someone who writes an instruction over data or unknown bytes wants code there.
			code.add(address, end);
		}
		AddressSet touched = new AddressSet(code);
		touched.add(address, end);

		AddressSet cleared = new AddressSet(code);
		List<Replaced> old = Replaced.in(program, touched);
		Set<Replaced> original = new HashSet<>(old);
		for (Replaced piece : old) {
			if (isPatched(program, piece.range()) && !piece.outlivesItsBytes()) {
				original.remove(piece);
			}
		}
		byte[] present = new byte[bytes.length];
		memory.getBytes(address, present);
		boolean changes = !Arrays.equals(bytes, present);
		remember(program, address, bytes);
		List<Replaced> back =
			returning(program, touched.getMinAddress(), touched.getMaxAddress());
		for (Replaced piece : back) {
			if (!piece.isDataThere(program)) {
				for (CodeUnit unit : unitsIn(listing, piece.range())) {
					cleared.add(unit.getMinAddress(), unit.getMaxAddress());
				}
			}
		}
		for (AddressRange range : cleared) {
			listing.clearCodeUnits(range.getMinAddress(), range.getMaxAddress(), false);
		}
		memory.setBytes(address, bytes);
		Replaced.Reader reader = (from, to) -> read(program, from, to);
		AddressSet left = new AddressSet(cleared);
		for (Replaced piece : back) {
			piece.restore(program, reader);
			piece.forget(program);
			left.delete(piece.range());
		}
		for (AddressRange range : left) {
			read(program, range.getMinAddress(), range.getMaxAddress());
		}
		for (Replaced piece : old) {
			if (back.stream().anyMatch(other -> other.range().intersects(piece.range()))) {
				continue;
			}
			if (piece.isReadTheSame(program)) {
				piece.restore(program, reader);
				continue;
			}
			boolean affected = changes && cleared.intersects(piece.range());
			if (!affected && !isPatched(program, piece.range())) {
				// For example the same bytes, which are now read as code. That is not a patch.
				continue;
			}
			if (original.contains(piece)) {
				piece.keep(program);
			}
			piece.handOver(program);
		}
		// A new instruction can reach into bytes that nothing was known about.
		for (AddressRange range : cleared) {
			Address last = range.getMaxAddress();
			Instruction made = listing.getInstructionContaining(last);
			if (made != null && made.getMaxAddress().compareTo(last) > 0) {
				Replaced.unknown(last.next(), made.getMaxAddress()).keep(program);
			}
		}
		return instructions;
	}

	/**
	 * What comes back with the bytes that are written now: everything around there that has all of
	 * its original bytes again, unless an instruction that is still patched reaches into it.
	 */
	private static List<Replaced> returning(Program program, Address from, Address to) {
		List<Replaced> found = Replaced.kept(program, from, to);
		for (boolean forward : new boolean[] { false, true }) {
			Replaced last = found.isEmpty() ? null : forward ? found.getLast() : found.getFirst();
			while (last != null && !isPatched(program, last.range())) {
				Address next = forward ? last.range().getMaxAddress().next()
						: last.range().getMinAddress().previous();
				List<Replaced> more =
					next == null ? List.of() : Replaced.kept(program, next, next);
				last = more.isEmpty() ? null : more.getFirst();
				if (last != null) {
					found.add(forward ? found.size() : 0, last);
				}
			}
		}
		List<Replaced> back = new ArrayList<>();
		for (Replaced piece : found) {
			List<CodeUnit> units = unitsIn(program.getListing(), piece.range());
			if (isPatched(program, piece.range()) || units.stream()
					.anyMatch(unit -> isPatched(program, unit.getMinAddress(),
						unit.getMaxAddress()))) {
				continue;
			}
			if (!piece.isDataThere(program) &&
				units.stream().anyMatch(unit -> unit instanceof Data data && data.isDefined())) {
				// The user has made something else of it since.
				piece.forget(program);
				continue;
			}
			back.add(piece);
		}
		return back;
	}

	private static List<CodeUnit> unitsIn(Listing listing, AddressRange range) {
		List<CodeUnit> units = new ArrayList<>();
		CodeUnit unit = listing.getCodeUnitContaining(range.getMinAddress());
		while (unit != null && unit.getMinAddress().compareTo(range.getMaxAddress()) <= 0) {
			units.add(unit);
			unit = listing.getCodeUnitAfter(unit.getMaxAddress());
		}
		return units;
	}

	/** Reads code again after its bytes have changed. */
	private static void read(Program program, Address from, Address to) {
		Listing listing = program.getListing();
		Disassembler disassembler = Disassembler.getDisassembler(program, TaskMonitor.DUMMY,
			DisassemblerMessageListener.IGNORE);
		Address at = from;
		// Each run picks up where the last one stopped, for example after a return.
		while (at != null && at.compareTo(to) <= 0) {
			if (listing.getInstructionContaining(at) == null) {
				disassembler.disassemble(at, new AddressSet(at, to));
			}
			Instruction made = listing.getInstructionContaining(at);
			at = made == null ? at.next() : made.getMaxAddress().next();
		}
	}

	//==============================================================================================
	// Original bytes
	//==============================================================================================

	private static void remember(Program program, Address address, byte[] bytes) throws Exception {
		var properties = program.getUsrPropertyManager();
		IntPropertyMap originals = properties.getIntPropertyMap(ORIGINALS);
		if (originals == null) {
			originals = properties.createIntPropertyMap(ORIGINALS);
		}
		byte[] now = new byte[bytes.length];
		program.getMemory().getBytes(address, now);
		for (int i = 0; i < bytes.length; i++) {
			Address at = address.add(i);
			int original = originals.hasProperty(at) ? originals.getInt(at) : now[i] & 0xff;
			if (original == (bytes[i] & 0xff)) {
				originals.remove(at);
			}
			else {
				originals.add(at, original);
			}
		}
	}

	private static boolean isPatched(Program program, AddressRange range) {
		return isPatched(program, range.getMinAddress(), range.getMaxAddress());
	}

	static boolean isPatched(Program program, Address start, Address end) {
		IntPropertyMap originals = program.getUsrPropertyManager().getIntPropertyMap(ORIGINALS);
		return originals != null && originals.intersects(start, end);
	}

	/** Neighbouring changed bytes make one row. */
	static JsonObject list(Program program, Style style) throws Exception {
		JsonArray rows = new JsonArray();
		boolean truncated = false;
		IntPropertyMap originals = program.getUsrPropertyManager().getIntPropertyMap(ORIGINALS);
		if (originals != null) {
			AddressIterator addresses = originals.getPropertyIterator();
			Address start = null;
			Address last = null;
			StringBuilder original = new StringBuilder();
			while (addresses.hasNext()) {
				Address at = addresses.next();
				if (start != null && !at.equals(last.next())) {
					rows.add(row(program, start, last, original, style));
					start = null;
				}
				if (start == null) {
					if (rows.size() == MOST_ROWS) {
						truncated = true;
						break;
					}
					start = at;
					original.setLength(0);
				}
				original.append("%02x".formatted(originals.getInt(at)));
				last = at;
			}
			if (start != null) {
				rows.add(row(program, start, last, original, style));
			}
		}
		JsonObject o = new JsonObject();
		o.add("rows", rows);
		o.addProperty("truncated", truncated);
		return o;
	}

	private static JsonObject row(Program program, Address start, Address last,
			StringBuilder original, Style style) {
		JsonObject o = new JsonObject();
		int length = (int) last.subtract(start) + 1;
		o.addProperty("address", start.toString());
		o.addProperty("length", length);
		o.addProperty("original", spaced(original.toString()));
		o.addProperty("patched", spaced(hex(program, start, length)));
		CodeUnit unit = program.getListing().getCodeUnitContaining(start);
		o.addProperty("text", unit == null ? "" : style.line(unit));
		Function function = program.getFunctionManager().getFunctionContaining(start);
		o.addProperty("function", function == null ? "" : style.name(function));
		o.addProperty("caution", caution(program, start, last));
		return o;
	}

	/** Puts the original bytes back for the row of {@link #list} that starts at an address. */
	private JsonElement revert(JsonObject p) throws Exception {
		Program program = session.requireEditable();
		String start = address(program, string(p, "address")).toString();
		for (JsonElement row : list(program, Style.GHIDRA).getAsJsonArray("rows")) {
			JsonObject patch = row.getAsJsonObject();
			if (patch.get("address").getAsString().equals(start)) {
				byte[] bytes = parseBytes(patch.get("original").getAsString());
				return change(program, "Revert Patch", () -> {
					write(program, address(program, start), bytes, null);
					return "The original bytes are back at " + start;
				});
			}
		}
		throw new BridgeException("not_found", "There is no patch at " + start);
	}

	//==============================================================================================
	// Saving
	//==============================================================================================

	/** Writes the program file as it was imported, with the changed bytes in it. */
	private JsonElement save(JsonObject p, TaskMonitor monitor) throws Exception {
		Program program = session.requireProgram();
		File file = Session.newFile(program, p);
		List<FileBytes> files = program.getMemory().getAllFileBytes();
		if (files.isEmpty()) {
			throw new BridgeException("rejected",
				"The project does not have the original file of this program");
		}
		// If this fails halfway, a file that is there already must not suffer.
		File unfinished = File.createTempFile("patched", null, file.getAbsoluteFile().getParentFile());
		try {
			writeFile(program, files.get(0), unfinished, monitor);
			Files.move(unfinished.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING);
		}
		finally {
			Files.deleteIfExists(unfinished.toPath());
		}
		if (Session.imported(program).canExecute()) {
			file.setExecutable(true);
		}
		JsonObject o = list(program, Style.GHIDRA);
		o.addProperty("file", file.toString());
		o.addProperty("missing", missing(program, file));
		return o;
	}

	/**
	 * Writes the imported file with the bytes that are in memory now. Ghidra has an exporter for this,
	 * but it copies one byte at a time, which takes long for a large file.
	 */
	private static void writeFile(Program program, FileBytes source, File file, TaskMonitor monitor)
			throws Exception {
		try (RandomAccessFile out = new RandomAccessFile(file, "rw")) {
			byte[] buffer = new byte[1 << 20];
			for (long at = 0; at < source.getSize(); at += buffer.length) {
				monitor.checkCancelled();
				int count = (int) Math.min(buffer.length, source.getSize() - at);
				source.getModifiedBytes(at, buffer, 0, count);
				out.write(buffer, 0, count);
			}
			// Loading the program changed these, not the user.
			Iterator<Relocation> relocations = program.getRelocationTable().getRelocations();
			while (relocations.hasNext()) {
				Relocation relocation = relocations.next();
				byte[] original = relocation.getBytes();
				AddressSourceInfo place =
					program.getMemory().getAddressSourceInfo(relocation.getAddress());
				if (original == null || place == null || place.getFileOffset() < 0 ||
					relocation.getStatus() != Relocation.Status.APPLIED &&
						relocation.getStatus() != Relocation.Status.APPLIED_OTHER) {
					continue;
				}
				Address last = place.getMemoryBlockSourceInfo().getMaxAddress();
				out.seek(place.getFileOffset());
				out.write(original, 0, (int) Math.min(original.length,
					last.subtract(relocation.getAddress()) + 1));
			}
		}
	}

	/** Counts the changed bytes that did not get into a written copy. */
	private static int missing(Program program, File file) throws Exception {
		IntPropertyMap originals = program.getUsrPropertyManager().getIntPropertyMap(ORIGINALS);
		if (originals == null) {
			return 0;
		}
		int missing = 0;
		try (RandomAccessFile written = new RandomAccessFile(file, "r")) {
			AddressIterator addresses = originals.getPropertyIterator();
			while (addresses.hasNext()) {
				Address at = addresses.next();
				long offset = fileOffset(program, at);
				if (offset >= 0) {
					written.seek(offset);
				}
				if (offset < 0 || written.read() != (program.getMemory().getByte(at) & 0xff)) {
					missing++;
				}
			}
		}
		return missing;
	}
}
