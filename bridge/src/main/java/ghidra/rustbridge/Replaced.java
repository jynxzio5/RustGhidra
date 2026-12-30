package ghidra.rustbridge;

import java.util.*;

import com.google.gson.*;

import ghidra.program.model.address.*;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.StringPropertyMap;

/**
 * What was known about one piece of a program before a patch: the references of an instruction, such
 * as those that give stack variables their names, or the type of data. Ghidra forgets all of that
 * when code is replaced. This keeps it in the program, to put it back together with the bytes.
 */
final class Replaced {
	/** Projects have this name in them, so it stays as it was before the app became RustGhidra. */
	private static final String BEFORE = "rustGhidra.before";
	private static final int MOST_BYTES = 1 << 16;

	private final Address start;
	private final Address end;
	private final JsonObject known;
	/** The bytes, and how the operands were written. Null if this comes from an earlier patch. */
	private final byte[] bytes;
	private final List<String> operands;

	private Replaced(Address start, int length, JsonObject known, byte[] bytes,
			List<String> operands) {
		this.start = start;
		this.end = start.add(length - 1L);
		this.known = known;
		this.bytes = bytes;
		this.operands = operands;
	}

	AddressRange range() {
		return new AddressRangeImpl(start, end);
	}

	//==============================================================================================
	// Reading
	//==============================================================================================

	/** Bytes that nothing is known about. */
	static Replaced unknown(Address start, Address end) {
		int length = (int) end.subtract(start) + 1;
		JsonObject known = new JsonObject();
		known.addProperty("length", length);
		known.add("references", new JsonArray());
		return new Replaced(start, length, known, null, List.of());
	}

	/** What is known about these addresses. */
	static List<Replaced> in(Program program, AddressSetView addresses) throws Exception {
		Listing listing = program.getListing();
		List<Replaced> found = new ArrayList<>();
		Address done = null;
		for (AddressRange range : addresses) {
			Address at = range.getMinAddress();
			while (at != null && at.compareTo(range.getMaxAddress()) <= 0) {
				CodeUnit unit = listing.getCodeUnitContaining(at);
				if (unit == null) {
					break;
				}
				Address last = unit.getMaxAddress();
				if (done == null || unit.getMinAddress().compareTo(done) > 0) {
					if (unit instanceof Data data && !data.isDefined()) {
						// One piece for all bytes in a row that nothing is known about.
						Data next = listing.getDefinedDataAfter(last);
						Instruction code = listing.getInstructionAfter(last);
						last = range.getMaxAddress();
						for (CodeUnit other : Arrays.asList(next, code)) {
							if (other != null && other.getMinAddress().compareTo(last) <= 0) {
								last = other.getMinAddress().previous();
							}
						}
					}
					long length = last.subtract(unit.getMinAddress()) + 1;
					if (length <= MOST_BYTES) {
						found.add(read(program, unit, (int) length));
					}
					done = last;
				}
				at = last.next();
			}
		}
		return found;
	}

	private static Replaced read(Program program, CodeUnit unit, int length) throws Exception {
		Address start = unit.getMinAddress();
		JsonObject known = new JsonObject();
		known.addProperty("length", length);
		List<String> operands = new ArrayList<>();
		if (unit instanceof Instruction instruction) {
			known.addProperty("kind", "code");
			for (int i = 0; i < instruction.getNumOperands(); i++) {
				operands.add(instruction.getDefaultOperandRepresentation(i));
			}
			if (instruction.getFlowOverride() != FlowOverride.NONE) {
				known.addProperty("flow", instruction.getFlowOverride().name());
			}
			// Going on somewhere else is a reference. Not going on at all is not.
			if (instruction.isFallThroughOverridden() && instruction.getFallThrough() == null) {
				known.addProperty("stops", true);
			}
			JsonArray equates = new JsonArray();
			for (Equate equate : program.getEquateTable().getEquates(start)) {
				for (EquateReference use : equate.getReferences(start)) {
					JsonObject o = new JsonObject();
					o.addProperty("name", equate.getName());
					o.addProperty("value", equate.getValue());
					o.addProperty("operand", use.getOpIndex());
					o.addProperty("hash", use.getDynamicHashValue());
					equates.add(o);
				}
			}
			known.add("equates", equates);
		}
		else if (unit instanceof Data data && data.isDefined()) {
			known.addProperty("kind", "data");
			known.addProperty("type", program.getDataTypeManager().getID(data.getDataType()));
		}
		JsonArray references = new JsonArray();
		ReferenceManager manager = program.getReferenceManager();
		AddressSet all = new AddressSet(start, start.add(length - 1L));
		for (Address from : manager.getReferenceSourceIterator(all, true)) {
			for (Reference reference : manager.getReferencesFrom(from)) {
				references.add(write(reference, (int) from.subtract(start)));
			}
		}
		known.add("references", references);
		byte[] bytes = new byte[length];
		program.getMemory().getBytes(start, bytes);
		return new Replaced(start, length, known, bytes, operands);
	}

	private static JsonArray place(Address address) {
		JsonArray a = new JsonArray();
		a.add(address.getAddressSpace().getSpaceID());
		a.add(address.getOffset());
		return a;
	}

	private static Address place(Program program, JsonElement place) {
		JsonArray a = place.getAsJsonArray();
		return program.getAddressFactory().getAddress(a.get(0).getAsInt(), a.get(1).getAsLong());
	}

	private static JsonObject write(Reference reference, int from) {
		JsonObject o = new JsonObject();
		o.addProperty("from", from);
		o.addProperty("operand", reference.getOperandIndex());
		o.addProperty("type", reference.getReferenceType().getValue());
		o.addProperty("source", reference.getSource().name());
		o.addProperty("primary", reference.isPrimary());
		o.add("to", place(reference.getToAddress()));
		if (reference instanceof OffsetReference offset) {
			o.add("to", place(offset.getBaseAddress()));
			o.addProperty("offset", offset.getOffset());
		}
		else if (reference instanceof ShiftedReference shifted) {
			o.addProperty("shift", shifted.getShift());
		}
		if (reference.getSymbolID() >= 0) {
			o.addProperty("symbol", reference.getSymbolID());
		}
		return o;
	}

	//==============================================================================================
	// Keeping
	//==============================================================================================

	/** Remembers this in the program, unless something is remembered for the same place. */
	void keep(Program program) throws Exception {
		StringPropertyMap map = map(program);
		if (map == null) {
			map = program.getUsrPropertyManager().createStringPropertyMap(BEFORE);
		}
		List<Replaced> earlier = kept(program, start, end);
		if (earlier.isEmpty()) {
			map.add(start, known.toString());
		}
		else if (!known.has("kind")) {
			// Bytes that nothing was known about do not have to stay together.
			AddressSet rest = new AddressSet(range());
			earlier.forEach(piece -> rest.delete(piece.range()));
			for (AddressRange range : rest) {
				map.add(range.getMinAddress(),
					unknown(range.getMinAddress(), range.getMaxAddress()).known.toString());
			}
		}
	}

	void forget(Program program) {
		map(program).remove(start);
	}

	private static StringPropertyMap map(Program program) {
		return program.getUsrPropertyManager().getStringPropertyMap(BEFORE);
	}

	/** What earlier patches replaced anywhere between two addresses. */
	static List<Replaced> kept(Program program, Address from, Address to) {
		List<Replaced> found = new ArrayList<>();
		StringPropertyMap map = map(program);
		if (map == null) {
			return found;
		}
		// These never overlap, so only the last one before the range can reach into it.
		Address before = map.getPreviousPropertyAddress(from);
		if (before != null && before.getAddressSpace().equals(from.getAddressSpace())) {
			Replaced one = parse(before, map.getString(before));
			if (one.end.compareTo(from) >= 0) {
				found.add(one);
			}
		}
		for (Address at : map.getPropertyIterator(from, to)) {
			found.add(parse(at, map.getString(at)));
		}
		return found;
	}

	private static Replaced parse(Address start, String text) {
		JsonObject known = JsonParser.parseString(text).getAsJsonObject();
		return new Replaced(start, known.get("length").getAsInt(), known, null, List.of());
	}

	//==============================================================================================
	// Putting back
	//==============================================================================================

	/**
	 * Other bytes are other instructions, but data stays what it is when a patch changes its value.
	 * What it refers to can come from the value, so that is left out.
	 */
	boolean outlivesItsBytes() {
		if (isCode()) {
			return false;
		}
		known.remove("references");
		return true;
	}

	private boolean isCode() {
		return known.has("kind") && known.get("kind").getAsString().equals("code");
	}

	/** Whether this is data that is still there. */
	boolean isDataThere(Program program) {
		Data data = program.getListing().getDefinedDataAt(start);
		return data != null && known.has("type") && data.getMaxAddress().equals(end) &&
			program.getDataTypeManager().getID(data.getDataType()) == known.get("type").getAsLong();
	}

	/** Whether the same instruction is still there. */
	boolean isReadTheSame(Program program) throws Exception {
		Instruction instruction = program.getListing().getInstructionAt(start);
		return instruction != null && instruction.getMaxAddress().equals(end) &&
			Arrays.equals(bytes, instruction.getBytes());
	}

	/** Makes everything as it was. The bytes have to be back already. */
	void restore(Program program, Reader reader) throws Exception {
		Listing listing = program.getListing();
		if (!isCode()) {
			if (!isDataThere(program)) {
				listing.clearCodeUnits(start, end, false);
				DataType type = known.has("type")
						? program.getDataTypeManager().getDataType(known.get("type").getAsLong())
						: null;
				if (type != null) {
					listing.createData(start, type, (int) end.subtract(start) + 1);
				}
			}
		}
		else {
			Instruction instruction = listing.getInstructionAt(start);
			if (instruction == null || !instruction.getMaxAddress().equals(end)) {
				listing.clearCodeUnits(start, end, false);
				reader.disassemble(start, end);
				instruction = listing.getInstructionAt(start);
			}
			if (instruction == null || !instruction.getMaxAddress().equals(end)) {
				return;
			}
			if (known.has("flow")) {
				instruction.setFlowOverride(FlowOverride.valueOf(known.get("flow").getAsString()));
			}
			restoreEquates(program);
		}
		if (!known.has("references")) {
			return;
		}
		program.getReferenceManager().removeAllReferencesFrom(start, end);
		for (JsonElement reference : known.getAsJsonArray("references")) {
			JsonObject o = reference.getAsJsonObject();
			add(program, o, RefTypeFactory.get(o.get("type").getAsByte()));
		}
		if (known.has("stops")) {
			listing.getInstructionAt(start).setFallThrough(null);
		}
	}

	/** Reads code again that was cleared. */
	interface Reader {
		void disassemble(Address from, Address to) throws Exception;
	}

	private void restoreEquates(Program program) throws Exception {
		EquateTable table = program.getEquateTable();
		for (JsonElement one : known.getAsJsonArray("equates")) {
			JsonObject o = one.getAsJsonObject();
			Equate equate = table.getEquate(o.get("name").getAsString());
			if (equate == null) {
				equate = table.createEquate(o.get("name").getAsString(),
					o.get("value").getAsLong());
			}
			if (equate.getValue() != o.get("value").getAsLong()) {
				continue;
			}
			if (o.get("operand").getAsInt() >= 0) {
				equate.addReference(start, o.get("operand").getAsInt());
			}
			else {
				equate.addReference(o.get("hash").getAsLong(), start);
			}
		}
	}

	/** An operand that a changed instruction still has means the same as before. */
	void handOver(Program program) throws Exception {
		Instruction now = program.getListing().getInstructionAt(start);
		if (now == null) {
			return;
		}
		ReferenceManager manager = program.getReferenceManager();
		for (int i = 0; i < Math.min(operands.size(), now.getNumOperands()); i++) {
			if (!operands.get(i).equals(now.getDefaultOperandRepresentation(i))) {
				continue;
			}
			List<JsonObject> same = new ArrayList<>();
			for (JsonElement reference : known.getAsJsonArray("references")) {
				JsonObject o = reference.getAsJsonObject();
				if (o.get("operand").getAsInt() == i &&
					RefTypeFactory.get(o.get("type").getAsByte()).isData()) {
					same.add(o);
				}
			}
			Reference[] made = manager.getReferencesFrom(start, i);
			if (same.isEmpty() || Arrays.stream(made).anyMatch(r -> r.getReferenceType().isFlow())) {
				continue;
			}
			for (Reference reference : made) {
				manager.delete(reference);
			}
			for (JsonObject o : same) {
				Address to = place(program, o.get("to"));
				add(program, o, to.isStackAddress()
						? RefTypeFactory.getDefaultStackRefType(now, i)
						: to.isMemoryAddress()
								? RefTypeFactory.getDefaultMemoryRefType(now, i, to, true)
								: RefTypeFactory.get(o.get("type").getAsByte()));
			}
		}
	}

	private void add(Program program, JsonObject o, RefType type) throws Exception {
		ReferenceManager manager = program.getReferenceManager();
		Address from = start.add(o.get("from").getAsInt());
		Address to = place(program, o.get("to"));
		int operand = o.get("operand").getAsInt();
		SourceType source = SourceType.valueOf(o.get("source").getAsString());
		Reference made;
		if (to.isExternalAddress()) {
			Symbol symbol = program.getSymbolTable().getPrimarySymbol(to);
			ExternalLocation location =
				symbol == null ? null : program.getExternalManager().getExternalLocation(symbol);
			if (location == null) {
				return;
			}
			made = manager.addExternalReference(from, operand, location, source, type);
		}
		else if (to.isStackAddress()) {
			made = manager.addStackReference(from, operand, (int) to.getOffset(), type, source);
		}
		else if (to.isRegisterAddress()) {
			made = manager.addRegisterReference(from, operand, program.getRegister(to), type,
				source);
		}
		else if (o.has("offset")) {
			made = manager.addOffsetMemReference(from, to, true, o.get("offset").getAsLong(), type,
				source, operand);
		}
		else if (o.has("shift")) {
			made = manager.addShiftedMemReference(from, to, o.get("shift").getAsInt(), type, source,
				operand);
		}
		else {
			made = manager.addMemoryReference(from, to, type, source, operand);
		}
		if (made == null) {
			return;
		}
		if (made.isPrimary() != o.get("primary").getAsBoolean()) {
			manager.setPrimary(made, o.get("primary").getAsBoolean());
		}
		Symbol symbol =
			o.has("symbol") ? program.getSymbolTable().getSymbol(o.get("symbol").getAsLong()) : null;
		if (symbol != null && symbol.getAddress().equals(made.getToAddress())) {
			manager.setAssociation(symbol, made);
		}
	}
}
