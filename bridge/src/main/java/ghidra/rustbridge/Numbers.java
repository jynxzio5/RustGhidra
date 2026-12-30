package ghidra.rustbridge;

import java.util.*;

import com.google.gson.*;

import ghidra.app.decompiler.*;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;

/**
 * Gives numbers in the C code a name, or shows them in another way, such as 0x40 instead of 64.
 * Ghidra calls both an equate. It belongs to one number in one place, not to all that are equal.
 */
final class Numbers {
	private static final int MOST_NAMES = 12;

	private Numbers() {
	}

	/** {@return the number a token stands for, or null if it is something else} */
	static Varnode of(ClangToken token) {
		Varnode number = token instanceof ClangVariableToken ? token.getVarnode() : null;
		if (number == null || !number.isConstant() || number.getSize() > 8 ||
			number.getHigh() == null) {
			return null;
		}
		HighSymbol symbol = number.getHigh().getSymbol();
		if (symbol == null ? number.getLoneDescend() == null : !(symbol instanceof EquateSymbol)) {
			return null;
		}
		DataType type = number.getHigh().getDataType();
		if (type instanceof TypeDef other) {
			type = other.getBaseDataType();
		}
		// These have a better way to be written already.
		return type instanceof BooleanDataType || type instanceof ghidra.program.model.data.Enum ||
			type instanceof Pointer || type instanceof AbstractFloatDataType ? null : number;
	}

	/** {@return the number in a line of the code, and the names that are known for it} */
	static JsonElement describe(Program program, Varnode number) {
		HighSymbol symbol = number.getHigh().getSymbol();
		long value = number.getOffset() & mask(number);
		Set<String> names = new TreeSet<>();
		program.getEquateTable().getEquates().forEachRemaining(equate -> {
			if (isSame(equate.getValue(), number) && !equate.isEnumBased() &&
				isName(equate.getName())) {
				names.add(equate.getName());
			}
		});
		Iterator<DataType> types = program.getDataTypeManager().getAllDataTypes();
		while (types.hasNext()) {
			if (types.next() instanceof ghidra.program.model.data.Enum constants) {
				names.addAll(Arrays.asList(constants.getNames(value)));
			}
		}
		JsonArray known = new JsonArray();
		names.stream().limit(MOST_NAMES).forEach(known::add);
		JsonObject o = new JsonObject();
		o.addProperty("value", hex(value));
		// This is empty if it only says how the number is shown.
		o.addProperty("name", symbol == null ? "" : symbol.getName());
		o.add("names", known);
		return o;
	}

	/**
	 * Names every number in the code of a function that has a value.
	 * @param results the function
	 * @param text the value, as someone would write it in C
	 * @param at only where the instruction at this address uses it, or null
	 * @param name the name, or nothing to take it away
	 * @return how many there were
	 * @throws Exception if there is none, or the name is not possible
	 */
	static int nameAll(DecompileResults results, String text, Address at, String name)
			throws Exception {
		Long value = read(text);
		if (value == null) {
			throw new BridgeException("bad_request", text + " is not a number");
		}
		Set<Varnode> numbers = new LinkedHashSet<>();
		for (ClangLine line : DecompilerUtils.toLines(results.getCCodeMarkup())) {
			for (ClangToken token : line.getAllTokens()) {
				Varnode number = of(token);
				if (number != null && isSame(value, number) &&
					(at == null || at.equals(token.getMinAddress()))) {
					numbers.add(number);
				}
			}
		}
		if (numbers.isEmpty()) {
			throw new BridgeException("not_found", "There is no number " + text +
				" in the C code of this function" + (at == null ? "" : " that comes from " + at));
		}
		for (Varnode number : numbers) {
			name(results.getHighFunction(), number, name);
		}
		return numbers.size();
	}

	/** Gives one number a name. Without a name, it is only a number again. */
	static void name(HighFunction high, Varnode number, String name) throws Exception {
		EquateTable table = high.getFunction().getProgram().getEquateTable();
		check(table, number, name);

		HighSymbol symbol = number.getHigh().getSymbol();
		Address address;
		long hash;
		if (symbol != null && symbol.getFirstWholeMap() instanceof DynamicEntry entry) {
			address = symbol.getPCAddress();
			hash = entry.getHash();
			forget(table, address, hash, number);
		}
		else {
			DynamicHash place = new DynamicHash(number, high);
			address = place.getAddress();
			hash = place.getHash();
		}
		if (name.isEmpty()) {
			return;
		}
		if (hash == 0 || address == null || !address.isMemoryAddress()) {
			throw new BridgeException("rejected",
				"This number cannot be told from others in the same place");
		}
		Equate equate = table.getEquate(name);
		if (equate == null) {
			equate = table.createEquate(name, signed(number));
		}
		equate.addReference(hash, address);
	}

	private static void forget(EquateTable table, Address address, long hash, Varnode number) {
		Equate old = null;
		EquateReference from = null;
		for (Equate equate : table.getEquates(address)) {
			for (EquateReference reference : equate.getReferences(address)) {
				boolean exact = reference.getDynamicHashValue() == hash;
				// In the assembly it belongs to an operand, which can be off by one or negative.
				if (exact || old == null && reference.getOpIndex() >= 0 &&
					isNear(equate.getValue(), number)) {
					old = equate;
					from = reference;
				}
			}
		}
		if (old == null) {
			return;
		}
		if (old.getReferenceCount() <= 1) {
			table.removeEquate(old.getName());
		}
		else if (from.getOpIndex() >= 0) {
			old.removeReference(address, from.getOpIndex());
		}
		else {
			old.removeReference(from.getDynamicHashValue(), address);
		}
	}

	private static void check(EquateTable table, Varnode number, String name)
			throws BridgeException {
		if (name.isEmpty()) {
			return;
		}
		if (!isName(name)) {
			Long value = read(name);
			if (value == null) {
				throw new BridgeException("rejected",
					"A name consists of letters, digits and _, and does not begin with a digit");
			}
			if (!isSame(value, number)) {
				throw new BridgeException("rejected", name + " is another number. This one is " +
					hex(number.getOffset() & mask(number)));
			}
		}
		Equate equate = table.getEquate(name);
		if (equate != null && !isSame(equate.getValue(), number)) {
			throw new BridgeException("rejected",
				name + " already stands for " + hex(equate.getValue()));
		}
	}

	/** Ghidra takes some words for a way to show the number, such as A0h. */
	private static boolean isName(String text) {
		return text.matches("[A-Za-z_][A-Za-z0-9_]*") &&
			EquateSymbol.convertName(text, 0) == EquateSymbol.FORMAT_DEFAULT;
	}

	/**
	 * {@return a number written in another way}
	 * @param value the number without a sign
	 * @param bits how large it is
	 * @param negative whether it is one less than zero
	 * @param now how it is written now
	 * @param wanted how it should be: toggle, hex, decimal, binary or character
	 * @throws BridgeException if it is not possible
	 */
	static String written(long value, int bits, boolean negative, String now, String wanted)
			throws BridgeException {
		long small = bits >= 64 ? value : value & (1L << bits) - 1;
		long shown = negative ? -(small << 64 - bits >> 64 - bits) : small;
		String sign = negative ? "-" : "";
		return switch (wanted.equals("toggle") ? now.contains("0x") ? "decimal" : "hex" : wanted) {
			case "hex" -> sign + hex(shown);
			case "decimal" -> sign + Long.toUnsignedString(shown);
			case "binary" -> sign + Long.toBinaryString(shown) + "b";
			case "character" -> {
				if (small < ' ' || small > '~') {
					throw new BridgeException("rejected", "There is no character for " + hex(small));
				}
				yield "'" + (char) small + "'";
			}
			default -> throw new BridgeException("bad_request", "There is no format " + wanted);
		};
	}

	/** {@return a number in the C code written in another way, so that it can be its name} */
	static String written(ClangToken token, Varnode number, String wanted) throws BridgeException {
		boolean negative = token.getText().startsWith("-");
		return written(number.getOffset(), 8 * number.getSize(), negative, token.getText(), wanted);
	}

	/** Reads a number the way it is written in C, or returns null. */
	private static Long read(String text) {
		if (text.matches("'[ -~]'")) {
			return (long) text.charAt(1);
		}
		boolean negative = text.startsWith("-");
		String digits = negative ? text.substring(1) : text;
		try {
			Long value = digits.matches("0x[0-9a-fA-F]+")
					? Long.parseUnsignedLong(digits.substring(2), 16)
					: digits.matches("0|[1-9][0-9]*") ? Long.parseUnsignedLong(digits)
							: digits.matches("[01]+b")
									? Long.parseUnsignedLong(digits.substring(0, digits.length() - 1), 2)
									: null;
			return value != null && negative ? Long.valueOf(-value) : value;
		}
		catch (NumberFormatException e) {
			return null;
		}
	}

	private static long mask(Varnode number) {
		return number.getSize() >= 8 ? -1 : (1L << 8 * number.getSize()) - 1;
	}

	private static boolean isSame(long value, Varnode number) {
		return ((value ^ number.getOffset()) & mask(number)) == 0;
	}

	private static boolean isNear(long value, Varnode number) {
		return isSame(value, number) || isSame(value + 1, number) || isSame(value - 1, number) ||
			isSame(-value, number);
	}

	/** The value the way the type of the number has it. */
	private static long signed(Varnode number) {
		DataType type = number.getHigh().getDataType();
		if (type instanceof TypeDef other) {
			type = other.getBaseDataType();
		}
		long value = number.getOffset() & mask(number);
		int unused = 64 - 8 * number.getSize();
		return type instanceof AbstractIntegerDataType whole && whole.isSigned()
				? value << unused >> unused
				: value;
	}

	private static String hex(long value) {
		return "0x" + Long.toHexString(value);
	}
}
