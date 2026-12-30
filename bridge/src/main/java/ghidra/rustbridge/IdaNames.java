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

import java.util.*;
import java.util.regex.*;

import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

/**
 * The names that IDA gives to what has none, such as sub_401000 and dword_403000. The program keeps
 * Ghidra's names. These are made when something is shown, and understood when someone types one.
 */
class IdaNames {

	private static final String IMPORT = "__imp_";
	private static final int LONGEST_TEXT = 14;
	/** What can be in a name, besides letters, digits and _. */
	private static final String REST = "@?$";

	private static final Pattern CODE = Pattern.compile(
		"(?<![\\w" + REST + "])(thunk_)?(FUN|SUB|LAB|EXT)_([0-9a-f]{8,16})(?![\\w" + REST + "])");
	private static final Pattern DATA = Pattern.compile(
		"(?<![\\w" + REST + ".])(_?)([A-Za-z]\\w*?_([0-9a-f]{8,16}))(?!\\w)");
	private static final Pattern SWITCH = Pattern.compile("switchD_([0-9a-f]{8,16})");
	private static final Pattern LIBRARY =
		Pattern.compile("^(?:<EXTERNAL>|[^:]+\\.(?i:dll|exe|sys|drv|ocx|cpl|dylib|so[.\\d]*))::");
	private static final Pattern MADE =
		Pattern.compile("(?<kind>[A-Za-z]\\w*)_(?<at>[0-9A-Fa-f]{1,16})");
	private static final Pattern OFFSET =
		Pattern.compile("(?<name>.+)\\+(?:0[xX])?(?<by>[0-9A-Fa-f]{1,8})h?");
	/** What an address can follow, whatever is there by now. */
	private static final Set<String> KINDS = Set.of("sub", "loc", "locret", "byte", "word", "dword",
		"qword", "tbyte", "xmmword", "ymmword", "flt", "dbl", "off", "unk", "stru", "asc", "algn");
	private static final Pattern HINT = Pattern.compile("(?i)(^|[^a-z])(j_)?(" +
		String.join("|", KINDS) + "|jpt|def|a\\w+)_|__imp");

	private IdaNames() {}

	//==============================================================================================
	// Making names
	//==============================================================================================

	/** {@return the name of a symbol with the namespace it is in} */
	static String of(Symbol symbol) {
		String name = own(symbol);
		return name == null ? withoutLibrary(code(symbol.getName(true))) : name;
	}

	/** {@return the name of a symbol without the namespace it is in} */
	static String withoutNamespace(Symbol symbol) {
		String name = own(symbol);
		return name == null ? code(symbol.getName()) : name;
	}

	/** {@return the name of a function with the namespace it is in} */
	static String of(Function function) {
		return withoutLibrary(code(function.getName(true)));
	}

	private static String withoutLibrary(String name) {
		return name.indexOf("::") < 0 ? name : LIBRARY.matcher(name).replaceFirst("");
	}

	/** Names that have to do with what is at the address, or null for all others. */
	private static String own(Symbol symbol) {
		if (symbol.isDynamic()) {
			return ofData(symbol.getProgram(), symbol.getAddress(), symbol.getName());
		}
		if (symbol.getSource() != SourceType.ANALYSIS || !symbol.getAddress().isMemoryAddress()) {
			return null;
		}
		Matcher jump = SWITCH.matcher(symbol.getParentNamespace().getName());
		String here = hex(symbol.getProgram(), symbol.getAddress());
		if (!jump.matches() || here == null) {
			return null;
		}
		String name = symbol.getName();
		String from = upper(jump.group(1));
		return name.startsWith("switchdataD") ? "jpt_" + from
				: name.equals("default") ? "def_" + from
						: name.startsWith("caseD") || name.equals("switchD") ? "loc_" + here : null;
	}

	/** {@return a text with the names that Ghidra made up in it replaced} */
	static String in(Program program, String text) {
		if (text == null || text.indexOf('_') < 0) {
			return text;
		}
		return DATA.matcher(code(text)).replaceAll(found -> {
			Address address = read(program, found.group(3));
			Symbol symbol = address == null ? null
					: program.getSymbolTable().getPrimarySymbol(address);
			boolean made = symbol != null && symbol.isDynamic() &&
				symbol.getName().equals(found.group(2));
			return Matcher.quoteReplacement(made ? found.group(1) + of(symbol) : found.group());
		});
	}

	/** Functions and code are easy, because their names say everything. */
	static String code(String text) {
		if (!text.contains("FUN_") && !text.contains("LAB_") && !text.contains("SUB_") &&
			!text.contains("EXT_")) {
			return text;
		}
		return CODE.matcher(text).replaceAll(found -> {
			String kind = switch (found.group(2)) {
				case "FUN", "SUB" -> "sub_";
				default -> "loc_";
			};
			return (found.group(1) == null ? "" : "j_") + kind + upper(found.group(3));
		});
	}

	/** {@return the name for a place that has none of its own} */
	private static String ofData(Program program, Address address, String name) {
		Listing listing = program.getListing();
		CodeUnit unit = listing.getCodeUnitContaining(address);
		if (unit instanceof Instruction) {
			return code(name);
		}
		Address start = unit == null ? address : unit.getMinAddress();
		String own = ofDataAt(program, start);
		if (own == null || start.equals(address)) {
			return own == null ? name : own;
		}
		// The rest says which part of the data it is.
		Symbol whole = program.getSymbolTable().getPrimarySymbol(start);
		if (whole != null && !whole.isDynamic()) {
			return name;
		}
		String old = SymbolUtilities.getDynamicName(program, start);
		if (old != null && name.startsWith(old)) {
			return own + name.substring(old.length());
		}
		int plus = name.lastIndexOf('+');
		return plus > 0 && name.startsWith(SymbolUtilities.getAddressString(start), plus -
			SymbolUtilities.getAddressString(start).length()) ? own + name.substring(plus) : name;
	}

	private static String ofDataAt(Program program, Address start) {
		String here = hex(program, start);
		if (here == null) {
			return null;
		}
		Data data = program.getListing().getDefinedDataAt(start);
		if (data == null) {
			return "unk_" + here;
		}
		if (data.hasStringValue()) {
			return ofText(StringDataInstance.getStringDataInstance(data).getStringValue()) + "_" +
				here;
		}
		DataType type = single(data.getDataType());
		if (type instanceof Pointer) {
			String imported = importedBy(program, data);
			return imported == null ? "off_" + here : IMPORT + imported;
		}
		if (type instanceof Composite) {
			return "stru_" + here;
		}
		boolean real = type instanceof AbstractFloatDataType;
		return switch (type.getLength()) {
			case 1 -> "byte_";
			case 2 -> "word_";
			case 4 -> real ? "flt_" : "dword_";
			case 8 -> real ? "dbl_" : "qword_";
			case 10 -> "tbyte_";
			case 16 -> "xmmword_";
			case 32 -> "ymmword_";
			default -> "unk_";
		} + here;
	}

	/** {@return the name of a place in code that nothing refers to, or null} */
	static String ofCode(Program program, Address address) {
		String here = hex(program, address);
		return here == null ? null : "loc_" + here;
	}

	/** The type of one thing in an array, and what is behind a typedef. */
	private static DataType single(DataType type) {
		while (true) {
			if (type instanceof TypeDef other) {
				type = other.getBaseDataType();
			}
			else if (type instanceof Array array) {
				type = array.getDataType();
			}
			else {
				return type;
			}
		}
	}

	/** {@return the name of the import that a pointer is for, or null} */
	private static String importedBy(Program program, Data pointer) {
		for (Reference reference : pointer.getReferencesFrom()) {
			if (reference.isExternalReference()) {
				Symbol symbol = program.getSymbolTable().getPrimarySymbol(reference.getToAddress());
				return symbol == null ? null : symbol.getName();
			}
		}
		return null;
	}

	/** A name from the letters of a text: "Hello, world" becomes aHelloWorld. */
	private static String ofText(String text) {
		StringBuilder name = new StringBuilder("a");
		boolean begins = true;
		for (int i = 0; text != null && i < text.length() && name.length() <= LONGEST_TEXT; i++) {
			char c = text.charAt(i);
			if (c < 128 && Character.isLetterOrDigit(c)) {
				name.append(begins ? Character.toUpperCase(c) : c);
				begins = false;
			}
			else {
				begins = true;
			}
		}
		return name.length() == 1 ? "asc" : name.toString();
	}

	/** Only addresses in the main memory can be told from a number alone. */
	private static String hex(Program program, Address address) {
		AddressSpace main = program.getAddressFactory().getDefaultAddressSpace();
		return address.getAddressSpace().equals(main) && !(main instanceof SegmentedAddressSpace)
				? upper(Long.toHexString(address.getAddressableWordOffset()))
				: null;
	}

	private static String upper(String digits) {
		return digits.replaceFirst("^0+(?=.)", "").toUpperCase(Locale.ROOT);
	}

	//==============================================================================================
	// Understanding names
	//==============================================================================================

	/** {@return whether someone who searches for this could mean one of these names} */
	static boolean isMeantBy(String search) {
		return HINT.matcher(search).find();
	}

	/** {@return what someone means with a name of this kind, or null if it is not one} */
	static Address find(Program program, String text) {
		Matcher offset = OFFSET.matcher(text);
		if (offset.matches()) {
			Address start = find(program, offset.group("name"));
			try {
				return start == null ? null : start.addNoWrap(Long.parseLong(offset.group("by"), 16));
			}
			catch (AddressOverflowException e) {
				return null;
			}
		}
		if (text.equals("start")) {
			return entry(program);
		}
		if (text.startsWith(IMPORT)) {
			return pointerTo(program, text.substring(IMPORT.length()));
		}
		Matcher made = MADE.matcher(text.startsWith("_") ? text.substring(1) : text);
		Address address = made.matches() ? read(program, made.group("at")) : null;
		if (address == null) {
			return null;
		}
		String kind = made.group("kind").toLowerCase(Locale.ROOT);
		if (KINDS.contains(kind)) {
			return address;
		}
		return switch (kind) {
			case "j_sub" -> jumpTo(program, address);
			case "jpt", "def" -> partOfSwitch(program, address, kind);
			// The text is in the name, so it has to be the right one.
			default -> made.group().equalsIgnoreCase(ofDataAt(program, address)) ? address : null;
		};
	}

	/** {@return where a program begins, if that has the name that Ghidra gives it} */
	private static Address entry(Program program) {
		for (Symbol symbol : program.getSymbolTable().getSymbols("entry")) {
			if (symbol.isExternalEntryPoint()) {
				return symbol.getAddress();
			}
		}
		return null;
	}

	/** {@return whether this is only what a place is called while it has no name} */
	static boolean isMadeFor(Program program, Address address, String name) {
		return address.equals(find(program, name)) && !name.startsWith(IMPORT);
	}

	private static Address read(Program program, String digits) {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		try {
			return space instanceof SegmentedAddressSpace ? null
					: space.getAddress(Long.parseUnsignedLong(digits, 16), true);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
	}

	private static Address jumpTo(Program program, Address target) {
		Function function = program.getFunctionManager().getFunctionAt(target);
		Address[] thunks = function == null ? null : function.getFunctionThunkAddresses(false);
		return thunks == null || thunks.length == 0 ? null : thunks[0];
	}

	private static Address partOfSwitch(Program program, Address jump, String kind) {
		SymbolTable symbols = program.getSymbolTable();
		String name = "switchD_" + SymbolUtilities.getAddressString(jump);
		for (Symbol symbol : symbols.getSymbols(name)) {
			if (symbol.getObject() instanceof Namespace namespace) {
				for (Symbol part : symbols.getSymbols(namespace)) {
					if (part.getName().equals("default") ? kind.equals("def")
							: part.getName().startsWith("switchdataD") && kind.equals("jpt")) {
						return part.getAddress();
					}
				}
			}
		}
		return null;
	}

	/** {@return where the program keeps the address of an import, or null} */
	static Address pointerTo(Program program, String imported) {
		for (Symbol symbol : program.getSymbolTable().getSymbols(imported)) {
			if (symbol.isExternal()) {
				Address pointer = pointerTo(program, symbol.getAddress());
				if (pointer != null) {
					return pointer;
				}
			}
		}
		return null;
	}

	static Address pointerTo(Program program, Address external) {
		for (Reference reference : program.getReferenceManager().getReferencesTo(external)) {
			Address from = reference.getFromAddress();
			Data data = from.isMemoryAddress() ? program.getListing().getDefinedDataAt(from) : null;
			if (data != null && data.isPointer()) {
				return from;
			}
		}
		return null;
	}
}
