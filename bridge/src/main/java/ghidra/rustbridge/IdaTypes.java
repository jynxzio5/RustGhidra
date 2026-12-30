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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.data.*;

/** Types with the names that they have in IDA: _DWORD for undefined4, __int64 for longlong. */
class IdaTypes {

	/** Each of these stands for one of Ghidra's types only, so it can be read back. */
	private static final Map<String, String> EXACT = Map.ofEntries(
		Map.entry("undefined", "_UNKNOWN"),
		Map.entry("undefined1", "_BYTE"),
		Map.entry("undefined2", "_WORD"),
		Map.entry("undefined4", "_DWORD"),
		Map.entry("undefined8", "_QWORD"),
		Map.entry("uchar", "unsigned __int8"),
		Map.entry("short", "__int16"),
		Map.entry("ushort", "unsigned __int16"),
		Map.entry("uint", "unsigned int"),
		Map.entry("longlong", "__int64"),
		Map.entry("ulonglong", "unsigned __int64"),
		Map.entry("int16", "__int128"),
		Map.entry("uint16", "unsigned __int128"));

	/** Others that are only shown this way. */
	private static final Map<String, String> SHOWN = Map.ofEntries(
		Map.entry("undefined", "_BYTE"),
		Map.entry("byte", "unsigned __int8"),
		Map.entry("word", "unsigned __int16"),
		Map.entry("dword", "unsigned int"),
		Map.entry("qword", "unsigned __int64"),
		Map.entry("sbyte", "char"),
		Map.entry("sword", "__int16"),
		Map.entry("sdword", "int"),
		Map.entry("sqword", "__int64"),
		Map.entry("float10", "long double"));

	/** A value whose type is not known counts as a number. */
	private static final Map<String, String> VALUES = Map.of(
		"undefined", "char",
		"undefined1", "char",
		"undefined2", "__int16",
		"undefined4", "int",
		"undefined8", "__int64");

	private static final Map<String, String> READ = new HashMap<>(Map.ofEntries(
		Map.entry("__int8", "char"),
		Map.entry("__int32", "int"),
		Map.entry("unsigned __int32", "uint"),
		Map.entry("_OWORD", "uint16"),
		Map.entry("_TBYTE", "float10"),
		Map.entry("_BOOL1", "bool"),
		Map.entry("_BOOL2", "short"),
		Map.entry("_BOOL4", "int"),
		Map.entry("_BOOL8", "longlong")));
	static {
		EXACT.forEach((ghidra, ida) -> READ.put(ida, ghidra));
	}

	/** Comments and texts come first, so that nothing in them is taken for a type. */
	private static final String SKIPPED = "//[^\\n]*|/\\*.*?\\*/|\"(?:[^\"\\\\]|\\\\.)*\"|";
	private static final Pattern IDA = Pattern.compile(
		SKIPPED + "\\b((?:(?:un)?signed\\s+)?__int(?:8|16|32|64|128)|_[A-Z]+[1248]?)\\b",
		Pattern.DOTALL);
	/** Only a type has something else after it. */
	private static final Pattern GHIDRA = Pattern.compile(
		SKIPPED + "\\b(" + String.join("|", EXACT.keySet()) + ")\\b(?=[\\s*]*[\\s*(][\\s*]*[\\w(])",
		Pattern.DOTALL);

	private IdaTypes() {}

	/** {@return a type so that {@link #toGhidra} understands it as the same one} */
	static String exact(DataType type) {
		return write(type, false);
	}

	/** {@return a type the way it looks best} */
	static String shown(DataType type) {
		return write(type, true);
	}

	private static String write(DataType type, boolean shown) {
		DataType base = type;
		while (base instanceof Pointer || base instanceof Array) {
			DataType inside = base instanceof Pointer pointer ? pointer.getDataType()
					: ((Array) base).getDataType();
			if (inside == null) {
				break;
			}
			base = inside;
		}
		String name = type.getDisplayName();
		String old = base.getDisplayName();
		boolean known = base instanceof BuiltInDataType || base instanceof DefaultDataType;
		if (!known || !name.startsWith(old)) {
			return name;
		}
		int size = type.getDataOrganization().getLongSize();
		String rest = name.substring(old.length());
		return (shown ? shown(old, base == type, size) : EXACT.getOrDefault(old, old)) + rest;
	}

	/**
	 * {@return what to show for the name of a type}
	 * @param name the name in Ghidra, without stars and brackets
	 * @param value whether this is all there is to the type of a variable
	 * @param longSize how large a long is in this program
	 */
	static String shown(String name, boolean value, int longSize) {
		if (value && VALUES.containsKey(name)) {
			return VALUES.get(name);
		}
		if (name.equals("long") || name.equals("ulong")) {
			return (name.equals("long") ? "" : "unsigned ") + (longSize == 8 ? "__int64" : "int");
		}
		return SHOWN.getOrDefault(name, EXACT.getOrDefault(name, name));
	}

	/** {@return a text in C with Ghidra's names for all types that the program does not know} */
	static String toGhidra(DataTypeManager types, String text) {
		return IDA.matcher(text).replaceAll(found -> {
			String name = found.group(1);
			String known = name == null ? null
					: READ.get(name.replaceAll("\\s+", " ").replaceFirst("^signed ", ""));
			return Matcher.quoteReplacement(known == null || isOwn(types, name) ||
				text.matches("(?s).*\\btypedef\\b[^;]*\\b" + name + "\\s*;.*") ? found.group() : known);
		});
	}

	/** {@return a text in C with these names for all types, which {@link #toGhidra} understands} */
	static String toIda(DataTypeManager types, String text) {
		return GHIDRA.matcher(text).replaceAll(found -> {
			String name = found.group(1);
			return Matcher.quoteReplacement(
				name == null || isOwn(types, name) ? found.group() : EXACT.get(name));
		});
	}

	/** Whether the program has its own idea of what this is. */
	private static boolean isOwn(DataTypeManager types, String name) {
		List<DataType> own = new ArrayList<>();
		types.findDataTypes(name, own);
		own.removeIf(type -> type instanceof BuiltInDataType);
		return !own.isEmpty();
	}
}
