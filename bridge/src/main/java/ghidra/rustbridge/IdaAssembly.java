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

import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

/** Instructions and data the way IDA writes them. */
class IdaAssembly {

	private static final String NAME = "[A-Za-z_$?@][\\w$?@.]*(?:\\+[0-9A-Fa-f]+h?)?";
	private static final Pattern THREAD_BLOCK = Pattern.compile("\\[[^\\]]*\\boffset ");
	private static final Pattern IMPORTED = Pattern.compile("\\[->(?:[^\\]]*::)?([^\\]:]+)\\]");
	/** A name, or a number with its sign. */
	private static final Pattern WORD =
		Pattern.compile("([A-Za-z_$?@][\\w$?@.]*)|(?: ?([+-]) ?)?(-?)0x([0-9a-f]+)\\b");
	private static final Pattern STACK = Pattern.compile("local_(res)?([0-9a-f]+)");
	private static final Pattern MEMORY =
		Pattern.compile("(?:(\\w+) ptr )?\\[(" + NAME + ")\\]");
	private static final Pattern SIZED =
		Pattern.compile("(?:byte|word|dword|qword|tbyte|xmmword|flt|dbl|off)_.*|__imp_.*");
	private static final Pattern SIZE = Pattern.compile("^(\\w+) ptr (?=[\\[\\w])");
	/** What stands for the condition in jb, setnb and cmovb. Ghidra has c for carry. */
	private static final Pattern CARRY = Pattern.compile("^(j|set|cmov)(n?)c$");
	private static final Pattern CONDITIONAL =
		Pattern.compile("(?i)^(j|set|cmov)([a-z]+)(?=\\s|$)");
	/** Other names of conditions, and the ones that Ghidra knows. */
	private static final Map<String, String> CONDITIONS = Map.ofEntries(Map.entry("b", "c"),
		Map.entry("nae", "c"), Map.entry("ae", "nc"), Map.entry("nb", "nc"), Map.entry("e", "z"),
		Map.entry("ne", "nz"), Map.entry("na", "be"), Map.entry("nbe", "a"), Map.entry("nge", "l"),
		Map.entry("nl", "ge"), Map.entry("ng", "le"), Map.entry("nle", "g"), Map.entry("pe", "p"),
		Map.entry("po", "np"));
	private static final Pattern GLOBAL =
		Pattern.compile("(?:(\\w+) ptr )?\\b[cd]s:(" + NAME + ")", Pattern.CASE_INSENSITIVE);
	private static final Pattern NAMES = Pattern.compile("(?<![\\w$?@.])" + NAME);
	private static final Pattern NUMBER =
		Pattern.compile("(?<![\\w$?@.])(\\d[0-9A-Fa-f]*)[hH](?!\\w)");
	private static final int MOST_USES = 2;
	private static final int MOST_LOOKED = 64;

	private IdaAssembly() {}

	static boolean isX86(Program program) {
		return program.getLanguage().getProcessor().toString().equals("x86");
	}

	//==============================================================================================
	// Instructions
	//==============================================================================================

	static String mnemonic(Instruction instruction) {
		String text = CodeUnitFormat.DEFAULT.getMnemonicRepresentation(instruction);
		if (!isX86(instruction.getProgram())) {
			return text;
		}
		// MOVSB.REP is "rep movsb".
		String[] parts = text.toLowerCase(Locale.ROOT).split("\\.");
		parts[0] = switch (parts[0]) {
			case "ret" -> "retn";
			case "int3" -> "int 3";
			default -> CARRY.matcher(parts[0]).replaceFirst("$1$2b");
		};
		return parts.length == 2 ? parts[1] + " " + parts[0] : String.join(".", parts);
	}

	/** {@return an x86 instruction that someone wrote in this style, for Ghidra's assembler} */
	static String toGhidra(Program program, String line) {
		String text = line.replaceFirst("(?i)^int\\s+3$", "INT3")
				.replaceFirst("(?i)^retn(?=\\s|$)", "RET")
				.replaceFirst("(?i)^(lock|rep[a-z]*)\\s+(\\w+)", "$2.$1")
				.replaceFirst("(?i)(?<=\\s)short\\s+", "");
		text = CONDITIONAL.matcher(text).replaceFirst(found -> {
			String condition = found.group(2).toLowerCase(Locale.ROOT);
			return found.group(1) + CONDITIONS.getOrDefault(condition, condition);
		});
		text = GLOBAL.matcher(text).replaceAll(found -> {
			String name = found.group(2);
			Address address = IdaNames.find(program, name);
			boolean imported = address == null;
			address = imported ? IdaNames.pointerTo(program, name) : address;
			if (address == null) {
				return Matcher.quoteReplacement(found.group());
			}
			String kind = imported ? "off" : name.replaceFirst("_.*", "").toLowerCase(Locale.ROOT);
			String size = found.group(1) != null ? found.group(1) : switch (kind) {
				case "off" -> program.getDefaultPointerSize() == 8 ? "qword" : "dword";
				case "flt" -> "dword";
				case "dbl" -> "qword";
				default -> PatchTools.SIZES.contains(kind) ? kind
						: sizeOfRegister(program, line.replace(found.group(), ""));
			};
			return (size == null ? "" : size + " ptr ") + "[" + number(address) + "]";
		});
		text = NAMES.matcher(text).replaceAll(found -> {
			boolean own = program.getSymbolTable().getSymbols(found.group()).hasNext();
			Address address = own ? null : IdaNames.find(program, found.group());
			return Matcher.quoteReplacement(address == null ? found.group() : number(address));
		});
		return NUMBER.matcher(text).replaceAll("0x$1")
				.replaceFirst("(?i)^(lea\\s+\\w+\\s*,\\s*)(0x[0-9a-f]+)$", "$1[$2]")
				.replaceFirst("\\[([A-Za-z]\\w*)\\+([A-Za-z]\\w*)(?=[\\]+-])", "[$1+$2*1")
				.replaceFirst("(?<=\\w)-(?=\\d\\w*\\])", "+-");
	}

	/** What the first register in a text can hold, if that is a number. */
	private static String sizeOfRegister(Program program, String text) {
		Matcher words = NAMES.matcher(text);
		while (words.find()) {
			Register register = program.getRegister(words.group().toUpperCase(Locale.ROOT));
			if (register != null) {
				return switch (register.getBitLength()) {
					case 8 -> "byte";
					case 16 -> "word";
					case 32 -> "dword";
					case 64 -> "qword";
					default -> null;
				};
			}
		}
		return null;
	}

	private static String number(Address address) {
		return "0x" + Long.toHexString(address.getOffset());
	}

	static String operand(Instruction instruction, int number) {
		Program program = instruction.getProgram();
		String text = CodeUnitFormat.DEFAULT.getOperandRepresentationString(instruction, number);
		if (THREAD_BLOCK.matcher(text).find()) {
			// Something in the block of a thread, as in gs:[30h] or [rax+8].
			text = instruction.getDefaultOperandRepresentation(number);
		}
		for (Reference reference : instruction.getOperandReferences(number)) {
			text = withName(program, reference.getToAddress(), text);
		}
		text = IdaNames.in(program, text);
		return isX86(program) ? x86(instruction, number, text) : text;
	}

	/** Puts the name of a place in a text that has Ghidra's name of it. */
	private static String withName(Program program, Address address, String text) {
		Symbol symbol = address.isMemoryAddress()
				? program.getSymbolTable().getPrimarySymbol(address)
				: null;
		if (symbol == null) {
			return text;
		}
		String name = IdaNames.withoutNamespace(symbol);
		return name.equals(symbol.getName()) ? text
				: text.replace(symbol.getName(true), name).replace(symbol.getName(), name);
	}

	private static String x86(Instruction instruction, int number, String ghidra) {
		Program program = instruction.getProgram();
		boolean wide = program.getDefaultPointerSize() == 8;
		String segment = wide ? "cs:" : "ds:";
		String text = WORD.matcher(IMPORTED.matcher(ghidra).replaceAll("[__imp_$1]"))
				.replaceAll(found -> Matcher.quoteReplacement(word(program, found, wide)))
				.replaceAll("\\*1(?=[\\]+ -])", "")
				.replace(" + ", "+")
				.replace(" - ", "-")
				.replace("+-", "-");
		if (text.contains("ptr [__imp_") || text.startsWith("[__imp_")) {
			return text.replaceFirst("(?:\\w+ ptr )?\\[__imp_([^\\]]+)\\]", segment + "$1");
		}
		boolean address = instruction.getMnemonicString().equals("LEA");
		text = MEMORY.matcher(text).replaceAll(found -> {
			String name = found.group(2);
			if (program.getRegister(name.replaceFirst("\\+.*", "")) != null) {
				return Matcher.quoteReplacement(found.group());
			}
			String size = found.group(1) == null || address || SIZED.matcher(name).matches() ? ""
					: found.group(1) + " ptr ";
			return Matcher.quoteReplacement(size + (address || !wide ? "" : segment) + name);
		});
		Matcher size = SIZE.matcher(text);
		if (size.find() && isSaidByRegister(instruction, number, size.group(1))) {
			text = text.substring(size.end());
		}
		text = text.replaceFirst("\\b([fg]s):\\[([0-9A-F]+h?)\\]", (wide ? "" : "large ") + "$1:$2");
		boolean jump = instruction.getFlowType().isJump() && !instruction.getFlowType().isComputed();
		return jump && instruction.getLength() == 2 ? "short " + text : text;
	}

	/** {@return what a variable on the stack is called in instructions} */
	static String stackName(Variable variable) {
		String name = variable.getName();
		return STACK.matcher(name).matches()
				? stackName(name, variable.getProgram().getDefaultPointerSize() == 8)
				: name;
	}

	private static String stackName(String name, boolean wide) {
		Matcher stack = STACK.matcher(name);
		if (!stack.matches()) {
			return name;
		}
		long offset = Long.parseLong(stack.group(2), 16);
		return stack.group(1) == null ? "var_%X".formatted(offset)
				: "arg_%X".formatted(Math.max(0, offset - (wide ? 8 : 4)));
	}

	/** Says where a variable is and how large, as in {@code dword ptr -18h}. */
	static String place(Variable variable) {
		String size = switch (variable.getLength()) {
			case 1 -> "byte";
			case 2 -> "word";
			case 4 -> "dword";
			case 8 -> "qword";
			case 10 -> "tbyte";
			case 16 -> "xmmword";
			case 32 -> "ymmword";
			default -> variable.getDataType() instanceof Composite type ? type.getName() : "byte";
		};
		int offset = variable.getStackOffset();
		return size + " ptr " + (offset < 0 ? "-" : " ") +
			number(Integer.toHexString(Math.abs(offset)));
	}

	private static String word(Program program, java.util.regex.MatchResult found, boolean wide) {
		String name = found.group(1);
		if (name == null) {
			boolean minus = "-".equals(found.group(2)) != "-".equals(found.group(3));
			String sign = minus ? "-" : found.group(2) == null ? "" : "+";
			return sign + number(found.group(4));
		}
		String variable = stackName(name, wide);
		if (!variable.equals(name)) {
			return variable;
		}
		boolean register = name.equals(name.toUpperCase(Locale.ROOT)) &&
			program.getRegister(name) != null;
		return register ? name.toLowerCase(Locale.ROOT) : name;
	}

	/** Writes a number as in 0FFh. */
	private static String number(String digits) {
		String upper = digits.replaceFirst("^0+(?=.)", "").toUpperCase(Locale.ROOT);
		return upper.length() == 1 && Character.isDigit(upper.charAt(0)) ? upper
				: (Character.isDigit(upper.charAt(0)) ? "" : "0") + upper + "h";
	}

	/** Whether another operand is a register of the same size, so that nobody has to be told. */
	private static boolean isSaidByRegister(Instruction instruction, int number, String size) {
		int bits = switch (size) {
			case "byte" -> 8;
			case "word" -> 16;
			case "dword" -> 32;
			case "qword" -> 64;
			case "xmmword" -> 128;
			case "ymmword" -> 256;
			default -> -1;
		};
		for (int i = 0; i < instruction.getNumOperands(); i++) {
			Register register = i == number ? null : instruction.getRegister(i);
			if (register != null && register.getBitLength() == bits) {
				return true;
			}
		}
		return false;
	}

	//==============================================================================================
	// Data
	//==============================================================================================

	static String mnemonic(Data data) {
		DataType type = data.getDataType();
		if (data.hasStringValue()) {
			String charset = StringDataInstance.getStringDataInstance(data).getCharsetName();
			return charset != null && charset.startsWith("UTF-16") ? "text \"UTF-16LE\"," : "db";
		}
		boolean single = type instanceof BuiltInDataType || type instanceof Pointer ||
			type instanceof Enum;
		return switch (single ? type.getLength() : 0) {
			case 1 -> "db";
			case 2 -> "dw";
			case 4 -> "dd";
			case 8 -> "dq";
			case 10 -> "dt";
			case 16 -> "xmmword";
			default -> IdaTypes.shown(type);
		};
	}

	static String value(Data data) {
		Program program = data.getProgram();
		String text = CodeUnitFormat.DEFAULT.getDataValueRepresentationString(data);
		if (data.hasStringValue()) {
			Matcher quoted = Pattern.compile("(?s)[uU]?8?\"(.*)\"").matcher(text);
			return quoted.matches() ? "'" + quoted.group(1).replace("\\\"", "\"") + "',0" : text;
		}
		if (!data.isPointer()) {
			return text.matches("[0-9A-Fa-f]+h") ? number(text.substring(0, text.length() - 1))
					: IdaNames.in(program, text);
		}
		for (Reference reference : data.getReferencesFrom()) {
			text = withName(program, reference.getToAddress(), text);
		}
		text = IdaNames.in(program, text).replaceFirst("^.*\\.(?i:dll|so[.\\d]*)::", "");
		return text.matches("(?i)[0-9a-f]+h?|NaP") ? text : "offset " + text;
	}

	/** Bytes that nobody has looked at. The same one many times is written once. */
	static String bytes(Program program, Address address, int length) {
		byte[] bytes = new byte[length];
		try {
			if (program.getMemory().getBytes(address, bytes) < length) {
				return "?";
			}
		}
		catch (MemoryAccessException e) {
			return length == 1 ? "?" : length + " dup(?)";
		}
		StringJoiner all = new StringJoiner(", ");
		boolean same = length > 1;
		for (byte b : bytes) {
			all.add(number(Integer.toHexString(b & 0xff)));
			same &= b == bytes[0];
		}
		return same ? length + " dup(" + number(Integer.toHexString(bytes[0] & 0xff)) + ")"
				: all.toString();
	}

	//==============================================================================================
	// Around them
	//==============================================================================================

	/** {@return an address with the segment that it is in: .text:0000000140001000} */
	static String place(Program program, Address address) {
		MemoryBlock block = program.getMemory().getBlock(address);
		int digits = address.getAddressSpace().getSize() / 4;
		return (block == null ? address.getAddressSpace().getName() : block.getName()) + ":" +
			("%0" + digits + "X").formatted(address.getAddressableWordOffset());
	}

	/** Says where something is used: {@code CODE XREF: sub_401000+5C↑p}. */
	static String uses(Program program, Address address) {
		List<Reference> calls = new ArrayList<>();
		List<Reference> others = new ArrayList<>();
		int looked = 0;
		for (Reference reference : program.getReferenceManager().getReferencesTo(address)) {
			if (reference.getFromAddress().isMemoryAddress()) {
				(reference.getReferenceType().isFlow() ? calls : others).add(reference);
			}
			if (++looked == MOST_LOOKED || calls.size() > MOST_USES) {
				break;
			}
		}
		calls.addAll(others);
		StringBuilder out = new StringBuilder();
		int count = 0;
		for (Reference reference : calls) {
			if (count == MOST_USES) {
				return out.append(" …").toString();
			}
			Address from = reference.getFromAddress();
			RefType type = reference.getReferenceType();
			out.append(count > 0 ? ", " : type.isFlow() ? "CODE XREF: " : "DATA XREF: ")
					.append(near(program, from))
					.append(from.compareTo(address) < 0 ? '↑' : '↓')
					.append(type.isCall() ? 'p'
							: type.isJump() ? 'j' : type.isWrite() ? 'w' : type.isRead() ? 'r' : 'o');
			count++;
		}
		return out.toString();
	}

	private static String near(Program program, Address address) {
		Function function = program.getFunctionManager().getFunctionContaining(address);
		if (function == null || !function.getEntryPoint().hasSameAddressSpace(address)) {
			return place(program, address);
		}
		long offset = address.subtract(function.getEntryPoint());
		String name = IdaNames.code(function.getName());
		return offset == 0 ? name
				: name + (offset < 0 ? "-" : "+") + number(Long.toHexString(Math.abs(offset)));
	}
}
