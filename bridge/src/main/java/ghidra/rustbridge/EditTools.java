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

import java.io.ByteArrayOutputStream;
import java.util.*;
import java.util.regex.Pattern;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.equate.SetEquateCmd;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.PseudoDisassembler;
import ghidra.docking.settings.FormatSettingsDefinition;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Equate;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.rustbridge.BridgeServer.Lane;
import ghidra.rustbridge.BridgeServer.Route;
import ghidra.util.task.TaskMonitor;

/**
 * Lets people say what bytes are, where analysis could not tell or was wrong: code, a function, data,
 * text, or nothing known. And how the numbers in them are written.
 */
final class EditTools {
	/** The longest text that is made at once. */
	private static final int LONGEST_TEXT = 1 << 16;
	private static final int MOST_ELEMENTS = 1 << 24;
	private static final Pattern NUMBER = Pattern.compile("(?<![\\w$?@.])(0x[0-9a-fA-F]+|\\d+b?|'.')");

	private final Session session;

	EditTools(Session session) {
		this.session = session;
	}

	private interface Change {
		String make(Program program, Address address) throws Exception;
	}

	Map<String, Route> routes() {
		Map<String, Route> r = new HashMap<>();
		r.put("code.make", route("Make Code", true, (p, monitor) -> (program, address) -> {
			makeCode(program, address, monitor);
			return address + " is code now";
		}));
		r.put("code.undefine", route("Undefine", false,
			(p, monitor) -> (program, address) -> undefine(program, address)));
		r.put("function.make", route("Make Function", true,
			(p, monitor) -> (program, address) -> makeFunction(program, address, monitor)));
		r.put("function.delete", route("Delete Function", false,
			(p, monitor) -> (program, address) -> deleteFunction(program, address)));
		r.put("data.make", route("Make Data", false, (p, monitor) -> (program,
				address) -> makeData(program, address, has(p, "size") ? string(p, "size") : null)));
		r.put("string.make", route("Make String", false,
			(p, monitor) -> (program, address) -> makeText(program, address)));
		r.put("array.make", route("Make Array", false, (p, monitor) -> (program,
				address) -> makeArray(program, address, string(p, "count"))));
		r.put("number.format", route("Number Format", false, (p, monitor) -> (program,
				address) -> format(program, address, has(p, "operand") ? p.get("operand").getAsInt() : -1,
					string(p, "format"))));
		return r;
	}

	private interface Maker {
		Change make(JsonObject p, TaskMonitor monitor) throws BridgeException;
	}

	/** @param goesOn whether analysis has a look at what is new, as when a program is analyzed */
	private Route route(String name, boolean goesOn, Maker maker) {
		return new Route(goesOn ? Lane.JOB : Lane.QUERY, (p, monitor) -> {
			Program program = session.requireEditable();
			Address address = address(program, string(p, "address"));
			Change change = maker.make(p, monitor);
			String message;
			boolean applied = false;
			int transaction = program.startTransaction(name);
			try {
				message = change.make(program, address);
				if (goesOn) {
					lookAtNew(program, monitor);
				}
				applied = true;
			}
			finally {
				program.endTransaction(transaction, applied);
			}
			session.changed(program);
			JsonObject o = new JsonObject();
			o.addProperty("text", message);
			return (JsonElement) o;
		});
	}

	/** Has analysis find the variables, strings and references of new code. */
	static void lookAtNew(Program program, TaskMonitor monitor) {
		if (GhidraProgramUtilities.isAnalyzed(program)) {
			AutoAnalysisManager.getAnalysisManager(program).startAnalysis(monitor, false);
		}
	}

	private static BridgeException rejected(String why) {
		return new BridgeException("rejected", why);
	}

	private static void requireBytes(Program program, Address address) throws BridgeException {
		MemoryBlock block = program.getMemory().getBlock(address);
		if (block == null || !block.isInitialized()) {
			throw rejected("There are no bytes at " + address);
		}
	}

	//==============================================================================================
	// Code
	//==============================================================================================

	static void makeCode(Program program, Address address, TaskMonitor monitor) throws Exception {
		requireBytes(program, address);
		Listing listing = program.getListing();
		Instruction there = listing.getInstructionContaining(address);
		if (there != null) {
			throw rejected(there.getMinAddress() + " is code already");
		}
		PseudoDisassembler attempt = new PseudoDisassembler(program);
		int length;
		try {
			var first = attempt.disassemble(address);
			length = first == null ? 0 : first.getLength();
		}
		catch (Exception e) {
			length = 0;
		}
		if (length == 0) {
			throw rejected("The bytes at " + address + " are not an instruction");
		}
		listing.clearCodeUnits(address, address.addNoWrap(length - 1L), false);
		DisassembleCommand command = new DisassembleCommand(address, null, true);
		command.applyTo(program, monitor);
		if (listing.getInstructionAt(address) == null) {
			String why = command.getStatusMsg();
			throw rejected(why == null ? address + " could not be made code" : why);
		}
	}

	static String makeFunction(Program program, Address address, TaskMonitor monitor)
			throws Exception {
		if (program.getFunctionManager().getFunctionAt(address) != null) {
			throw rejected("There is a function at " + address + " already");
		}
		CodeUnit unit = program.getListing().getCodeUnitContaining(address);
		if (!(unit instanceof Instruction)) {
			makeCode(program, address, monitor);
		}
		else if (!unit.getMinAddress().equals(address)) {
			throw rejected(address + " is inside the instruction at " + unit.getMinAddress());
		}
		CreateFunctionCmd command = new CreateFunctionCmd(address);
		if (!command.applyTo(program, monitor)) {
			String why = command.getStatusMsg();
			throw rejected(why == null ? "There cannot be a function at " + address : why);
		}
		return "There is a function at " + address + " now";
	}

	static String deleteFunction(Program program, Address address) throws BridgeException {
		FunctionManager functions = program.getFunctionManager();
		Function function = functions.getFunctionContaining(address);
		if (function == null) {
			throw rejected("There is no function at " + address);
		}
		Address entry = function.getEntryPoint();
		functions.removeFunction(entry);
		return "The code at " + entry + " is no function any more";
	}

	static String undefine(Program program, Address address) throws BridgeException {
		Listing listing = program.getListing();
		CodeUnit unit = listing.getCodeUnitContaining(address);
		if (unit == null || unit instanceof Data data && !data.isDefined()) {
			throw rejected("Nothing is defined at " + address);
		}
		Address start = unit.getMinAddress();
		if (program.getFunctionManager().getFunctionAt(start) != null) {
			program.getFunctionManager().removeFunction(start);
		}
		listing.clearCodeUnits(start, unit.getMaxAddress(), false);
		return start + " is undefined now";
	}

	//==============================================================================================
	// Data
	//==============================================================================================

	/** Where a new data item starts, after whatever code was there is gone. */
	private static Address placeForData(Program program, Address address) throws BridgeException {
		requireBytes(program, address);
		Listing listing = program.getListing();
		CodeUnit unit = listing.getCodeUnitContaining(address);
		if (unit instanceof Instruction) {
			undefine(program, address);
			return address;
		}
		return unit == null ? address : unit.getMinAddress();
	}

	/** Makes data of a size, or of the next one: byte, word, dword, qword and byte again. */
	static String makeData(Program program, Address address, String size) throws Exception {
		Address start = placeForData(program, address);
		Data now = program.getListing().getDefinedDataAt(start);
		String wanted = size;
		if (wanted == null) {
			DataType type = now == null ? null : now.getDataType();
			boolean simple = type instanceof AbstractIntegerDataType || type instanceof Undefined;
			wanted = switch (simple ? type.getLength() : 0) {
				case 1 -> "word";
				case 2 -> "dword";
				case 4 -> "qword";
				default -> "byte";
			};
		}
		DataType type = switch (wanted) {
			case "byte" -> ByteDataType.dataType;
			case "word" -> WordDataType.dataType;
			case "dword" -> DWordDataType.dataType;
			case "qword" -> QWordDataType.dataType;
			case "offset" -> program.getDataTypeManager().getPointer(null);
			default -> throw new BridgeException("bad_request", "There is no data size " + wanted);
		};
		create(program, start, type, -1);
		return start + " is " + (wanted.equals("offset") ? "an offset" : "a " + wanted) + " now";
	}

	private static void create(Program program, Address start, DataType type, int length)
			throws Exception {
		try {
			DataUtilities.createData(program, start, type, length,
				DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
		}
		catch (ghidra.program.model.util.CodeUnitInsertionException e) {
			throw rejected("There is no room at " + start + ". Undefine what comes after it first");
		}
	}

	static String makeArray(Program program, Address address, String text) throws Exception {
		int count;
		try {
			count = Integer.decode(text.trim());
		}
		catch (NumberFormatException e) {
			throw rejected("Give the number of elements");
		}
		if (count < 1 || count > MOST_ELEMENTS) {
			throw rejected("An array can have 1 to " + MOST_ELEMENTS + " elements");
		}
		Address start = placeForData(program, address);
		Data now = program.getListing().getDefinedDataAt(start);
		DataType element = now == null ? ByteDataType.dataType : now.getDataType();
		if (element instanceof Array array) {
			element = array.getDataType();
		}
		if (element.getLength() < 1) {
			throw rejected("There cannot be an array of " + element.getDisplayName());
		}
		create(program, start, new ArrayDataType(element, count, element.getLength()), -1);
		return start + " is an array of " + count + " now";
	}

	/** Makes the text that starts at an address, up to the zero after it. */
	static String makeText(Program program, Address address) throws Exception {
		requireBytes(program, address);
		Memory memory = program.getMemory();
		byte[] start = new byte[4];
		int read = memory.getBytes(address, start);
		// Text of 16-bit characters has a zero in every other byte, if it is in a Latin script.
		boolean wide = read >= 4 && isText(start[0]) && start[1] == 0 &&
			(isText(start[2]) && start[3] == 0 || start[2] == 0 && start[3] == 0);
		int step = wide ? 2 : 1;
		ByteArrayOutputStream text = new ByteArrayOutputStream();
		byte[] unit = new byte[step];
		boolean ends = false;
		while (!ends && text.size() < LONGEST_TEXT) {
			Address at = address.add(text.size());
			if (!memory.contains(at) || memory.getBytes(at, unit) < step) {
				break;
			}
			ends = unit[0] == 0 && (!wide || unit[1] == 0);
			if (!ends && !wide && !isText(unit[0])) {
				break;
			}
			text.write(unit);
		}
		int characters = text.size() / step - (ends ? 1 : 0);
		if (characters < 1) {
			throw rejected("There is no text at " + address);
		}
		if (program.getListing().getInstructionContaining(address) != null) {
			undefine(program, address);
		}
		create(program, address, wide ? UnicodeDataType.dataType : StringDataType.dataType,
			text.size());
		return address + " is a text of " + characters +
			(characters == 1 ? " character now" : " characters now");
	}

	private static boolean isText(byte b) {
		return b >= ' ' && b != 0x7f || b == '\t' || b == '\n' || b == '\r' || b < 0;
	}

	//==============================================================================================
	// Numbers
	//==============================================================================================

	/**
	 * Writes the number of an instruction or data item in another way.
	 *
	 * @param chosen the operand to look in first, or -1. Next are numbers that stand alone, because
	 * those in brackets are mostly offsets.
	 */
	static String format(Program program, Address address, int chosen, String wanted)
			throws Exception {
		CodeUnit unit = program.getListing().getCodeUnitContaining(address);
		if (unit instanceof Data data && data.isDefined()) {
			return format(program, data, wanted);
		}
		if (!(unit instanceof Instruction instruction)) {
			throw rejected("There is no number at " + address);
		}
		Address at = instruction.getMinAddress();
		String[] texts = new String[instruction.getNumOperands()];
		List<Integer> order = new ArrayList<>();
		for (int i = 0; i < texts.length; i++) {
			texts[i] = CodeUnitFormat.DEFAULT.getOperandRepresentationString(instruction, i);
			order.add(i);
		}
		order.sort(Comparator.comparing((Integer i) -> i != chosen)
				.thenComparing(i -> texts[i].contains("[")));
		for (int i : order) {
			var shown = NUMBER.matcher(texts[i]);
			if (!shown.find()) {
				continue;
			}
			for (Object part : instruction.getOpObjects(i)) {
				if (part instanceof Scalar number) {
					String now = shown.group();
					String name = Numbers.written(number.getUnsignedValue(), number.bitLength(),
						number.isSigned() && number.getSignedValue() < 0, now, wanted);
					forget(program, at, i, number);
					// Without anything else, it is hexadecimal.
					if (!name.startsWith("0x")) {
						run(program, new SetEquateCmd(name, at, i, number.getValue()));
					}
					return "The number is " + name + " now";
				}
			}
		}
		throw rejected("There is no number at " + at);
	}

	private static void run(Program program, SetEquateCmd command) throws BridgeException {
		if (!command.applyTo(program)) {
			throw rejected(command.getStatusMsg());
		}
	}

	private static void forget(Program program, Address address, int operand, Scalar number) {
		Equate old = program.getEquateTable().getEquate(address, operand, number.getValue());
		if (old == null) {
			return;
		}
		old.removeReference(address, operand);
		if (old.getReferenceCount() == 0) {
			program.getEquateTable().removeEquate(old.getName());
		}
	}

	private static String format(Program program, Data data, String wanted) throws Exception {
		DataType type = data.getDataType();
		if (type instanceof Undefined && type.getLength() <= 8 &&
			Integer.bitCount(type.getLength()) == 1) {
			// These are always hexadecimal.
			Address start = data.getMinAddress();
			makeData(program, start, List.of("byte", "word", "dword", "qword")
					.get(Integer.numberOfTrailingZeros(type.getLength())));
			data = program.getListing().getDefinedDataAt(start);
			type = data.getDataType();
		}
		if (!(type instanceof AbstractIntegerDataType ||
			type instanceof Array array && array.getDataType() instanceof AbstractIntegerDataType)) {
			throw rejected("There is no number at " + data.getMinAddress());
		}
		FormatSettingsDefinition formats = FormatSettingsDefinition.DEF;
		int format = switch (wanted) {
			case "toggle" -> formats.getChoice(data) == FormatSettingsDefinition.HEX
					? FormatSettingsDefinition.DECIMAL
					: FormatSettingsDefinition.HEX;
			case "hex" -> FormatSettingsDefinition.HEX;
			case "decimal" -> FormatSettingsDefinition.DECIMAL;
			case "binary" -> FormatSettingsDefinition.BINARY;
			case "character" -> FormatSettingsDefinition.CHAR;
			default -> throw new BridgeException("bad_request", "There is no format " + wanted);
		};
		formats.setChoice(data, format);
		return "The number is written in another way now";
	}
}
