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
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;

import com.google.gson.*;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.rustbridge.BridgeServer.Lane;
import ghidra.rustbridge.BridgeServer.Route;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Finds the next place with a text, bytes or a number, or all of them. */
final class SearchTools {
	private static final int MOST_FOUND = 100_000;
	private static final int STEP = 1 << 20;

	private final Session session;

	SearchTools(Session session) {
		this.session = session;
	}

	Map<String, Route> routes() {
		return Map.of("search.run", new Route(Lane.JOB, this::run));
	}

	/** Bytes to look for, some of which can be anything. */
	record Bytes(byte[] bytes, byte[] mask, int first) {

		/** Reads "48 8b ?? 05", "488b" and "\"text\"". */
		static Bytes read(String text) throws BridgeException {
			String trimmed = text.trim();
			ByteArrayOutputStream bytes = new ByteArrayOutputStream();
			ByteArrayOutputStream mask = new ByteArrayOutputStream();
			Matcher parts = Pattern.compile("\"([^\"]*)\"|[^\\s,\"]+").matcher(trimmed);
			boolean single = !trimmed.matches(".*[\\s,\"].*") && trimmed.length() > 2;
			while (parts.find()) {
				if (parts.group(1) != null) {
					byte[] letters = parts.group(1).getBytes(StandardCharsets.UTF_8);
					bytes.writeBytes(letters);
					for (int i = 0; i < letters.length; i++) {
						mask.write(0xff);
					}
					continue;
				}
				String part = parts.group();
				for (String one : single ? part.split("(?<=\\G..)") : new String[] { part }) {
					if (one.matches("\\?{1,2}")) {
						bytes.write(0);
						mask.write(0);
						continue;
					}
					if (!one.matches(single ? "[0-9a-fA-F]{2}" : "[0-9a-fA-F]{1,2}")) {
						throw new BridgeException("bad_request", "\"" + one +
							"\" is not a byte. Write bytes as two hex digits, and ?? for any byte.");
					}
					bytes.write(Integer.parseInt(one, 16));
					mask.write(0xff);
				}
			}
			byte[] masks = mask.toByteArray();
			int first = 0;
			while (first < masks.length && masks[first] == 0) {
				first++;
			}
			if (first == masks.length) {
				throw new BridgeException("bad_request", "Give at least one byte that is not ??.");
			}
			return new Bytes(bytes.toByteArray(), masks, first);
		}

		private boolean isAt(byte[] buffer, int at) {
			if (buffer[at + first] != bytes[first]) {
				return false;
			}
			for (int i = 0; i < bytes.length; i++) {
				if ((buffer[at + i] & mask[i]) != bytes[i]) {
					return false;
				}
			}
			return true;
		}

		/** Memory.findBytes reads one byte at a time, which takes long in a large program. */
		void find(Program program, Address from, Found found, TaskMonitor monitor)
				throws Exception {
			byte[] buffer = new byte[STEP + bytes.length - 1];
			for (MemoryBlock block : program.getMemory().getBlocks()) {
				if (!block.isInitialized() || from != null && block.getEnd().compareTo(from) < 0) {
					continue;
				}
				long start = from != null && block.contains(from) ? from.subtract(block.getStart()) : 0;
				for (; start < block.getSize(); start += STEP) {
					monitor.checkCancelled();
					int count = block.getBytes(block.getStart().add(start), buffer, 0,
						(int) Math.min(buffer.length, block.getSize() - start));
					for (int at = 0; at < STEP && at + bytes.length <= count; at++) {
						if (isAt(buffer, at) && !found.at(block.getStart().add(start + at))) {
							return;
						}
					}
				}
			}
		}
	}

	/** Takes what is found, and says whether to go on. */
	interface Found {
		boolean at(Address address);
	}

	private JsonElement run(JsonObject p, TaskMonitor monitor) throws Exception {
		Program program = session.requireProgram();
		Style style = session.style();
		boolean all = has(p, "all") && p.get("all").getAsBoolean();
		Address from = null;
		if (!all && has(p, "from")) {
			// It goes on after the place where it is.
			Address here = address(program, string(p, "from"));
			from = here.next();
			if (from == null) {
				from = here;
			}
		}
		String what = string(p, "what");
		NavigableMap<Address, String> found = new TreeMap<>();
		int most = all ? MOST_FOUND : 1;
		switch (what) {
			case "bytes" -> {
				Bytes bytes = Bytes.read(string(p, "find"));
				bytes.find(program, from, address -> {
					found.put(address, null);
					return found.size() < most;
				}, monitor);
			}
			case "text" -> text(program, style, pattern(p), from, most, found, monitor);
			case "number" -> number(program, readNumber(string(p, "find")), from, most, found,
				monitor);
			case "code" -> {
				Instruction next = program.getListing().getInstructionAfter(last(program, from));
				if (next != null) {
					found.put(next.getMinAddress(), null);
				}
			}
			case "data" -> {
				Data next = program.getListing().getDefinedDataAfter(last(program, from));
				if (next != null) {
					found.put(next.getMinAddress(), null);
				}
			}
			case "unexplored" -> {
				Data next = program.getListing().getUndefinedDataAfter(last(program, from), monitor);
				if (next != null) {
					found.put(next.getMinAddress(), null);
				}
			}
			default -> throw new BridgeException("bad_request", "Cannot look for " + what);
		}
		// Each kind of thing that is searched can have one before the others.
		while (!all && found.size() > 1) {
			found.pollLastEntry();
		}
		JsonArray rows = new JsonArray();
		for (Map.Entry<Address, String> one : found.entrySet()) {
			Address address = one.getKey();
			Function function = program.getFunctionManager().getFunctionContaining(address);
			CodeUnit unit = program.getListing().getCodeUnitContaining(address);
			boolean known = unit instanceof Instruction || unit instanceof Data d && d.isDefined();
			JsonObject row = new JsonObject();
			row.addProperty("address", address.toString());
			row.addProperty("function", function == null ? null : style.name(function));
			row.addProperty("text", one.getValue() != null ? one.getValue()
					: known ? style.line(unit) : hex(program, address, 8));
			rows.add(row);
		}
		JsonObject o = new JsonObject();
		o.add("rows", rows);
		o.addProperty("truncated", all && found.size() >= MOST_FOUND);
		return o;
	}

	/** The last address that is not part of a search. */
	private static Address last(Program program, Address from) {
		return from == null || from.previous() == null ? program.getMinAddress() : from.previous();
	}

	private static Pattern pattern(JsonObject p) throws BridgeException {
		String text = string(p, "find");
		if (text.isEmpty()) {
			throw new BridgeException("bad_request", "Write what to look for");
		}
		boolean exact = has(p, "case") && p.get("case").getAsBoolean();
		boolean regex = has(p, "regex") && p.get("regex").getAsBoolean();
		try {
			return Pattern.compile(regex ? text : Pattern.quote(text),
				exact ? 0 : Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
		}
		catch (PatternSyntaxException e) {
			throw new BridgeException("bad_request",
				"This is not a regular expression: " + e.getDescription());
		}
	}

	private static long readNumber(String text) throws BridgeException {
		String digits = text.trim();
		boolean negative = digits.startsWith("-");
		digits = negative ? digits.substring(1) : digits;
		try {
			long value = digits.matches("(?i)0x[0-9a-f]+") ? Long.parseUnsignedLong(digits.substring(2), 16)
					: digits.matches("(?i)[0-9a-f]+h")
							? Long.parseUnsignedLong(digits.substring(0, digits.length() - 1), 16)
							: Long.parseUnsignedLong(digits);
			return negative ? -value : value;
		}
		catch (NumberFormatException e) {
			throw new BridgeException("bad_request", text + " is not a number. Write 64, 0x40 or 40h");
		}
	}

	/** Looks at everything that the listing shows. What takes longest comes last. */
	private static void text(Program program, Style style, Pattern pattern, Address from, int most,
			NavigableMap<Address, String> found, TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		AddressSetView memory = program.getMemory();
		AddressSetView part = from == null ? memory
				: memory.intersectRange(from, memory.getMaxAddress().compareTo(from) < 0 ? from
						: memory.getMaxAddress());

		SymbolIterator symbols = program.getSymbolTable().getPrimarySymbolIterator(part, true);
		int count = 0;
		while (symbols.hasNext() && count < most) {
			monitor.checkCancelled();
			Symbol symbol = symbols.next();
			String name = style.name(symbol);
			if (pattern.matcher(name).find()) {
				found.putIfAbsent(symbol.getAddress(), name);
				count++;
			}
		}
		count = 0;
		for (Address address : listing.getCommentAddressIterator(upTo(part, found, most), true)) {
			monitor.checkCancelled();
			for (CommentType type : CommentType.values()) {
				String comment = listing.getComment(type, address);
				if (comment != null && pattern.matcher(comment).find()) {
					found.putIfAbsent(address, comment);
					count++;
				}
			}
			if (count >= most) {
				break;
			}
		}
		look(program, style, pattern, listing.getDefinedData(upTo(part, found, most), true), most,
			found, monitor);
		look(program, style, pattern, listing.getInstructions(upTo(part, found, most), true), most,
			found, monitor);
	}

	private static void look(Program program, Style style, Pattern pattern,
			Iterator<? extends CodeUnit> units, int most, NavigableMap<Address, String> found,
			TaskMonitor monitor) throws CancelledException {
		int count = 0;
		while (units.hasNext() && count < most) {
			monitor.checkCancelled();
			CodeUnit unit = units.next();
			String line = style.line(unit);
			if (pattern.matcher(line).find()) {
				found.put(unit.getMinAddress(), line);
				count++;
			}
		}
	}

	/** After something is found, only what is before it matters if one is enough. */
	private static AddressSetView upTo(AddressSetView part, NavigableMap<Address, String> found,
			int most) {
		return most > 1 || found.isEmpty() || part.isEmpty() ? part
				: part.intersectRange(part.getMinAddress(), found.firstKey());
	}

	private static void number(Program program, long wanted, Address from, int most,
			NavigableMap<Address, String> found, TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		Address start = from == null ? program.getMinAddress() : from;
		DataIterator data = listing.getDefinedData(start, true);
		int count = 0;
		while (data.hasNext() && count < most) {
			monitor.checkCancelled();
			Data one = data.next();
			if (one.getValue() instanceof Scalar number && isSame(number, wanted)) {
				found.put(one.getMinAddress(), null);
				count++;
			}
		}
		Address end = most == 1 && !found.isEmpty() ? found.firstKey() : null;
		InstructionIterator instructions = listing.getInstructions(start, true);
		count = 0;
		while (instructions.hasNext() && count < most) {
			monitor.checkCancelled();
			Instruction instruction = instructions.next();
			if (end != null && instruction.getMinAddress().compareTo(end) > 0) {
				break;
			}
			if (uses(instruction, wanted)) {
				found.put(instruction.getMinAddress(), null);
				count++;
			}
		}
	}

	private static boolean uses(Instruction instruction, long wanted) {
		for (int i = 0; i < instruction.getNumOperands(); i++) {
			for (Object part : instruction.getOpObjects(i)) {
				if (part instanceof Scalar number && isSame(number, wanted)) {
					return true;
				}
			}
		}
		return false;
	}

	private static boolean isSame(Scalar number, long wanted) {
		return number.getUnsignedValue() == wanted || number.getSignedValue() == wanted;
	}
}
