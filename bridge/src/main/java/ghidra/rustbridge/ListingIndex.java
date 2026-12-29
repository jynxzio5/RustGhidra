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

import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

/**
 * Maps listing rows to addresses, so a front end can scroll a whole program while asking only for
 * the rows on screen. Runs of undefined bytes share rows instead of taking one row per byte.
 */
class ListingIndex {

	enum Kind {
		BLOCK, FUNCTION, PRE_COMMENT, LABEL, UNIT, UNDEFINED
	}

	static final int UNDEFINED_BYTES_PER_ROW = 8;
	private static final Kind[] KINDS = Kind.values();

	private final List<Address> addresses = new ArrayList<>();
	private byte[] kinds = new byte[1024];
	private long[] lengths = new long[1024];

	ListingIndex(Program program) {
		Listing listing = program.getListing();
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			add(block.getStart(), Kind.BLOCK, block.getSize());
			AddressSet range = new AddressSet(block.getStart(), block.getEnd());
			NavigableSet<Address> labels = labelAddresses(program, range);

			InstructionIterator instructions = listing.getInstructions(range, true);
			DataIterator data = listing.getDefinedData(range, true);
			CodeUnit nextInstruction = instructions.hasNext() ? instructions.next() : null;
			CodeUnit nextData = data.hasNext() ? data.next() : null;
			Address cursor = block.getStart();

			while (cursor != null && (nextInstruction != null || nextData != null)) {
				CodeUnit unit;
				if (nextData == null || (nextInstruction != null &&
					nextInstruction.getMinAddress().compareTo(nextData.getMinAddress()) < 0)) {
					unit = nextInstruction;
					nextInstruction = instructions.hasNext() ? instructions.next() : null;
				}
				else {
					unit = nextData;
					nextData = data.hasNext() ? data.next() : null;
				}
				Address start = unit.getMinAddress();
				if (cursor.compareTo(start) < 0) {
					addUndefined(program, block, cursor, start.previous(), labels);
				}
				addHeaders(program, start, labels);
				add(start, Kind.UNIT, unit.getLength());
				cursor = nextWithin(block, unit.getMaxAddress());
			}
			if (cursor != null) {
				addUndefined(program, block, cursor, block.getEnd(), labels);
			}
		}
	}

	int size() {
		return addresses.size();
	}

	Address address(int row) {
		return addresses.get(row);
	}

	Kind kind(int row) {
		return KINDS[kinds[row]];
	}

	long length(int row) {
		return lengths[row];
	}

	/**
	 * {@return the first row of the group that shows an address, or -1 if no row does}
	 * @param target the address to find
	 */
	int locate(Address target) {
		int low = 0;
		int high = addresses.size() - 1;
		int found = -1;
		while (low <= high) {
			int middle = (low + high) >>> 1;
			if (addresses.get(middle).compareTo(target) <= 0) {
				found = middle;
				low = middle + 1;
			}
			else {
				high = middle - 1;
			}
		}
		if (found < 0) {
			return -1;
		}
		Address start = addresses.get(found);
		if (!start.hasSameAddressSpace(target) || target.subtract(start) >= lengths[found]) {
			return -1;
		}
		while (found > 0 && kind(found - 1) != Kind.BLOCK &&
			addresses.get(found - 1).equals(start)) {
			found--;
		}
		return found;
	}

	private void add(Address address, Kind kind, long length) {
		int row = addresses.size();
		if (row == kinds.length) {
			kinds = Arrays.copyOf(kinds, row * 2);
			lengths = Arrays.copyOf(lengths, row * 2);
		}
		addresses.add(address);
		kinds[row] = (byte) kind.ordinal();
		lengths[row] = length;
	}

	private void addHeaders(Program program, Address address, NavigableSet<Address> labels) {
		boolean isFunction = program.getFunctionManager().getFunctionAt(address) != null;
		if (isFunction) {
			add(address, Kind.FUNCTION, 1);
		}
		if (program.getListing().getComment(CommentType.PRE, address) != null) {
			add(address, Kind.PRE_COMMENT, 1);
		}
		if (!isFunction && labels.contains(address)) {
			add(address, Kind.LABEL, 1);
		}
	}

	private void addUndefined(Program program, MemoryBlock block, Address from, Address to,
			NavigableSet<Address> labels) {
		Address cursor = from;
		while (cursor != null && cursor.compareTo(to) <= 0) {
			addHeaders(program, cursor, labels);
			long length = to.subtract(cursor) + 1;
			Address nextLabel = labels.higher(cursor);
			if (nextLabel != null && nextLabel.compareTo(to) <= 0) {
				length = nextLabel.subtract(cursor);
			}
			// Uninitialized memory has no bytes to show, so one row covers all of it.
			if (block.isInitialized()) {
				length = Math.min(length, UNDEFINED_BYTES_PER_ROW);
			}
			add(cursor, Kind.UNDEFINED, length);
			cursor = nextWithin(block, cursor.add(length - 1));
		}
	}

	private static Address nextWithin(MemoryBlock block, Address last) {
		return last.compareTo(block.getEnd()) >= 0 ? null : last.next();
	}

	private static NavigableSet<Address> labelAddresses(Program program, AddressSetView range) {
		NavigableSet<Address> result = new TreeSet<>();
		SymbolIterator symbols = program.getSymbolTable().getPrimarySymbolIterator(range, true);
		while (symbols.hasNext()) {
			result.add(symbols.next().getAddress());
		}
		// Default labels such as LAB_00401000 exist only because something refers to them.
		AddressIterator targets =
			program.getReferenceManager().getReferenceDestinationIterator(range, true);
		while (targets.hasNext()) {
			result.add(targets.next());
		}
		return result;
	}
}
