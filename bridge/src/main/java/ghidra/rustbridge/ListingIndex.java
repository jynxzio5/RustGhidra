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

import ghidra.framework.model.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;

/**
 * Maps listing rows to addresses, so a front end can scroll a whole program while asking only for
 * the rows on screen. Runs of undefined bytes share rows instead of taking one row per byte.
 * <p>
 * Programs can have millions of rows. They are kept in pieces, and after an edit only the pieces it
 * touched are made again.
 */
class ListingIndex {

	/** The ones after UNDEFINED are only there with all details. */
	enum Kind {
		BLOCK, FUNCTION, PRE_COMMENT, LABEL, UNIT, UNDEFINED,
		/** The line above a function. */
		HEAD,
		SIGNATURE,
		/** A variable on the stack. */
		VARIABLE,
		/** The line below a function. */
		END,
		/** Where code does not go on to what is below it. */
		BREAK,
		EMPTY
	}

	static final int UNDEFINED_BYTES_PER_ROW = 8;
	private static final int PIECE_BITS = 16;
	/** With more changes than this, starting over is quicker than looking at each. */
	private static final int MOST_TOUCHED = 20_000;
	private static final Kind[] KINDS = Kind.values();

	private final Program program;
	/** Whether functions have a heading, their stack variables and an end. */
	private final boolean detailed;
	private final Changes changes;
	private final EventQueueID queue;
	private List<Piece> pieces = List.of();
	/** The first row of each piece. */
	private int[] firstRows = {};
	private int size;

	ListingIndex(Program program, boolean detailed) {
		this.program = program;
		this.detailed = detailed;
		changes = new Changes(detailed);
		queue = program.createPrivateEventQueue(changes, 500);
		update();
	}

	void dispose() {
		program.removePrivateEventQueue(queue);
	}

	/** Catches up with what has changed in the program since the last time. */
	void update() {
		program.flushPrivateEventQueue(queue);
		Set<Address> resized = changes.takeResized();
		Set<Place> touched = changes.take();
		if (touched == null) {
			pieces = new ArrayList<>();
			for (MemoryBlock block : program.getMemory().getBlocks()) {
				addPieces(block);
			}
			pieces.forEach(this::fill);
		}
		else {
			for (Piece piece : pieces) {
				if (piece.isIn(touched) || !Collections.disjoint(piece.ended, resized)) {
					fill(piece);
				}
			}
		}
		firstRows = new int[pieces.size()];
		size = 0;
		for (int i = 0; i < firstRows.length; i++) {
			firstRows[i] = size;
			size += pieces.get(i).rows;
		}
	}

	int size() {
		return size;
	}

	boolean isDetailed() {
		return detailed;
	}

	/** {@return which of the variables of its function a row is about} */
	int variable(int row) {
		int at = pieceOf(row);
		Piece piece = pieces.get(at);
		int entry = piece.entryOf(row - firstRows[at]);
		int first = entry;
		while (first > 0 && KINDS[piece.kinds[first - 1]] == Kind.VARIABLE) {
			first--;
		}
		return entry - first;
	}

	/** {@return the variables on the stack of a function, from the lowest address up} */
	static List<Variable> variables(Function function) {
		if (function.isThunk() || function.isExternal()) {
			return List.of();
		}
		return Arrays.asList(function.getStackFrame().getStackVariables());
	}

	Address address(int row) {
		int at = pieceOf(row);
		return pieces.get(at).address(row - firstRows[at]);
	}

	Kind kind(int row) {
		int at = pieceOf(row);
		Piece piece = pieces.get(at);
		return KINDS[piece.kinds[piece.entryOf(row - firstRows[at])]];
	}

	long length(int row) {
		int at = pieceOf(row);
		return pieces.get(at).length(row - firstRows[at]);
	}

	private int pieceOf(int row) {
		int at = Arrays.binarySearch(firstRows, row);
		if (at < 0) {
			return -at - 2;
		}
		// Pieces without rows start at the same row as the one after them.
		while (at + 1 < firstRows.length && firstRows[at + 1] == row) {
			at++;
		}
		return at;
	}

	/**
	 * {@return the first row of the group that shows an address, or -1 if no row does. For a
	 * function, it is the one with its name}
	 * @param target the address to find
	 */
	int locate(Address target) {
		int row = first(target);
		while (row >= 0 && row + 1 < size && isAboveName(kind(row))) {
			row++;
		}
		return row;
	}

	private static boolean isAboveName(Kind kind) {
		return kind == Kind.HEAD || kind == Kind.SIGNATURE || kind == Kind.EMPTY;
	}

	private int first(Address target) {
		int low = 0;
		int high = pieces.size() - 1;
		while (low <= high) {
			int middle = (low + high) >>> 1;
			if (pieces.get(middle).start.compareTo(target) <= 0) {
				low = middle + 1;
			}
			else {
				high = middle - 1;
			}
		}
		// What covers the address may begin some pieces earlier.
		for (int at = high; at >= 0; at--) {
			Piece piece = pieces.get(at);
			if (!piece.start.hasSameAddressSpace(target)) {
				return -1;
			}
			int row = piece.locate(target.subtract(piece.start));
			if (row != Piece.NONE_BEFORE) {
				return row < 0 ? -1 : firstRows[at] + row;
			}
		}
		return -1;
	}

	private void addPieces(MemoryBlock block) {
		Address start = block.getStart();
		// Uninitialized memory shows as one row however large it is, so it stays in one piece.
		while (block.isInitialized()) {
			long left = block.getEnd().subtract(start);
			long room = (1L << PIECE_BITS) - 1 - (start.getOffset() & ((1L << PIECE_BITS) - 1));
			if (Long.compareUnsigned(left, room) <= 0) {
				break;
			}
			pieces.add(new Piece(block, start, start.add(room)));
			start = start.add(room + 1);
		}
		pieces.add(new Piece(block, start, block.getEnd()));
	}

	private void fill(Piece piece) {
		piece.clear();
		if (piece.start.equals(piece.block.getStart())) {
			piece.add(0, Kind.BLOCK, piece.block.getSize());
		}
		Listing listing = program.getListing();
		Address first = piece.start;
		CodeUnit across = listing.getCodeUnitContaining(first);
		if (across != null && across.getMinAddress().compareTo(first) < 0) {
			if (across.getMaxAddress().compareTo(piece.end) >= 0) {
				return;
			}
			first = across.getMaxAddress().next();
		}
		AddressSet range = new AddressSet(first, piece.end);
		Headers headers = new Headers(piece, range);
		Set<Long> ends = detailed ? ends(piece) : Set.of();
		InstructionIterator instructions = listing.getInstructions(range, true);
		DataIterator data = listing.getDefinedData(range, true);
		CodeUnit nextInstruction = instructions.hasNext() ? instructions.next() : null;
		CodeUnit nextData = data.hasNext() ? data.next() : null;
		long cursor = first.subtract(piece.start);
		while (nextInstruction != null || nextData != null) {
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
			long start = unit.getMinAddress().subtract(piece.start);
			addUndefined(piece, headers, cursor, start);
			headers.addAt(start);
			piece.add(start, Kind.UNIT, unit.getLength());
			cursor = start + unit.getLength();
			if (!detailed) {
				continue;
			}
			if (ends.contains(cursor - 1)) {
				piece.add(start, Kind.END, unit.getLength());
				piece.add(start, Kind.EMPTY, unit.getLength());
			}
			else if (unit instanceof Instruction instruction && !instruction.hasFallthrough()) {
				piece.add(start, Kind.BREAK, unit.getLength());
			}
		}
		addUndefined(piece, headers, cursor, piece.end.subtract(piece.start) + 1);
		piece.trim();
	}

	/** Where functions end, as the offsets of their last bytes in a piece. */
	private Set<Long> ends(Piece piece) {
		Set<Long> ends = new HashSet<>();
		FunctionManager functions = program.getFunctionManager();
		Function across = functions.getFunctionContaining(piece.start);
		if (across != null && !across.getEntryPoint().equals(piece.start)) {
			addEnd(piece, across, ends);
		}
		for (Function function : functions.getFunctions(new AddressSet(piece.start, piece.end),
			true)) {
			addEnd(piece, function, ends);
		}
		return ends;
	}

	/** Some functions have other parts far away, which do not count. */
	private static void addEnd(Piece piece, Function function, Set<Long> ends) {
		AddressRange part = function.getBody().getRangeContaining(function.getEntryPoint());
		if (part != null && part.getMaxAddress().compareTo(piece.start) >= 0 &&
			part.getMaxAddress().compareTo(piece.end) <= 0) {
			ends.add(part.getMaxAddress().subtract(piece.start));
			piece.ended.add(function.getEntryPoint());
		}
	}

	/** Adds the bytes from one offset up to another, with a new entry wherever something is named. */
	private static void addUndefined(Piece piece, Headers headers, long from, long to) {
		long cursor = from;
		while (cursor < to) {
			headers.addAt(cursor);
			long next = Math.min(to, headers.after(cursor));
			piece.add(cursor, Kind.UNDEFINED, next - cursor);
			cursor = next;
		}
	}

	/** The places in a piece that have rows of their own above them. */
	private class Headers {
		private final Piece piece;
		private final NavigableSet<Long> labels = new TreeSet<>();
		private final NavigableSet<Long> comments = new TreeSet<>();

		Headers(Piece piece, AddressSetView range) {
			this.piece = piece;
			SymbolIterator symbols = program.getSymbolTable().getPrimarySymbolIterator(range, true);
			while (symbols.hasNext()) {
				labels.add(symbols.next().getAddress().subtract(piece.start));
			}
			// Default labels such as LAB_00401000 exist only because something refers to them.
			AddressIterator targets =
				program.getReferenceManager().getReferenceDestinationIterator(range, true);
			while (targets.hasNext()) {
				labels.add(targets.next().subtract(piece.start));
			}
			AddressIterator commented =
				program.getListing().getCommentAddressIterator(CommentType.PRE, range, true);
			while (commented.hasNext()) {
				comments.add(commented.next().subtract(piece.start));
			}
		}

		void addAt(long offset) {
			boolean label = labels.contains(offset);
			// A function always has a symbol.
			Function function = !label ? null
					: program.getFunctionManager().getFunctionAt(piece.start.add(offset));
			if (function != null && detailed) {
				addDetails(offset, function);
			}
			else if (function != null) {
				piece.add(offset, Kind.FUNCTION, 1);
			}
			if (comments.contains(offset)) {
				piece.add(offset, Kind.PRE_COMMENT, 1);
			}
			if (label && function == null) {
				if (detailed && program.getListing()
						.getInstructionAt(piece.start.add(offset)) != null) {
					piece.add(offset, Kind.EMPTY, 1);
				}
				piece.add(offset, Kind.LABEL, 1);
			}
		}

		private void addDetails(long offset, Function function) {
			for (Kind kind : List.of(Kind.HEAD, Kind.EMPTY, Kind.SIGNATURE, Kind.FUNCTION,
				Kind.EMPTY)) {
				piece.add(offset, kind, 1);
			}
			int count = variables(function).size();
			for (int i = 0; i < count; i++) {
				piece.add(offset, Kind.VARIABLE, 1);
			}
			if (count > 0) {
				piece.add(offset, Kind.EMPTY, 1);
			}
		}

		long after(long offset) {
			Long label = labels.higher(offset);
			Long comment = comments.higher(offset);
			return Math.min(label == null ? Long.MAX_VALUE : label,
				comment == null ? Long.MAX_VALUE : comment);
		}
	}

	/** The rows of up to 64 KB. A run of undefined bytes is one entry, however many rows it has. */
	private static class Piece {
		static final int NONE_BEFORE = Integer.MIN_VALUE;

		final MemoryBlock block;
		final Address start;
		final Address end;
		/** Undefined rows end at multiples of eight, wherever the run starts. */
		private final int shift;
		private long[] offsets;
		private long[] lengths;
		private byte[] kinds;
		private int[] firstRow;
		private int entries;
		private int rows;
		/** The functions that end here, by where they start. */
		private final Set<Address> ended = new HashSet<>();

		Piece(MemoryBlock block, Address start, Address end) {
			this.block = block;
			this.start = start;
			this.end = end;
			shift = (int) (start.getOffset() & (UNDEFINED_BYTES_PER_ROW - 1));
			clear();
		}

		void clear() {
			offsets = new long[16];
			lengths = new long[16];
			kinds = new byte[16];
			firstRow = new int[16];
			entries = 0;
			rows = 0;
			ended.clear();
		}

		void trim() {
			resize(entries);
		}

		private void resize(int length) {
			offsets = Arrays.copyOf(offsets, length);
			lengths = Arrays.copyOf(lengths, length);
			kinds = Arrays.copyOf(kinds, length);
			firstRow = Arrays.copyOf(firstRow, length);
		}

		boolean isIn(Set<Place> touched) {
			long last = end.getOffset() >>> PIECE_BITS;
			for (long at = start.getOffset() >>> PIECE_BITS; at <= last; at++) {
				if (touched.contains(new Place(start.getAddressSpace(), at))) {
					return true;
				}
			}
			return false;
		}

		void add(long offset, Kind kind, long length) {
			if (entries == offsets.length) {
				resize(entries * 2);
			}
			offsets[entries] = offset;
			lengths[entries] = length;
			kinds[entries] = (byte) kind.ordinal();
			firstRow[entries] = rows;
			entries++;
			rows += isRun(entries - 1) ? rowInRun(offset, offset + length - 1) + 1 : 1;
		}

		private boolean isRun(int entry) {
			return kinds[entry] == Kind.UNDEFINED.ordinal() && block.isInitialized();
		}

		private int rowInRun(long from, long offset) {
			return (int) ((offset + shift) / UNDEFINED_BYTES_PER_ROW -
				(from + shift) / UNDEFINED_BYTES_PER_ROW);
		}

		int entryOf(int row) {
			int at = Arrays.binarySearch(firstRow, 0, entries, row);
			return at < 0 ? -at - 2 : at;
		}

		private long offset(int row, int entry) {
			int into = row - firstRow[entry];
			long from = offsets[entry];
			return into == 0 ? from
					: ((from + shift) / UNDEFINED_BYTES_PER_ROW + into) * UNDEFINED_BYTES_PER_ROW -
						shift;
		}

		Address address(int row) {
			return start.add(offset(row, entryOf(row)));
		}

		long length(int row) {
			int entry = entryOf(row);
			if (!isRun(entry)) {
				return lengths[entry];
			}
			long from = offset(row, entry);
			long rowEnd = ((from + shift) / UNDEFINED_BYTES_PER_ROW + 1) * UNDEFINED_BYTES_PER_ROW -
				shift;
			return Math.min(rowEnd, offsets[entry] + lengths[entry]) - from;
		}

		/** Finds the first row about an offset: -1 if nothing covers it, or NONE_BEFORE. */
		int locate(long target) {
			int low = 0;
			int high = entries - 1;
			while (low <= high) {
				int middle = (low + high) >>> 1;
				if (offsets[middle] <= target) {
					low = middle + 1;
				}
				else {
					high = middle - 1;
				}
			}
			// The heading of the block covers everything, and something before it may as well.
			if (high < 0) {
				return NONE_BEFORE;
			}
			if (target - offsets[high] >= lengths[high]) {
				return -1;
			}
			if (isRun(high)) {
				int into = rowInRun(offsets[high], target);
				if (into > 0) {
					return firstRow[high] + into;
				}
			}
			while (high > 0 && offsets[high - 1] == offsets[high] &&
				kinds[high - 1] != Kind.BLOCK.ordinal()) {
				high--;
			}
			return firstRow[high];
		}
	}

	private record Place(AddressSpace space, long number) {}

	/** Collects which pieces are out of date. */
	private static class Changes implements DomainObjectListener {
		private final boolean detailed;
		/** Null when everything is. */
		private Set<Place> touched;
		/** The functions that may end somewhere else now. */
		private Set<Address> resized = new HashSet<>();

		Changes(boolean detailed) {
			this.detailed = detailed;
		}

		synchronized Set<Address> takeResized() {
			Set<Address> taken = resized;
			resized = new HashSet<>();
			return taken;
		}

		synchronized Set<Place> take() {
			Set<Place> taken = touched;
			touched = new HashSet<>();
			return taken;
		}

		@Override
		public synchronized void domainObjectChanged(DomainObjectChangedEvent event) {
			for (DomainObjectChangeRecord change : event) {
				if (touched == null) {
					return;
				}
				note(change);
				if (touched != null && touched.size() > MOST_TOUCHED) {
					touched = null;
				}
			}
		}

		private void note(DomainObjectChangeRecord change) {
			if (change.getEventType() instanceof DomainObjectEvent event) {
				if (event == DomainObjectEvent.RESTORED) {
					touched = null;
				}
				return;
			}
			if (!(change.getEventType() instanceof ProgramEvent event)) {
				touched = null;
				return;
			}
			if (detailed) {
				noteDetails(event, change);
			}
			switch (event) {
				case CODE_ADDED, CODE_REMOVED, CODE_REPLACED, COMMENT_CHANGED, FUNCTION_ADDED,
						FUNCTION_REMOVED, SYMBOL_ADDED, SYMBOL_REMOVED, SYMBOL_RENAMED,
						SYMBOL_PRIMARY_STATE_CHANGED, SYMBOL_ADDRESS_CHANGED, REFERENCE_ADDED,
						REFERENCE_REMOVED -> {
					touch(change);
				}
				case MEMORY_BYTES_CHANGED, SYMBOL_SOURCE_CHANGED, SYMBOL_ANCHOR_FLAG_CHANGED,
						SYMBOL_SCOPE_CHANGED, SYMBOL_ASSOCIATION_ADDED, SYMBOL_ASSOCIATION_REMOVED,
						SYMBOL_DATA_CHANGED, EXTERNAL_ENTRY_ADDED, EXTERNAL_ENTRY_REMOVED,
						EXTERNAL_NAME_ADDED, EXTERNAL_NAME_REMOVED, EXTERNAL_NAME_CHANGED,
						EXTERNAL_REFERENCE_ADDED, EXTERNAL_REFERENCE_REMOVED,
						REFERENCE_TYPE_CHANGED, REFERNCE_PRIMARY_SET, REFERENCE_PRIMARY_REMOVED,
						EQUATE_ADDED, EQUATE_REMOVED, EQUATE_REFERENCE_ADDED,
						EQUATE_REFERENCE_REMOVED, EQUATE_RENAMED, PROGRAM_TREE_CREATED,
						PROGRAM_TREE_REMOVED, PROGRAM_TREE_RENAMED, GROUP_ADDED, GROUP_REMOVED,
						GROUP_RENAMED, GROUP_COMMENT_CHANGED, GROUP_ALIAS_CHANGED, GROUP_REPARENTED,
						MODULE_REORDERED, FRAGMENT_MOVED, FRAGMENT_CHANGED, DATA_TYPE_CATEGORY_ADDED,
						DATA_TYPE_CATEGORY_REMOVED, DATA_TYPE_CATEGORY_RENAMED,
						DATA_TYPE_CATEGORY_MOVED, DATA_TYPE_ADDED, DATA_TYPE_RENAMED,
						DATA_TYPE_MOVED, SOURCE_ARCHIVE_ADDED, SOURCE_ARCHIVE_CHANGED,
						BOOKMARK_TYPE_ADDED, BOOKMARK_TYPE_REMOVED, BOOKMARK_ADDED, BOOKMARK_REMOVED,
						BOOKMARK_CHANGED, FUNCTION_TAG_CREATED, FUNCTION_TAG_CHANGED,
						FUNCTION_TAG_DELETED, FUNCTION_TAG_APPLIED, FUNCTION_TAG_UNAPPLIED,
						FUNCTION_BODY_CHANGED, FUNCTION_CHANGED, VARIABLE_REFERENCE_ADDED,
						VARIABLE_REFERENCE_REMOVED, FALLTHROUGH_CHANGED, FLOW_OVERRIDE_CHANGED,
						CODE_UNIT_PROPERTY_CHANGED, CODE_UNIT_PROPERTY_ALL_REMOVED,
						CODE_UNIT_PROPERTY_RANGE_REMOVED, ADDRESS_PROPERTY_MAP_ADDED,
						ADDRESS_PROPERTY_MAP_REMOVED, ADDRESS_PROPERTY_MAP_CHANGED,
						INT_PROPERTY_MAP_ADDED, INT_PROPERTY_MAP_REMOVED, INT_PROPERTY_MAP_CHANGED -> {
					// These change what is in a row at most, not which rows there are.
				}
				default -> touched = null;
			}
		}

		private void noteDetails(ProgramEvent event, DomainObjectChangeRecord change) {
			if (!(change instanceof ProgramChangeRecord record)) {
				return;
			}
			switch (event) {
				case FUNCTION_ADDED, FUNCTION_REMOVED, FUNCTION_BODY_CHANGED, FUNCTION_CHANGED -> {
					if (record.getStart() == null) {
						return;
					}
					touch(record.getStart(), record.getStart());
					if (event != ProgramEvent.FUNCTION_CHANGED) {
						resized.add(record.getStart());
					}
					AddressSetView body = record.getOldValue() instanceof AddressSetView old ? old
							: record.getObject() instanceof Function function && !function.isDeleted()
									? function.getBody()
									: null;
					AddressRange part =
						body == null ? null : body.getRangeContaining(record.getStart());
					if (part != null) {
						touch(part.getMaxAddress(), part.getMaxAddress());
					}
				}
				case SYMBOL_ADDED, SYMBOL_RENAMED, SYMBOL_REMOVED -> {
					for (Object about : Arrays.asList(record.getObject(), record.getOldValue(),
						record.getNewValue())) {
						if (about instanceof Symbol symbol && !symbol.isDeleted() &&
							symbol.getSymbolType().equals(SymbolType.LOCAL_VAR) &&
							symbol.getParentNamespace() instanceof Function function) {
							touch(function.getEntryPoint(), function.getEntryPoint());
						}
					}
				}
				default -> {
					// Nothing more than without details.
				}
			}
		}

		private void touch(DomainObjectChangeRecord change) {
			if (change instanceof ProgramChangeRecord record && record.getStart() != null) {
				touch(record.getStart(), record.getEnd());
				// The label is where a reference leads.
				for (Object about : Arrays.asList(record.getObject(), record.getOldValue(),
					record.getNewValue())) {
					if (about instanceof Reference reference) {
						touch(reference.getToAddress(), reference.getToAddress());
					}
				}
			}
			else {
				touched = null;
			}
		}

		private void touch(Address from, Address to) {
			if (touched == null || !from.isMemoryAddress()) {
				return;
			}
			long first = from.getOffset() >>> PIECE_BITS;
			long last = to == null ? first : to.getOffset() >>> PIECE_BITS;
			if (last - first > MOST_TOUCHED) {
				touched = null;
				return;
			}
			for (long at = first; at <= last; at++) {
				touched.add(new Place(from.getAddressSpace(), at));
			}
		}
	}
}
