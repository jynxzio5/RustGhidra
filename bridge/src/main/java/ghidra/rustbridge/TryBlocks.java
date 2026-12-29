package ghidra.rustbridge;

import java.util.*;

import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.Symbol;

/**
 * Finds the {@code __try} blocks of a function in a 64-bit Windows program. The instructions show
 * nothing of them. They are in a table that Windows searches when there is an exception.
 */
final class TryBlocks {
	private static final int X86_64 = 0x8664;
	private static final int PE32_PLUS = 0x20b;
	/** Where the list of the functions is, counted from the start of the optional header. */
	private static final int FUNCTIONS = 136;
	private static final int FUNCTION_SIZE = 12;
	private static final int BLOCK_SIZE = 16;
	private static final int MOST_BLOCKS = 4096;
	/** In place of a filter: every exception is handled. */
	private static final long EVERY = 1;

	/** Something to say about an address. */
	record Note(Address at, String text) {}

	private final Program program;
	private final Memory memory;
	private final Address base;
	/** The places named in the notes, which change with those names. */
	private final Set<Address> named = new LinkedHashSet<>();
	private final Set<Note> notes = new LinkedHashSet<>();

	private TryBlocks(Program program) {
		this.program = program;
		memory = program.getMemory();
		base = program.getImageBase();
	}

	/** {@return the blocks of a function, or none if there is no table that can be read} */
	static TryBlocks of(Program program, Function function) {
		TryBlocks blocks = new TryBlocks(program);
		if (PeLoader.PE_NAME.equals(program.getExecutableFormat()) &&
			function.getEntryPoint().hasSameAddressSpace(blocks.base)) {
			try {
				blocks.find(function);
			}
			catch (MemoryAccessException | AddressOverflowException e) {
				// The table is not in this program, or it is damaged.
				blocks.notes.clear();
				blocks.named.clear();
			}
		}
		return blocks;
	}

	Set<Note> notes() {
		return notes;
	}

	Set<Address> named() {
		return named;
	}

	private void find(Function function) throws MemoryAccessException, AddressOverflowException {
		long start = number(0x3c);
		long optional = start + 24;
		if (half(start + 4) != X86_64 || half(optional) != PE32_PLUS) {
			return;
		}
		long functions = number(optional + FUNCTIONS);
		long row = search(functions, number(optional + FUNCTIONS + 4) / FUNCTION_SIZE,
			function.getEntryPoint().subtract(base));
		if (row < 0) {
			return;
		}
		long begin = number(row);
		long end = number(row + 4);
		long about = number(row + 8);
		// An odd one leads to another row, and those with 4 to the start of the same function.
		int flags = about % 2 == 1 ? 0 : (memory.getByte(at(about)) & 0xff) >> 3;
		if ((flags & 3) == 0 || (flags & 4) != 0) {
			return;
		}
		int codes = memory.getByte(at(about + 2)) & 0xff;
		// After the function that handles exceptions, there is what it needs to know. That is only
		// a list of blocks if it is the one for __try. The one for C++ has something else there.
		long list = about + 4 + 2L * (codes + codes % 2) + 4;
		long count = number(list);
		if (count == 0 || count > MOST_BLOCKS) {
			return;
		}
		for (long i = 0; i < count; i++) {
			long block = list + 4 + i * BLOCK_SIZE;
			if (!take(function, begin, end, number(block), number(block + 4), number(block + 8),
				number(block + 12))) {
				notes.clear();
				named.clear();
				return;
			}
		}
	}

	/** {@return the row of the function that starts there, or -1} They are in order, then zeros. */
	private long search(long rows, long count, long start)
			throws MemoryAccessException, AddressOverflowException {
		long low = 0;
		long high = rows == 0 ? -1 : count - 1;
		while (low <= high) {
			long middle = (low + high) / 2;
			long found = number(rows + middle * FUNCTION_SIZE);
			if (found == start) {
				return rows + middle * FUNCTION_SIZE;
			}
			if (found != 0 && found < start) {
				low = middle + 1;
			}
			else {
				high = middle - 1;
			}
		}
		return -1;
	}

	/** {@return whether this makes sense as a block of the function} */
	private boolean take(Function function, long begin, long end, long first, long after,
			long filter, long target) throws AddressOverflowException {
		if (first < begin || first >= after || after > end ||
			target != 0 && (target < begin || target >= end) || filter != EVERY && !isCode(filter)) {
			return false;
		}
		Address tried = at(first);
		Address done = at(after);
		if (target == 0) {
			// The filter is the code to run in the end.
			notes.add(new Note(tried, "__try until " + done + ", __finally " + name(filter)));
		}
		else {
			String except = "__except (" +
				(filter == EVERY ? "EXCEPTION_EXECUTE_HANDLER" : name(filter)) + ")";
			notes.add(new Note(tried, "__try until " + done + ", " + except + " at " + at(target)));
			notes.add(new Note(at(target), except + " of the __try at " + tried));
		}
		if (after != target && function.getBody().contains(done)) {
			notes.add(new Note(done, "end of the __try at " + tried));
		}
		return true;
	}

	private String name(long offset) throws AddressOverflowException {
		Address address = at(offset);
		named.add(address);
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
		return symbol == null ? address.toString() : symbol.getName(true);
	}

	private boolean isCode(long offset) throws AddressOverflowException {
		MemoryBlock block = memory.getBlock(at(offset));
		return block != null && block.isExecute();
	}

	private Address at(long offset) throws AddressOverflowException {
		return base.addNoWrap(offset);
	}

	private long number(long offset) throws MemoryAccessException, AddressOverflowException {
		return Integer.toUnsignedLong(memory.getInt(at(offset)));
	}

	private int half(long offset) throws MemoryAccessException, AddressOverflowException {
		return Short.toUnsignedInt(memory.getShort(at(offset)));
	}
}
