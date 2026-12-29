package ghidra.rustbridge;

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Ghidra's search for strings leaves out texts such as "key" or "GET", because so few characters
 * can be there by chance. That is no longer likely if the program uses the address of one.
 */
public final class ReferencedStringsAnalyzer extends AbstractAnalyzer {
	private static final int LONGEST = 1 << 12;

	public ReferencedStringsAnalyzer() {
		super("Referenced Strings",
			"Finds texts in constant data that the program points to, also very short ones.",
			AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
		// Everything that finds references comes before.
		setPriority(AnalysisPriority.LOW_PRIORITY.after().after().after());
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Memory memory = program.getMemory();
		AddressSet constant = new AddressSet();
		for (MemoryBlock block : memory.getBlocks()) {
			if (block.isInitialized() && !block.isWrite() && !block.isExecute()) {
				constant.add(block.getAddressRange());
			}
		}
		ReferenceManager references = program.getReferenceManager();
		byte[] bytes = new byte[LONGEST];
		monitor.setMessage("Referenced strings");
		for (Address address : references.getReferenceDestinationIterator(constant.intersect(set),
			true)) {
			monitor.checkCancelled();
			if (!isPointedTo(references, address)) {
				continue;
			}
			try {
				int count = memory.getBytes(address, bytes);
				int length = lengthOfText(bytes, count, 1);
				DataType type = StringDataType.dataType;
				if (length == 0) {
					length = lengthOfText(bytes, count, 2);
					type = UnicodeDataType.dataType;
				}
				if (length > 0 && DataUtilities.isUndefinedRange(program, address,
					address.add(length - 1L))) {
					DataUtilities.createData(program, address, type, length,
						ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				}
			}
			catch (MemoryAccessException | CodeUnitInsertionException e) {
				log.appendMsg(getName(), "No string at " + address + ": " + e.getMessage());
			}
		}
		return true;
	}

	/** Numbers are read where they are. Of a text, something takes the address. */
	private static boolean isPointedTo(ReferenceManager references, Address address) {
		for (Reference reference : references.getReferencesTo(address)) {
			RefType type = reference.getReferenceType();
			if (type.isData() && !type.isRead() && !type.isWrite()) {
				return true;
			}
		}
		return false;
	}

	/** Counts the bytes of a text with its end, or returns 0 if there is none. */
	private static int lengthOfText(byte[] bytes, int count, int size) {
		for (int at = 0; at + size <= count; at += size) {
			int c = bytes[at] & 0xff;
			if (size == 2) {
				c |= (bytes[at + 1] & 0xff) << 8;
			}
			if (c == 0) {
				return at >= 2 * size ? at + size : 0;
			}
			if ((c < ' ' || c > '~') && c != '\t' && c != '\r' && c != '\n') {
				return 0;
			}
		}
		return 0;
	}
}
