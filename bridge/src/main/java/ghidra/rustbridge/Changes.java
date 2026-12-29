package ghidra.rustbridge;

import java.util.*;

import ghidra.framework.model.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.util.*;

/**
 * Follows the changes to a program, to tell which functions certainly look the same as before. This
 * understands the small changes that people and agents make all the time, such as a new name. After
 * any other, every function counts as touched.
 */
final class Changes implements DomainObjectListener {
	private static final int MOST_RECORDS = 20_000;
	private static final int MOST_POINTERS = 10_000;

	/** What some changes were about. */
	static final class Touched {
		private boolean everything;
		private final Map<Long, Long> ranges = new HashMap<>();
		private final Set<Integer> words = new HashSet<>();

		/** {@return whether the C code that depends on these answers could be different now} */
		boolean concerns(Answers answers) {
			if (everything || answers == null) {
				return true;
			}
			for (int word : words) {
				if (Arrays.binarySearch(answers.words(), word) >= 0) {
					return true;
				}
			}
			long[] places = answers.places();
			for (Map.Entry<Long, Long> range : ranges.entrySet()) {
				int at = Arrays.binarySearch(places, range.getKey());
				int next = at < 0 ? -at - 1 : at;
				if (next < places.length && places[next] <= range.getValue()) {
					return true;
				}
			}
			return false;
		}

		private void add(Address first, Address last) {
			ranges.merge(first.getOffset(), last.getOffset(), Math::max);
		}
	}

	private final Program program;
	private final EventQueueID queue;
	/** Null if there were too many, or one that is not about a program. */
	private List<ProgramChangeRecord> records = new ArrayList<>();

	Changes(Program program) {
		this.program = program;
		queue = program.createPrivateEventQueue(this, 500);
	}

	void dispose() {
		program.removePrivateEventQueue(queue);
	}

	@Override
	public synchronized void domainObjectChanged(DomainObjectChangedEvent event) {
		for (DomainObjectChangeRecord change : event) {
			if (records == null) {
				return;
			}
			if (change instanceof ProgramChangeRecord record && records.size() < MOST_RECORDS) {
				records.add(record);
			}
			else {
				records = null;
			}
		}
	}

	/** Adds what has been touched since the last time. */
	void take(Touched touched) {
		program.flushPrivateEventQueue(queue);
		List<ProgramChangeRecord> taken;
		synchronized (this) {
			taken = records;
			records = new ArrayList<>();
		}
		if (taken == null) {
			touched.everything = true;
			return;
		}
		try {
			for (ProgramChangeRecord change : taken) {
				if (touched.everything) {
					break;
				}
				look(change, touched);
			}
		}
		catch (RuntimeException e) {
			// Something it was about is gone already.
			touched.everything = true;
		}
	}

	private void look(ProgramChangeRecord change, Touched touched) {
		if (!(change.getEventType() instanceof ProgramEvent event)) {
			touched.everything = true;
			return;
		}
		switch (event) {
			case BOOKMARK_TYPE_ADDED, BOOKMARK_TYPE_REMOVED, BOOKMARK_ADDED, BOOKMARK_REMOVED,
					BOOKMARK_CHANGED, FUNCTION_TAG_CREATED, FUNCTION_TAG_CHANGED,
					FUNCTION_TAG_DELETED, FUNCTION_TAG_APPLIED, FUNCTION_TAG_UNAPPLIED,
					PROGRAM_TREE_CREATED, PROGRAM_TREE_REMOVED, PROGRAM_TREE_RENAMED, GROUP_ADDED,
					GROUP_REMOVED, GROUP_RENAMED, GROUP_COMMENT_CHANGED, GROUP_ALIAS_CHANGED,
					GROUP_REPARENTED, MODULE_REORDERED, FRAGMENT_MOVED, FRAGMENT_CHANGED,
					EQUATE_ADDED -> {
				// The decompiler never asks about these.
			}
			case COMMENT_CHANGED, EQUATE_REFERENCE_ADDED, EQUATE_REFERENCE_REMOVED -> {
				touch(change.getStart(), touched);
			}
			case FUNCTION_CHANGED -> {
				if (change instanceof FunctionChangeRecord record &&
					!record.isFunctionModifierChange()) {
					touch(change.getStart(), touched);
				}
				else {
					// Such as whether it returns, which changes the code after each call.
					touched.everything = true;
				}
			}
			case SYMBOL_ADDED, SYMBOL_RENAMED, SYMBOL_PRIMARY_STATE_CHANGED -> {
				for (Object about : Arrays.asList(change.getObject(), change.getOldValue(),
					change.getNewValue())) {
					if (about instanceof Symbol symbol) {
						touched.words.add(Questions.word(symbol.getName()));
						touched.words.add(Questions.word(symbol.getID()));
					}
					else if (about instanceof String name) {
						touched.words.add(Questions.word(name));
					}
				}
				touchName(change.getStart(), touched);
			}
			case SYMBOL_REMOVED -> {
				touched.words.add(Questions.word((String) change.getOldValue()));
				touched.words.add(Questions.word((Long) change.getNewValue()));
				touchName(change.getStart(), touched);
			}
			default -> touched.everything = true;
		}
	}

	private void touchName(Address address, Touched touched) {
		if (address != null && address.isVariableAddress()) {
			// There is another event for the function that has this variable.
			return;
		}
		touch(address, touched);
		if (!touched.everything) {
			touchPointers(address, touched);
		}
	}

	/** Touches what is at an address, and the function around it. */
	private void touch(Address address, Touched touched) {
		if (address == null || !address.isMemoryAddress()) {
			touched.everything = true;
			return;
		}
		CodeUnit unit = program.getListing().getCodeUnitContaining(address);
		touched.add(unit == null ? address : unit.getMinAddress(),
			unit == null ? address : unit.getMaxAddress());
		Function function = program.getFunctionManager().getFunctionContaining(address);
		if (function == null) {
			return;
		}
		Address entry = function.getEntryPoint();
		touched.add(entry, entry);
		Address[] thunks =
			entry.equals(address) ? function.getFunctionThunkAddresses(true) : null;
		if (thunks != null) {
			for (Address thunk : thunks) {
				touched.add(thunk, thunk);
			}
		}
	}

	/** Touches pointers that lead there: their names contain its name. */
	private void touchPointers(Address address, Touched touched) {
		Listing listing = program.getListing();
		ReferenceManager references = program.getReferenceManager();
		Set<Address> seen = new HashSet<>();
		Deque<Address> next = new ArrayDeque<>(List.of(address));
		while (!next.isEmpty()) {
			Address to = next.pop();
			CodeUnit unit = listing.getCodeUnitContaining(to);
			AddressSet whole = unit == null ? new AddressSet(to, to)
					: new AddressSet(unit.getMinAddress(), unit.getMaxAddress());
			for (Address target : references.getReferenceDestinationIterator(whole, true)) {
				for (Reference reference : references.getReferencesTo(target)) {
					Address from = reference.getFromAddress();
					Data data = from.isMemoryAddress() ? listing.getDefinedDataContaining(from)
							: null;
					if (data != null && seen.add(data.getMinAddress())) {
						touched.add(data.getMinAddress(), data.getMaxAddress());
						next.push(data.getMinAddress());
					}
				}
			}
			if (seen.size() > MOST_POINTERS) {
				touched.everything = true;
				return;
			}
		}
	}
}
