package ghidra.rustbridge;

import static ghidra.program.model.pcode.AttributeId.*;
import static ghidra.program.model.pcode.ElementId.*;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.util.UndefinedFunction;
import ghidra.util.exception.NotFoundException;

/**
 * Answers what the decompiler asks about a program, and writes the questions down. Later it can ask
 * them again, to find out whether anything has changed that matters to a function. That takes far
 * less time than to decompile it.
 */
final class Questions extends DecompileCallback {

	/** Asks for the comments that belong before an instruction. */
	private static final int BEFORE = 2;

	/** One question. Whoever is asked writes the answer on {@link Questions#paper}. */
	interface Question {
		void ask(Questions questions) throws Exception;
	}

	private final Program program;
	private final CompilerSpec spec;
	private final PcodeDataTypeManager types;
	private final PatchPackedEncode paper = new PatchPackedEncode();
	private final Fingerprint code = new Fingerprint();
	private final Fingerprint rest = new Fingerprint();

	private byte[] basics;
	private long basicsAt;

	private Address entry;
	private long begunAt;
	private long[] instructions = new long[256];
	private int count;
	private List<Question> others = new ArrayList<>();
	private final Set<Long> places = new TreeSet<>();
	private final Set<Integer> words = new TreeSet<>();
	private boolean injects;
	/** Whether a question has no answer yet. If that stays so, there was an exception. */
	private boolean open;
	private boolean certain;
	private boolean repeating;

	Questions(Program program, CompilerSpec spec, PcodeDataTypeManager types) throws IOException {
		super(program, program.getLanguage(), spec, types);
		this.program = program;
		this.spec = spec;
		this.types = types;
		learnBasics();
	}

	/** To ask questions again, apart from any decompiler. */
	Questions(Program program) throws IOException {
		this(program, program.getCompilerSpec(),
			new PcodeDataTypeManager(program, new DecompileOptions().getNameTransformer()));
	}

	/** {@return what stands for a name in {@link Answers#words}} */
	static int word(String name) {
		return name.hashCode();
	}

	/** {@return what stands for a namespace in {@link Answers#words}} */
	static int word(long namespace) {
		return word("#" + namespace);
	}

	private void learnBasics() throws IOException {
		basicsAt = program.getModificationNumber();
		rest.reset();
		rest.take(program.getLanguageID() + " " + program.getLanguage().getVersion() + "." +
			program.getLanguage().getMinorVersion());
		for (AddressSpace space : program.getAddressFactory().getAllAddressSpaces()) {
			rest.take(space.getName() + " " + space.getSpaceID() + " " + space.getSize());
		}
		XmlEncode text = new XmlEncode(false);
		spec.encode(text);
		rest.take(text.toString());
		text.clear();
		types.encodeCoreTypes(text);
		rest.take(text.toString());
		basics = rest.finish();
	}

	//==============================================================================================
	// Writing down
	//==============================================================================================

	@Override
	public void setFunction(Function function, Address start, DecompileDebug debug) {
		super.setFunction(function, start, debug);
		entry = start;
		begunAt = program.getModificationNumber();
		code.reset();
		rest.reset();
		count = 0;
		others = new ArrayList<>();
		places.clear();
		words.clear();
		injects = false;
		open = false;
		// In an overlay, addresses are written in another way.
		certain =
			!(function instanceof UndefinedFunction) && !start.getAddressSpace().isOverlaySpace();
	}

	/** {@return what the function depends on, or null if that is not certain} */
	Answers finish() {
		if (entry == null || !certain || open ||
			injects && program.getModificationNumber() != begunAt) {
			return null;
		}
		long[] asked = Arrays.copyOf(instructions, count);
		if (injects) {
			takeCalls(asked);
		}
		Answers answers = new Answers(entry, basics, asked, List.copyOf(others),
			places.stream().mapToLong(Long::longValue).toArray(),
			words.stream().mapToInt(Integer::intValue).toArray(), code.finish(), rest.finish());
		entry = null;
		return answers;
	}

	private void asked(Address place, Question question) {
		asked(question);
		if (!repeating) {
			places.add(place.getOffset());
		}
	}

	private void asked(Question question) {
		certain &= !open;
		open = true;
		if (!repeating) {
			others.add(question);
		}
	}

	private void answered(Encoder encoder) throws IOException {
		if (encoder instanceof CachedEncoder cached) {
			cached.writeTo(rest);
			rest.endOfAnswer();
		}
		else {
			certain = false;
		}
		open = false;
	}

	private void answered(String text) {
		rest.take(text);
		open = false;
	}

	private void noteNamespaces(Namespace namespace) {
		for (Namespace at = namespace; at != null && !at.isGlobal(); at =
			at.getParentNamespace()) {
			words.add(word(at.getID()));
		}
	}

	//==============================================================================================
	// Asking again
	//==============================================================================================

	/** {@return whether a decompiler would get the same answers now} */
	boolean areStillTrue(Answers answers, Function function) {
		repeating = true;
		try {
			if (program.getCompilerSpec() != spec ||
				!function.getEntryPoint().equals(answers.entry())) {
				return false;
			}
			if (basicsAt != program.getModificationNumber()) {
				learnBasics();
			}
			if (!Arrays.equals(basics, answers.basics())) {
				return false;
			}
			types.clearTemporaryIds();
			setFunction(function, answers.entry(), null);
			for (Question question : answers.questions()) {
				paper.clear();
				question.ask(this);
			}
			for (long offset : answers.instructions()) {
				paper.clear();
				getPcode(answers.entry().getNewAddress(offset), paper);
			}
			if (injects) {
				takeCalls(answers.instructions());
			}
			return certain && !open && Arrays.equals(rest.finish(), answers.rest()) &&
				Arrays.equals(code.finish(), answers.code());
		}
		catch (Exception e) {
			// It cannot be asked any more.
			return false;
		}
		finally {
			repeating = false;
			entry = null;
		}
	}

	//==============================================================================================
	// The questions. What depends on the processor alone is left out: it never changes.
	//==============================================================================================

	@Override
	public void getPcode(Address address, PatchEncoder encoder) {
		certain &= !open && address.getAddressSpace().equals(entry.getAddressSpace());
		if (!repeating) {
			if (count == instructions.length) {
				instructions = Arrays.copyOf(instructions, 2 * count);
			}
			instructions[count++] = address.getOffset();
		}
		super.getPcode(address, encoder);
		try {
			encoder.writeTo(code);
			code.endOfAnswer();
		}
		catch (IOException e) {
			certain = false;
		}
	}

	@Override
	public byte[] getBytes(Address address, int size) {
		asked(address, again -> again.getBytes(address, size));
		byte[] bytes = super.getBytes(address, size);
		rest.take(bytes);
		open = false;
		return bytes;
	}

	@Override
	public void getComments(Address address, int kinds, Encoder encoder) throws IOException {
		asked(address, again -> again.getComments(address, kinds, again.paper));
		Function function = program.getFunctionManager().getFunctionAt(address);
		TryBlocks blocks = (kinds & BEFORE) == 0 || function == null ? null
				: TryBlocks.of(program, function);
		if (blocks == null || blocks.notes().isEmpty()) {
			super.getComments(address, kinds, encoder);
		}
		else {
			if (!repeating) {
				blocks.named().forEach(named -> places.add(named.getOffset()));
			}
			super.getComments(address, kinds, withNotes(encoder, address, blocks.notes()));
		}
		answered(encoder);
	}

	/** {@return an encoder that adds these notes at the end of the comments} */
	private static Encoder withNotes(Encoder encoder, Address entry, Set<TryBlocks.Note> notes) {
		return (Encoder) Proxy.newProxyInstance(Encoder.class.getClassLoader(),
			new Class<?>[] { Encoder.class }, (proxy, method, given) -> {
				if (method.getName().equals("closeElement") && given[0] == ELEM_COMMENTDB) {
					for (TryBlocks.Note note : notes) {
						encoder.openElement(ELEM_COMMENT);
						encoder.writeString(ATTRIB_TYPE, "user2");
						AddressXML.encode(encoder, entry);
						AddressXML.encode(encoder, note.at());
						encoder.openElement(ELEM_TEXT);
						encoder.writeString(ATTRIB_CONTENT, note.text());
						encoder.closeElement(ELEM_TEXT);
						encoder.closeElement(ELEM_COMMENT);
					}
				}
				try {
					return method.invoke(encoder, given);
				}
				catch (InvocationTargetException e) {
					throw e.getCause();
				}
			});
	}

	@Override
	public String getCodeLabel(Address address) throws IOException {
		asked(address, again -> again.getCodeLabel(address));
		String label = super.getCodeLabel(address);
		if (!repeating) {
			Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
			noteNamespaces(symbol == null ? null : symbol.getParentNamespace());
		}
		answered(label);
		return label;
	}

	@Override
	public boolean isNameUsed(String name, long first, long last) {
		asked(again -> again.isNameUsed(name, first, last));
		words.add(word(name));
		boolean used = super.isNameUsed(name, first, last);
		answered(String.valueOf(used));
		return used;
	}

	@Override
	public void getNamespacePath(long id, Encoder encoder) throws IOException {
		asked(again -> again.getNamespacePath(id, again.paper));
		if (!repeating) {
			Symbol symbol = program.getSymbolTable().getSymbol(id);
			noteNamespaces(symbol != null && symbol.getObject() instanceof Namespace namespace
					? namespace
					: null);
		}
		super.getNamespacePath(id, encoder);
		answered(encoder);
	}

	@Override
	public void getMappedSymbols(Address address, Encoder encoder) throws IOException {
		asked(address, again -> again.getMappedSymbols(address, again.paper));
		super.getMappedSymbols(address, encoder);
		answered(encoder);
	}

	@Override
	public void getExternalRef(Address address, Encoder encoder) throws IOException {
		asked(address, again -> again.getExternalRef(address, again.paper));
		super.getExternalRef(address, encoder);
		answered(encoder);
	}

	@Override
	public void getDataType(String name, long id, Encoder encoder) throws IOException {
		asked(again -> again.getDataType(name, id, again.paper));
		super.getDataType(name, id, encoder);
		answered(encoder);
	}

	@Override
	public void getTrackedRegisters(Address address, Encoder encoder) throws IOException {
		asked(address, again -> again.getTrackedRegisters(address, again.paper));
		super.getTrackedRegisters(address, encoder);
		answered(encoder);
	}

	@Override
	public StringData getStringData(Address address, int most, String type, long id) {
		asked(address, again -> again.getStringData(address, most, type, id));
		StringData text = super.getStringData(address, most, type, id);
		rest.take(text == null ? null : text.byteData);
		// Whether it was cut off cannot be read from it, but one more character shows that.
		StringData longer = text == null ? null : super.getStringData(address, most + 1, type, id);
		rest.take(longer == null ? null : longer.byteData);
		open = false;
		return text;
	}

	@Override
	public void getPcodeInject(String name, Decoder decoder, int type, Encoder encoder)
			throws DecoderException, UnknownInstructionException, IOException,
			MemoryAccessException, NotFoundException {
		asked(again -> again.takePayload(name, type));
		super.getPcodeInject(name, decoder, type, encoder);
		takePayload(name, type);
	}

	@Override
	public void getCPoolRef(long[] references, Encoder encoder) throws IOException {
		// This reads files of its own.
		certain = false;
		super.getCPoolRef(references, encoder);
	}

	/**
	 * Injected code depends on its template, the instruction, and where that calls to. The
	 * decompiler has asked for the instruction, and {@link #takeCalls} looks at the calls.
	 */
	private void takePayload(String name, int type) throws IOException {
		injects = true;
		InjectPayload payload = spec.getPcodeInjectLibrary().getPayload(type, name);
		// The others compute their code from anything in the program.
		if (payload == null ||
			!payload.getClass().getPackageName().equals(InjectPayload.class.getPackageName())) {
			certain = false;
			return;
		}
		XmlEncode text = new XmlEncode(false);
		payload.encode(text);
		answered(text.toString());
	}

	private void takeCalls(long[] offsets) {
		ReferenceManager references = program.getReferenceManager();
		for (long offset : offsets) {
			for (Reference reference : references
					.getReferencesFrom(entry.getNewAddress(offset))) {
				if (reference.isPrimary() && reference.getReferenceType().isCall()) {
					rest.take(offset + " " + reference.getToAddress());
				}
			}
		}
	}

	/** Takes in answers one after the other. */
	private static class Fingerprint extends OutputStream {
		private final MessageDigest digest;
		private long length;

		Fingerprint() {
			try {
				digest = MessageDigest.getInstance("MD5");
			}
			catch (NoSuchAlgorithmException e) {
				throw new AssertionError(e);
			}
		}

		@Override
		public void write(int b) {
			digest.update((byte) b);
			length++;
		}

		@Override
		public void write(byte[] bytes, int from, int count) {
			digest.update(bytes, from, count);
			length += count;
		}

		void endOfAnswer() {
			digest.update(ByteBuffer.allocate(Long.BYTES).putLong(length).array());
			length = 0;
		}

		void take(byte[] bytes) {
			write(bytes == null ? 0 : 1);
			if (bytes != null) {
				write(bytes, 0, bytes.length);
			}
			endOfAnswer();
		}

		void take(String text) {
			take(text == null ? null : text.getBytes(StandardCharsets.UTF_8));
		}

		void reset() {
			digest.reset();
			length = 0;
		}

		byte[] finish() {
			return digest.digest();
		}
	}
}
