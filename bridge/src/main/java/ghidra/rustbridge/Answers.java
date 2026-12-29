package ghidra.rustbridge;

import java.util.List;

import ghidra.program.model.address.Address;

/**
 * Everything the decompiler asked about the program while it worked on one function, and
 * fingerprints of the answers. The C code depends on nothing else. So it is right for as long as
 * the same questions get the same answers.
 * @param entry the function
 * @param basics what every decompiler is told at the start
 * @param instructions the instructions it asked for
 * @param questions what else it asked, in order
 * @param places the addresses in these questions, sorted
 * @param words the names in these questions, sorted. See {@link Questions#word}.
 * @param code the instructions it got
 * @param rest the other answers
 */
record Answers(Address entry, byte[] basics, long[] instructions,
		List<Questions.Question> questions, long[] places, int[] words, byte[] code, byte[] rest) {

	/** {@return about how many bytes this takes up} */
	long size() {
		return 200 + 8L * (instructions.length + places.length) + 4L * words.length +
			64L * questions.size();
	}
}
