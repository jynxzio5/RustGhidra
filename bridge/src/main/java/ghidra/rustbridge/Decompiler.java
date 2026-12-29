package ghidra.rustbridge;

import java.io.IOException;

import ghidra.app.decompiler.*;

/** A decompiler that writes down what it asks about the program. */
final class Decompiler extends DecompInterface {
	private Questions questions;

	/** {@return what the last result depends on, or null if that is not certain} */
	Answers answers() {
		return questions == null ? null : questions.finish();
	}

	@Override
	protected void initializeProcess() throws IOException, DecompileException {
		if (decompCallback != null && decompCallback != questions) {
			questions = new Questions(program, compilerSpec, getDataTypeManager());
			decompCallback = questions;
		}
		super.initializeProcess();
	}
}
