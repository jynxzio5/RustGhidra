package ghidra.rustbridge;

import java.util.List;
import java.util.Map;

import ghidra.app.decompiler.*;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.SourceType;

/**
 * Compilers use one register or one place on the stack for several things, one after the other. The
 * decompiler can take them for a single variable. This makes one of them a variable of its own.
 */
final class Splitting {
	private Splitting() {
	}

	/** {@return whether the variable is used for something else in another place} */
	static boolean isPossible(ClangToken token) {
		HighVariable variable = token.getHighVariable();
		Varnode here = token.getVarnode();
		if (here == null || !(variable instanceof HighLocal) || variable.getSymbol() == null ||
			variable.getSymbol().isIsolated()) {
			return false;
		}
		for (Varnode other : variable.getInstances()) {
			if (other.getMergeGroup() != here.getMergeGroup()) {
				return true;
			}
		}
		return false;
	}

	/** Finds where the instruction at an address uses a variable. */
	static ClangToken find(DecompileResults results, String variable, Address at)
			throws BridgeException {
		boolean used = false;
		for (ClangLine line : DecompilerUtils.toLines(results.getCCodeMarkup())) {
			for (ClangToken token : line.getAllTokens()) {
				HighSymbol symbol = token.getHighSymbol(results.getHighFunction());
				if (symbol == null || !symbol.getName().equals(variable) ||
					!at.equals(token.getMinAddress())) {
					continue;
				}
				if (isPossible(token)) {
					return token;
				}
				used = true;
			}
		}
		throw new BridgeException("rejected",
			used ? variable + " is the same thing everywhere, so it cannot be split"
					: "The instruction at " + at + " does not use " + variable);
	}

	/**
	 * Splits what a token stands for from the rest of its variable.
	 * @param type null for the type that it has already
	 * @return what else had to change, or null
	 */
	static String split(ClangToken token, String name, DataType type,
			Map<HighSymbol, String> renamed) throws Exception {
		if (!isPossible(token)) {
			throw new BridgeException("rejected",
				token.getText() + " is the same thing everywhere, so it cannot be split");
		}
		HighVariable variable = token.getHighVariable();
		HighSymbol symbol = variable.getSymbol();
		if (name.isEmpty() || name.equals(renamed.getOrDefault(symbol, symbol.getName()))) {
			throw new BridgeException("rejected", "The new variable needs a name of its own");
		}
		String also = Session.freeName(symbol, name, renamed);
		HighSymbol part = symbol.getHighFunction()
				.splitOutMergeGroup(variable, token.getVarnode())
				.getSymbol();
		DataType kept = type == null ? part.getDataType() : type;
		if (Undefined.isUndefined(kept)) {
			// The decompiler only keeps variables apart whose type is certain.
			kept = AbstractIntegerDataType.getUnsignedDataType(kept.getLength(),
				symbol.getHighFunction().getFunction().getProgram().getDataTypeManager());
		}
		HighFunctionDBUtil.updateDBVariable(part, name, kept, SourceType.USER_DEFINED);
		renamed.put(part, name);
		return also;
	}

	/** {@return the token at a place in the code, or null} */
	static ClangToken at(DecompileResults results, int line, int position) {
		List<ClangLine> lines = DecompilerUtils.toLines(results.getCCodeMarkup());
		List<ClangToken> tokens =
			line >= 0 && line < lines.size() ? lines.get(line).getAllTokens() : List.of();
		return position >= 0 && position < tokens.size() ? tokens.get(position) : null;
	}
}
