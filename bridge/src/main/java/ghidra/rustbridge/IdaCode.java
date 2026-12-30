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
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import ghidra.app.decompiler.*;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DefaultDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;

/**
 * Decompiled code with the names that it has in IDA: parameters a1 and a2, variables v3 and v4,
 * labels LABEL_1, and types such as __int64. Every token stays in its place, so that a place in
 * the code means the same either way. Names that someone has given are not touched.
 */
class IdaCode {

	private static final Pattern LABEL =
		Pattern.compile("(LAB_|SUB_|code_r0x|joined_r0x|switchD_)\\w+(::\\w+)?");
	private static final Pattern PARAMETER = Pattern.compile("param_\\d+");
	/** Names that Ghidra gives, and keeps with a variable once someone has given it a type. */
	private static final Pattern KEPT = Pattern.compile("((local_(res)?|[ap]*[A-Za-z_]?Stack[X_]*)" +
		"[0-9a-f]+|[ap]*[A-Za-z_]?Var\\d+|(in|unaff|extraout)_\\w+)(_\\d+)?");
	private static final Pattern NUMBER = Pattern.compile("(-?0x)([0-9a-f]+)(\\w*)");
	/** What Ghidra says about a register with the name of the variable. */
	private static final Pattern SPECIAL = Pattern.compile("(in|unaff|extraout)_.*");

	private static final Pattern CONVENTION =
		Pattern.compile("\\b(__(?:cdecl|stdcall|fastcall|thiscall|vectorcall|usercall|userpurge))\\s+" +
			"(?=[^(]*\\()");
	private static final Pattern LAST_WORD = Pattern.compile("([\\w$?@]+)\\s*$");

	private final Program program;
	private final HighFunction high;
	private final List<ClangLine> lines;
	/** The new names of variables, by the old ones. */
	private final Map<String, String> variables = new HashMap<>();
	private final Map<String, String> labels = new HashMap<>();
	private final Map<ClangToken, String> texts = new IdentityHashMap<>();
	/** Where variables are, by the line that declares them. */
	private final Map<Integer, String> places = new HashMap<>();

	/** @param numbers the numbers of variables in functions that were shown before */
	IdaCode(DecompileResults results, Map<Address, List<Integer>> numbers) {
		program = results.getFunction().getProgram();
		high = results.getHighFunction();
		lines = DecompilerUtils.toLines(results.getCCodeMarkup());
		if (high != null) {
			nameVariables(numbers);
		}
		for (int i = 0; i < lines.size(); i++) {
			List<ClangToken> tokens = lines.get(i).getAllTokens();
			for (int at = 0; at < tokens.size(); at++) {
				String text = write(tokens, at);
				if (text != null) {
					texts.put(tokens.get(at), text);
				}
			}
			writeHeader(results.getFunction(), i == 0 ? List.of() : lines.get(i - 1).getAllTokens(),
				tokens);
			describe(i, tokens);
		}
	}

	/** {@return the text to show for a token} */
	String text(ClangToken token) {
		return texts.getOrDefault(token, token.getText());
	}

	/** {@return what a variable is called here} */
	String shown(String variable) {
		return variables.getOrDefault(variable, variable);
	}

	/** {@return the name that Ghidra knows a variable by} */
	String original(String shown) {
		return variables.entrySet()
				.stream()
				.filter(entry -> entry.getValue().equals(shown))
				.map(Map.Entry::getKey)
				.findFirst()
				.orElse(shown);
	}

	/** {@return a comment for the end of a line, or null} */
	String comment(int line) {
		return places.get(line);
	}

	//==============================================================================================
	// Variables
	//==============================================================================================

	/**
	 * Numbers count all variables, with and without a name, in the order in which they are declared.
	 * Naming one moves its declaration, but not the places where it is used. So the numbers are kept
	 * in the order of use, and nothing else gets another one.
	 */
	private void nameVariables(Map<Address, List<Integer>> numbers) {
		LocalSymbolMap symbols = high.getLocalSymbolMap();
		Set<String> taken = new HashSet<>();
		Iterator<HighSymbol> all = symbols.getSymbols();
		while (all.hasNext()) {
			HighSymbol symbol = all.next();
			if (!isMadeUp(symbol)) {
				taken.add(symbol.getName());
			}
		}
		int count = symbols.getNumParams();
		for (int i = 0; i < count; i++) {
			String name = symbols.getParamSymbol(i).getName();
			if (PARAMETER.matcher(name).matches()) {
				variables.put(name, free("a", i + 1, taken));
			}
		}
		Map<String, HighSymbol> declared = new LinkedHashMap<>();
		Set<String> used = new LinkedHashSet<>();
		for (ClangLine line : lines) {
			for (ClangToken token : line.getAllTokens()) {
				HighSymbol symbol = token.getHighSymbol(high);
				if (symbol == null || symbol.isGlobal() || symbol.isParameter() ||
					symbol instanceof EquateSymbol || !token.getText().equals(symbol.getName())) {
					continue;
				}
				declared.putIfAbsent(symbol.getName(), symbol);
				if (!(token.Parent() instanceof ClangVariableDecl)) {
					used.add(symbol.getName());
				}
			}
		}
		used.addAll(declared.keySet());
		List<Integer> given = numbers.get(high.getFunction().getEntryPoint());
		if (given == null || given.size() != used.size()) {
			List<String> order = List.copyOf(declared.keySet());
			given = used.stream().map(name -> count + order.indexOf(name)).toList();
			numbers.put(high.getFunction().getEntryPoint(), given);
		}
		Iterator<Integer> next = given.iterator();
		for (String name : used) {
			int number = next.next();
			if (isMadeUp(declared.get(name))) {
				variables.put(name, free("v", number, taken));
			}
		}
	}

	private static boolean isMadeUp(HighSymbol symbol) {
		return symbol.isParameter() ? PARAMETER.matcher(symbol.getName()).matches()
				: !symbol.isNameLocked() || KEPT.matcher(symbol.getName()).matches();
	}

	private static String free(String letter, int number, Set<String> taken) {
		String name = letter + number;
		while (!taken.add(name)) {
			name += "_";
		}
		return name;
	}

	/** Says where a variable is, next to its declaration. */
	private void describe(int number, List<ClangToken> tokens) {
		for (ClangToken token : tokens) {
			if (!(token.Parent() instanceof ClangVariableDecl declaration)) {
				continue;
			}
			HighSymbol symbol = declaration.getHighSymbol();
			if (symbol == null || symbol.isParameter()) {
				return;
			}
			String place = place(symbol);
			if (SPECIAL.matcher(symbol.getName()).matches() && variables.containsKey(symbol.getName())) {
				place = (place == null ? "" : place + " ") + "(" + symbol.getName() + ")";
			}
			if (place != null) {
				places.put(number, " // " + place);
			}
			return;
		}
	}

	private static String place(HighSymbol symbol) {
		VariableStorage storage = symbol.getStorage();
		if (storage == null || !storage.isValid()) {
			return null;
		}
		if (storage.isRegisterStorage()) {
			Register register = storage.getRegister();
			return register == null ? null
					: register.getName()
							.toLowerCase(Locale.ROOT)
							.replaceFirst("(?<=mm\\d{1,2})_qa$", "_8")
							.replaceFirst("(?<=mm\\d{1,2})_da$", "_4");
		}
		if (storage.isStackStorage()) {
			int offset = storage.getStackOffset();
			return "[sp%s%Xh]".formatted(offset < 0 ? "-" : "+", Math.abs((long) offset));
		}
		return null;
	}

	//==============================================================================================
	// Tokens
	//==============================================================================================

	/** {@return the new text of a token, or null if it stays as it is} */
	private String write(List<ClangToken> tokens, int at) {
		ClangToken token = tokens.get(at);
		String text = token.getText();
		String next = next(tokens, at);
		if (token instanceof ClangLabelToken) {
			return LABEL.matcher(text).matches()
					? labels.computeIfAbsent(text, t -> "LABEL_" + (labels.size() + 1))
					: null;
		}
		if (token instanceof ClangTypeToken type) {
			return IdaTypes.shown(text, isPlainValue(type, tokens, at),
				program.getDataTypeManager().getDataOrganization().getLongSize());
		}
		if (text.equals(",")) {
			return next.isBlank() ? null : ", ";
		}
		Matcher number = NUMBER.matcher(text);
		if (number.matches()) {
			return number.group(1) + number.group(2).toUpperCase(Locale.ROOT) + number.group(3);
		}
		if (text.isBlank() && token.Parent() instanceof ClangVariableDecl) {
			// "int *a" and "char a[4]" have no space there.
			boolean star = at > 0 && tokens.get(at - 1).getText().endsWith("*");
			return star || next.startsWith("[") ? "" : null;
		}
		HighSymbol symbol = high == null ? null : token.getHighSymbol(high);
		if (symbol != null && !symbol.isGlobal()) {
			return text.equals(symbol.getName()) ? variables.get(text) : null;
		}
		if (symbol != null) {
			String name = global(symbol, text);
			if (name != null) {
				return name;
			}
		}
		// The text of the program can look like a name too.
		return token.getSyntaxType() == ClangToken.CONST_COLOR || text.indexOf('"') >= 0 ? null
				: IdaNames.in(program, text);
	}

	/** The text that follows in the line, or nothing. */
	private static String next(List<ClangToken> tokens, int at) {
		return tokens.stream()
				.skip(at + 1)
				.map(ClangToken::getText)
				.filter(text -> !text.isEmpty())
				.findFirst()
				.orElse("");
	}

	private String global(HighSymbol symbol, String text) {
		Address address = symbol.getStorage().getMinAddress();
		Symbol there = address == null || !address.isMemoryAddress() ? null
				: program.getSymbolTable().getPrimarySymbol(address);
		if (there == null || !there.isDynamic()) {
			return null;
		}
		// This is what it puts in front if the code uses another size than the data has.
		String sign = text.startsWith("_") && !there.getName().startsWith("_") ? "_" : "";
		return text.endsWith(SymbolUtilities.getAddressString(address))
				? sign + IdaNames.withoutNamespace(there)
				: null;
	}

	/** Whether a type is that of a variable or result, with nothing known about it. */
	private boolean isPlainValue(ClangTypeToken type, List<ClangToken> tokens, int at) {
		if (type.Parent() instanceof ClangVariableDecl declaration) {
			HighSymbol symbol = declaration.getHighSymbol();
			if (symbol != null && (symbol.isParameter() ? isSignatureGiven() : symbol.isTypeLocked())) {
				return false;
			}
			for (ClangToken token : tokens.subList(at + 1, tokens.size())) {
				if (token.getText().startsWith("*") || token.getText().strip().startsWith("[")) {
					return false;
				}
				if (token.Parent() != declaration || token.getText().equals(",")) {
					break;
				}
			}
			return true;
		}
		if (type.Parent() instanceof ClangReturnType) {
			String next = tokens.subList(at + 1, tokens.size())
					.stream()
					.map(token -> token.getText().strip())
					.collect(Collectors.joining());
			return !next.startsWith("*") && !isSignatureGiven();
		}
		return false;
	}

	private boolean isSignatureGiven() {
		return high.getFunction().getSignatureSource() == SourceType.USER_DEFINED;
	}

	/** Adds the calling convention to the line with the name of the function. */
	private void writeHeader(Function function, List<ClangToken> before, List<ClangToken> tokens) {
		int name = -1;
		for (int i = 0; i < tokens.size() && name < 0; i++) {
			if (tokens.get(i) instanceof ClangFuncNameToken && isInPrototype(tokens.get(i))) {
				name = i;
			}
		}
		if (name < 0) {
			return;
		}
		boolean said = tokens.stream().anyMatch(token -> token.getText().matches("__\\w+call|__cdecl"));
		String convention = said ? null : convention(function);
		int space = name - 1;
		while (space > 0 && !tokens.get(space).getText().isBlank()) {
			space--;
		}
		if (space > 0) {
			String type = tokens.subList(0, space)
					.stream()
					.map(ClangToken::getText)
					.collect(Collectors.joining());
			String gap = type.endsWith("*") ? "" : " ";
			texts.put(tokens.get(space), convention == null ? gap : gap + convention + " ");
		}
		else if (convention != null && !before.isEmpty() && isInPrototype(before.getLast())) {
			// A long header has the type of the result in a line of its own.
			texts.merge(before.getLast(), before.getLast().getText() + " " + convention,
				(text, same) -> text + " " + convention);
		}
	}

	private static boolean isInPrototype(ClangNode node) {
		while (node != null && !(node instanceof ClangFuncProto)) {
			node = node.Parent();
		}
		return node != null;
	}

	//==============================================================================================
	// Signatures
	//==============================================================================================

	/** {@return what IDA calls the calling convention of a function, or null if that is not known} */
	static String convention(Function function) {
		Program program = function.getProgram();
		if (!IdaAssembly.isX86(program)) {
			return null;
		}
		String name = function.getCallingConventionName();
		if (program.getDefaultPointerSize() == 8) {
			return name.equals("__vectorcall") ? name : "__fastcall";
		}
		return name.matches("__(cdecl|stdcall|fastcall|thiscall|vectorcall)") ? name : null;
	}

	/**
	 * {@return the signature of a function}
	 * @param exact whether to write it so that nothing changes when it is applied again
	 */
	static String signature(Function function, boolean exact) {
		StringBuilder out = new StringBuilder();
		boolean certain = exact || function.getSignatureSource() == SourceType.USER_DEFINED;
		DataType result = function.getReturnType();
		boolean unknown = result instanceof DefaultDataType && !certain;
		out.append(unknown ? function.getProgram().getDefaultPointerSize() == 8 ? "__int64 " : "int "
				: declaration(result, certain, ""));
		String convention = convention(function);
		if (convention != null) {
			out.append(convention).append(' ');
		}
		out.append(IdaNames.code(function.getName())).append('(');
		StringJoiner parameters = new StringJoiner(", ");
		int number = 1;
		for (Parameter parameter : function.getParameters()) {
			String name = parameter.getName();
			name = PARAMETER.matcher(name).matches() ? "a" + number : name;
			parameters.add(declaration(parameter.getDataType(), certain, name));
			number++;
		}
		if (function.hasVarArgs()) {
			parameters.add("...");
		}
		else if (number == 1 && exact) {
			parameters.add("void");
		}
		return out.append(parameters).append(')').toString();
	}

	private static String declaration(DataType type, boolean exact, String name) {
		String text = exact ? IdaTypes.exact(type) : IdaTypes.shown(type);
		// Arrays cannot be parameters, but Ghidra lets them be.
		String stars = text.replaceFirst("\\s*(\\*[\\s*]*)$", " $1").replaceAll("\\*\\s+(?=\\*)", "*");
		return stars.endsWith("*") ? stars + name : stars + " " + name;
	}

	/**
	 * Takes the calling convention out of a signature, because Ghidra takes it for a type, and where
	 * things are, as in {@code int __usercall f@<eax>(int a1@<ecx>)}.
	 */
	static String withoutConvention(String signature) {
		return CONVENTION.matcher(signature.replaceAll("@<[^>]*>", ""))
				.replaceFirst("")
				.replaceFirst("^([^(]*\\*)(?=[\\w$?@]+\\s*\\()", "$1 ");
	}

	/** {@return the calling convention that a signature asks for, or null to keep what is there} */
	static String wantedConvention(Function function, String signature) {
		Matcher written = CONVENTION.matcher(signature);
		String name = written.find() ? written.group(1) : null;
		return name == null || name.equals(convention(function)) ||
			function.getProgram().getCompilerSpec().getCallingConvention(name) == null ? null : name;
	}

	/** Puts Ghidra's names in a signature for a function and parameters that have none. */
	static String withGhidraNames(Function function, String signature) {
		int open = signature.indexOf('(');
		int close = signature.lastIndexOf(')');
		if (open < 0 || close < open) {
			return signature;
		}
		Matcher name = LAST_WORD.matcher(signature.substring(0, open));
		if (name.find() &&
			IdaNames.isMadeFor(function.getProgram(), function.getEntryPoint(), name.group(1))) {
			signature = signature.substring(0, name.start(1)) + function.getName() +
				signature.substring(name.end(1));
			open = signature.indexOf('(');
			close = signature.lastIndexOf(')');
		}
		String[] parameters = signature.substring(open + 1, close).split(",", -1);
		for (int i = 0; i < parameters.length; i++) {
			parameters[i] =
				parameters[i].replaceFirst("\\ba" + (i + 1) + "\\s*$", "param_" + (i + 1));
		}
		return signature.substring(0, open + 1) + String.join(",", parameters) +
			signature.substring(close);
	}
}
