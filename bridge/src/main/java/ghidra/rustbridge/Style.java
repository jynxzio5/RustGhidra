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

import java.util.List;
import java.util.Map;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Symbol;

/** How a program is written for people. This is Ghidra's way, and there is another. */
class Style {

	static final Style GHIDRA = new Style();
	static final Style IDA = new Ida();

	private Style() {}

	/** {@return the name of a function with the namespace it is in} */
	String name(Function function) {
		return function.getName(true);
	}

	/** {@return the name of a symbol with the namespace it is in} */
	String name(Symbol symbol) {
		return symbol.getName(true);
	}

	/** {@return the name of a symbol without the namespace it is in} */
	String label(Symbol symbol) {
		return symbol.getName();
	}

	/** {@return what to call code without a name, or null if the address is enough} */
	String unnamed(Program program, Address address) {
		return null;
	}

	/** {@return a text with the generated names in it in this style} */
	String text(Program program, String text) {
		return text;
	}

	String signature(Function function) {
		return function.getPrototypeString(false, false);
	}

	/** {@return a signature that is the same again after it has been read} */
	String exactSignature(Function function) {
		return signature(function);
	}

	/** {@return a signature that someone wrote in this style, for Ghidra} */
	String readSignature(Function function, String text) {
		return text;
	}

	/** {@return a type that is the same again after it has been read} */
	String exactType(DataType type) {
		return type.getDisplayName();
	}

	/** {@return the definition of a type in C} */
	String source(DataType type, String source) {
		return source;
	}

	String mnemonic(CodeUnit unit) {
		return unit instanceof Data data ? data.getMnemonicString()
				: CodeUnitFormat.DEFAULT.getMnemonicRepresentation(unit);
	}

	String value(Data data) {
		return CodeUnitFormat.DEFAULT.getDataValueRepresentationString(data);
	}

	String operand(Instruction instruction, int number) {
		return CodeUnitFormat.DEFAULT.getOperandRepresentationString(instruction, number);
	}

	/** {@return an instruction or data item in one line} */
	String line(CodeUnit unit) {
		return CodeUnitFormat.DEFAULT.getRepresentationString(unit);
	}

	/** {@return whether the listing has a heading, the stack variables and an end for functions} */
	boolean isDetailed() {
		return false;
	}

	/** Adds what a row of the listing has only in this style. */
	void addTo(JsonObject row, Program program, Address address) {
		// Nothing.
	}

	DecompileOptions options() {
		return new DecompileOptions();
	}

	/** {@return the code in this style, or null if it stays as it is} */
	IdaCode code(DecompileResults results, Map<Address, List<Integer>> numbers) {
		return null;
	}

	private static class Ida extends Style {

		@Override
		String name(Function function) {
			return IdaNames.of(function);
		}

		@Override
		String name(Symbol symbol) {
			return IdaNames.of(symbol);
		}

		@Override
		String label(Symbol symbol) {
			return IdaNames.withoutNamespace(symbol);
		}

		@Override
		String unnamed(Program program, Address address) {
			return IdaNames.ofCode(program, address);
		}

		@Override
		String text(Program program, String text) {
			return IdaNames.in(program, text);
		}

		@Override
		String signature(Function function) {
			return IdaCode.signature(function, false);
		}

		@Override
		String exactSignature(Function function) {
			return IdaCode.signature(function, true);
		}

		@Override
		String readSignature(Function function, String text) {
			return IdaCode.withGhidraNames(function, text);
		}

		@Override
		String source(DataType type, String source) {
			return IdaTypes.toIda(type.getDataTypeManager(), source);
		}

		@Override
		String exactType(DataType type) {
			return IdaTypes.exact(type);
		}

		@Override
		String mnemonic(CodeUnit unit) {
			return unit instanceof Data data ? IdaAssembly.mnemonic(data)
					: IdaAssembly.mnemonic((Instruction) unit);
		}

		@Override
		String value(Data data) {
			return IdaAssembly.value(data);
		}

		@Override
		String operand(Instruction instruction, int number) {
			return IdaAssembly.operand(instruction, number);
		}

		@Override
		String line(CodeUnit unit) {
			StringBuilder out = new StringBuilder(mnemonic(unit));
			if (unit instanceof Data data) {
				return out.append(' ').append(value(data)).toString();
			}
			for (int i = 0; i < unit.getNumOperands(); i++) {
				out.append(i == 0 ? " " : ", ").append(operand((Instruction) unit, i));
			}
			return out.toString();
		}

		@Override
		boolean isDetailed() {
			return true;
		}

		@Override
		void addTo(JsonObject row, Program program, Address address) {
			row.addProperty("place", IdaAssembly.place(program, address));
			if (row.get("kind").getAsString().equals("undefined")) {
				JsonObject bytes = new JsonObject();
				bytes.addProperty("text",
					IdaAssembly.bytes(program, address, row.get("length").getAsInt()));
				JsonArray operands = new JsonArray();
				operands.add(bytes);
				row.addProperty("mnemonic", "db");
				row.add("operands", operands);
			}
			if (row.has("xrefs") && row.get("xrefs").getAsInt() > 0) {
				row.addProperty("uses", IdaAssembly.uses(program, address));
			}
		}

		@Override
		DecompileOptions options() {
			DecompileOptions options = new DecompileOptions();
			options.setFunctionBraceFormat(DecompileOptions.BraceStyle.Next);
			options.setIfElseBraceFormat(DecompileOptions.BraceStyle.Next);
			options.setLoopBraceFormat(DecompileOptions.BraceStyle.Next);
			options.setSwitchBraceFormat(DecompileOptions.BraceStyle.Next);
			return options;
		}

		@Override
		IdaCode code(DecompileResults results, Map<Address, List<Integer>> numbers) {
			return new IdaCode(results, numbers);
		}
	}
}
