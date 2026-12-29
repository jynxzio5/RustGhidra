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

import java.io.File;
import java.nio.file.AccessMode;
import java.util.Arrays;
import java.util.stream.Stream;

import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.bin.format.pe.*;
import ghidra.app.util.bin.format.pe.PortableExecutable.SectionLayout;
import ghidra.app.util.opinion.Loader;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.Msg;

/**
 * Decides whether importing a Windows program has to load the system's libraries too, which takes
 * most of the time of an import.
 */
class Libraries {

	/** The loader's option for looking up in the libraries what the program does not say itself. */
	static final String LOOKUP = Loader.COMMAND_LINE_ARG_PREFIX + "-ordinalLookup";

	private Libraries() {
	}

	/**
	 * The libraries give names to functions that are known by number only, and to 32-bit programs
	 * the bytes that each function takes off the stack. A 64-bit program that uses names for
	 * everything learns nothing from them.
	 */
	static boolean needed(File file) {
		try (FileByteProvider provider = new FileByteProvider(file, null, AccessMode.READ)) {
			NTHeader header = new PortableExecutable(provider, SectionLayout.FILE).getNTHeader();
			if (header == null || !header.getOptionalHeader().is64bit()) {
				return true;
			}
			return Arrays.stream(header.getOptionalHeader().getDataDirectories())
					.flatMap(Libraries::names)
					.anyMatch(name -> name.startsWith(SymbolUtilities.ORDINAL_PREFIX));
		}
		catch (Exception e) {
			Msg.warn(Libraries.class, "Could not read the imports of " + file.getName(), e);
			return true;
		}
	}

	private static Stream<String> names(DataDirectory directory) {
		return switch (directory) {
			case ImportDataDirectory d when d.getImports() != null ->
				Arrays.stream(d.getImports()).map(ImportInfo::getName);
			case DelayImportDataDirectory d when d.getDelayImportDescriptors() != null ->
				Arrays.stream(d.getDelayImportDescriptors())
						.flatMap(x -> x.getImportList().stream())
						.map(ImportInfo::getName);
			case ExportDataDirectory d when d.getExports() != null ->
				Arrays.stream(d.getExports()).map(ExportInfo::getName);
			case null, default -> Stream.empty();
		};
	}
}
