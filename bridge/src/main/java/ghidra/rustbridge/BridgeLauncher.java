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

import java.io.*;
import java.nio.charset.StandardCharsets;

import ghidra.*;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;

/**
 * Runs the Ghidra engine without its Swing user interface and serves it to a native front end as
 * JSON lines over stdin and stdout.
 */
public class BridgeLauncher implements GhidraLaunchable {

	@Override
	public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
		// Stdout carries only the protocol, so anything else that prints goes to stderr. This has to
		// happen before logging is initialized.
		PrintStream protocol = new PrintStream(new FileOutputStream(FileDescriptor.out), false,
			StandardCharsets.UTF_8);
		System.setOut(System.err);
		System.setProperty("java.awt.headless", "true");

		if (!Application.isInitialized()) {
			Application.initializeApplication(layout, new HeadlessGhidraApplicationConfiguration());
		}

		// Some analyzers look for scripts, which needs the script bundle host to exist.
		GhidraScriptUtil.acquireBundleHostReference();
		try {
			new BridgeServer(System.in, protocol).run();
		}
		finally {
			GhidraScriptUtil.releaseBundleHostReference();
		}
		System.exit(0);
	}
}
