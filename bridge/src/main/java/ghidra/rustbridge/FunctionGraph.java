package ghidra.rustbridge;

import java.util.*;

import com.google.gson.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.block.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.FlowType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The basic blocks of a function and how control flows between them. */
final class FunctionGraph {
	/** Nobody can read a larger graph, and laying it out takes too long. */
	private static final int MOST_BLOCKS = 3_000;

	private FunctionGraph() {
	}

	static JsonObject of(Program program, Function function, Style style, TaskMonitor monitor)
			throws BridgeException, CancelledException {
		List<CodeBlock> blocks = new ArrayList<>();
		CodeBlockIterator found = new BasicBlockModel(program, false)
				.getCodeBlocksContaining(function.getBody(), monitor);
		while (found.hasNext()) {
			blocks.add(found.next());
			if (blocks.size() > MOST_BLOCKS) {
				throw new BridgeException("too_large", style.name(function) +
					" has more than " + MOST_BLOCKS + " blocks, which is too many for a graph");
			}
		}
		// The layout starts from the first block.
		Address entry = function.getEntryPoint();
		blocks.sort(Comparator.comparing((CodeBlock block) -> !block.contains(entry))
				.thenComparing(CodeBlock::getFirstStartAddress));
		Map<Address, Integer> numbers = new HashMap<>();
		for (CodeBlock block : blocks) {
			numbers.put(block.getFirstStartAddress(), numbers.size());
		}

		JsonArray nodes = new JsonArray();
		JsonArray edges = new JsonArray();
		for (CodeBlock block : blocks) {
			JsonArray rows = new JsonArray();
			if (style.isDetailed() && block.contains(entry)) {
				addHeading(rows, function, style);
			}
			for (Instruction instruction : program.getListing().getInstructions(block, true)) {
				JsonObject row = new JsonObject();
				row.addProperty("address", instruction.getAddress().toString());
				row.addProperty("kind", "unit");
				row.addProperty("length", instruction.getLength());
				Session.renderUnit(program, instruction.getAddress(), row, style);
				rows.add(row);
			}
			Address start = block.getFirstStartAddress();
			JsonObject node = new JsonObject();
			node.addProperty("address", start.toString());
			var symbol = program.getSymbolTable().getPrimarySymbol(start);
			String label = symbol == null ? style.unnamed(program, start) : style.label(symbol);
			if (label != null) {
				node.addProperty("label", label);
			}
			node.add("rows", rows);
			nodes.add(node);

			boolean branches = false;
			List<JsonObject> leaving = new ArrayList<>();
			CodeBlockReferenceIterator destinations = block.getDestinations(monitor);
			while (destinations.hasNext()) {
				CodeBlockReference destination = destinations.next();
				FlowType flow = destination.getFlowType();
				branches |= flow.isConditional();
				Integer to = numbers.get(destination.getDestinationAddress());
				if (flow.isCall() || to == null) {
					continue;
				}
				JsonObject edge = new JsonObject();
				edge.addProperty("from", numbers.get(start));
				edge.addProperty("to", to);
				edge.addProperty("kind", flow.isConditional() ? "taken" : "always");
				edge.addProperty("falls", flow.isFallthrough());
				leaving.add(edge);
			}
			for (JsonObject edge : leaving) {
				if (edge.remove("falls").getAsBoolean() && branches) {
					edge.addProperty("kind", "not_taken");
				}
				edges.add(edge);
			}
		}
		JsonObject graph = new JsonObject();
		graph.addProperty("address", entry.toString());
		graph.addProperty("name", style.name(function));
		graph.add("blocks", nodes);
		graph.add("edges", edges);
		return graph;
	}

	/** The signature and the variables on the stack come before the first block. */
	private static void addHeading(JsonArray rows, Function function, Style style) {
		add(rows, function, "signature").addProperty("text", style.signature(function));
		add(rows, function, "function").addProperty("text", style.name(function));
		add(rows, function, "empty");
		List<Variable> variables = ListingIndex.variables(function);
		for (Variable variable : variables) {
			Session.renderVariable(variable, add(rows, function, "variable"));
		}
		if (!variables.isEmpty()) {
			add(rows, function, "empty");
		}
	}

	private static JsonObject add(JsonArray rows, Function function, String kind) {
		JsonObject row = new JsonObject();
		row.addProperty("address", function.getEntryPoint().toString());
		row.addProperty("kind", kind);
		row.addProperty("length", 1);
		rows.add(row);
		return row;
	}
}
