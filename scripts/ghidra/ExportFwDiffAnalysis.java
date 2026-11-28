// @author FWDiff Intelligence
// @category FWDiff

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class ExportFwDiffAnalysis extends GhidraScript {

    @Override
    public void run() throws Exception {

        String[] args = getScriptArgs();

        if (args.length < 1) {
            printerr("Usage: ExportFwDiffAnalysis.java <output.json>");
            return;
        }

        File outputFile = new File(args[0]);

        JsonObject result = new JsonObject();

        result.addProperty("binary", currentProgram.getName());
        result.addProperty(
            "architecture",
            currentProgram.getLanguageID().getIdAsString()
        );
        result.addProperty(
            "compiler",
            currentProgram.getCompilerSpec().getCompilerSpecID().toString()
        );

        JsonArray functions = new JsonArray();

        FunctionIterator functionIterator =
            currentProgram.getFunctionManager().getFunctions(true);

        while (functionIterator.hasNext()) {

            monitor.checkCancelled();

            Function function = functionIterator.next();

            JsonObject item = new JsonObject();

            item.addProperty("name", function.getName());
            item.addProperty("address", function.getEntryPoint().toString());
            item.addProperty("is_thunk", function.isThunk());
            item.addProperty("is_external", function.isExternal());

            functions.add(item);
        }

        JsonArray externalSymbols = new JsonArray();

        SymbolIterator symbolIterator =
            currentProgram.getSymbolTable().getExternalSymbols();

        while (symbolIterator.hasNext()) {

            monitor.checkCancelled();

            Symbol symbol = symbolIterator.next();

            JsonObject item = new JsonObject();

            item.addProperty("name", symbol.getName());
            item.addProperty("address", symbol.getAddress().toString());

            externalSymbols.add(item);
        }

        result.addProperty("function_count", functions.size());
        result.add("functions", functions);

        result.addProperty("external_symbol_count", externalSymbols.size());
        result.add("external_symbols", externalSymbols);

        Gson gson = new GsonBuilder()
            .setPrettyPrinting()
            .create();

        try (FileWriter writer = new FileWriter(outputFile)) {
            gson.toJson(result, writer);
        }

        println("FWDiff analysis exported: " + outputFile.getAbsolutePath());
        println("Functions found: " + functions.size());
        println("External symbols found: " + externalSymbols.size());
    }
}
