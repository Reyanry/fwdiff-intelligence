# @author FWDiff Intelligence
# @category FWDiff
# @runtime Jython

import json
import os


def export_analysis():
    args = getScriptArgs()

    if len(args) < 1:
        raise Exception("Usage: export_analysis.py <output.json>")

    output_path = os.path.abspath(args[0])

    program = currentProgram
    function_manager = program.getFunctionManager()
    symbol_table = program.getSymbolTable()

    functions = []
    iterator = function_manager.getFunctions(True)

    while iterator.hasNext():
        function = iterator.next()

        functions.append({
            "name": function.getName(),
            "address": str(function.getEntryPoint()),
            "is_thunk": function.isThunk(),
            "is_external": function.isExternal()
        })

    external_symbols = []
    iterator = symbol_table.getExternalSymbols()

    while iterator.hasNext():
        symbol = iterator.next()

        external_symbols.append({
            "name": symbol.getName(),
            "address": str(symbol.getAddress())
        })

    result = {
        "binary": program.getName(),
        "architecture": str(program.getLanguageID()),
        "compiler": str(program.getCompilerSpec().getCompilerSpecID()),
        "function_count": len(functions),
        "functions": functions,
        "external_symbol_count": len(external_symbols),
        "external_symbols": external_symbols
    }

    output_file = open(output_path, "w")

    try:
        json.dump(result, output_file, indent=4)
    finally:
        output_file.close()

    println("FWDiff analysis exported: " + output_path)
    println("Functions found: " + str(len(functions)))
    println("External symbols found: " + str(len(external_symbols)))


export_analysis()
