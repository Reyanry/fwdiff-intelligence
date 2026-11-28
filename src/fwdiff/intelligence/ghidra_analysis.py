"""
Ghidra-based binary intelligence analysis.

Extracts reverse-engineering indicators from Ghidra JSON reports.
"""


def analyze_ghidra_evidence(ghidra_report: dict) -> dict:
    """Analyze Ghidra output and summarize binary characteristics."""

    functions = ghidra_report.get("functions", [])

    external_symbols = ghidra_report.get("external_symbols", [])
    thunk_functions = [
        item for item in functions
        if item.get("is_thunk", False)
    ]

    auto_named_functions = [
        item for item in functions
        if item.get("name", "").startswith("FUN_")
    ]

    return {
        "binary": ghidra_report.get("binary", "unknown"),
        "architecture": ghidra_report.get("architecture", "unknown"),
        "compiler": ghidra_report.get("compiler", "unknown"),
        "function_analysis": {
            "total": ghidra_report.get(
                "function_count", len(functions)
            ),
            "external": len(external_symbols),
            "thunks": len(thunk_functions),
            "auto_named": len(auto_named_functions),
            "named": len(functions) - len(auto_named_functions),
        },
        "indicators": [
            {
                "type": "auto_named_functions",
                "count": len(auto_named_functions),
                "description": (
                    "Functions with automatically generated names "
                    "were identified by Ghidra."
                ),
            },
            {
                "type": "external_symbols",
                "count": len(external_symbols),
                "description": (
                    "External symbols or library references "
                    "were identified by Ghidra."
                ),
            },
        ],
    }
