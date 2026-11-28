from fwdiff.intelligence.ghidra_analysis import analyze_ghidra_evidence


def test_analyze_ghidra_evidence():
    report = {
        "binary": "test",
        "architecture": "x86:LE:64:default",
        "compiler": "gcc",
        "function_count": 4,
        "external_symbols": [
            {"name": "puts", "address": "EXTERNAL:00000001"},
        ],
        "functions": [
            {"name": "main", "is_external": False, "is_thunk": False},
            {"name": "FUN_0010", "is_external": False, "is_thunk": False},
            {"name": "puts", "is_external": True, "is_thunk": False},
            {"name": "thunk_func", "is_external": False, "is_thunk": True},
        ],
    }

    result = analyze_ghidra_evidence(report)

    assert result["binary"] == "test"
    assert result["architecture"] == "x86:LE:64:default"
    assert result["function_analysis"]["total"] == 4
    assert result["function_analysis"]["external"] == 1
    assert result["function_analysis"]["thunks"] == 1
    assert result["function_analysis"]["auto_named"] == 1
    assert result["function_analysis"]["named"] == 3


def test_empty_ghidra_report():
    result = analyze_ghidra_evidence({})

    assert result["function_analysis"]["total"] == 0
    assert result["function_analysis"]["external"] == 0
    assert result["function_analysis"]["auto_named"] == 0
