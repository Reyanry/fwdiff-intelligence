from fwdiff.intelligence.analysis_engine import analyze_evidence


def test_analyze_evidence_correlates_security_and_components():


    security_report = {
        "findings": [
            {
                "type": "possible_hardcoded_credential",
                "severity": "high",
                "path": "etc/config.conf",
                "line": 12,
                "evidence": "Possible hardcoded credential detected",
                "rule_id": "SEC-CRED-001",
                "evidence_excerpt": "password=[REDACTED]" ,
             },
            {
                "type": "suid_file",
                "severity": "high",
                "path": "bin/tool",
                "evidence": "Set-user-ID permission is enabled",
            },
        ]
    }

    component_report = {
        "total_files": 2,
        "components": [
            {
                "path": "etc/config.conf",
                "category": "configurations",
            },
            {
                "path": "bin/tool",
                "category": "executables",
            },
        ],
    }

    report = analyze_evidence(security_report, component_report)

    assert report["report_type"] == "evidence_analysis"
    assert report["summary"]["total_findings"] == 2
    assert report["summary"]["severity_counts"]["high"] == 2
    assert report["findings"][0]["component"] in {
        "configurations",
        "executables",
    }

    assert report["findings"][0]["rule_id"] == "SEC-CRED-001"
    assert report["findings"][0]["evidence_excerpt"] == "password=[REDACTED]"
def test_analyze_evidence_ignores_unknown_finding_types():
    security_report = {
        "findings": [
            {
                "type": "unknown_indicator",
                "severity": "high",
                "path": "unknown.bin",
            }
        ]
    }

    report = analyze_evidence(security_report, {"components": []})

    assert report["summary"]["total_findings"] == 0
    assert report["findings"] == []


def test_analyze_evidence_handles_empty_reports():
    report = analyze_evidence(
        {"findings": []},
        {"total_files": 0, "components": []},
    )

    assert report["summary"]["total_findings"] == 0
    assert report["summary"]["components_analyzed"] == 0
