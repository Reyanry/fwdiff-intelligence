
"""
Evidence-based firmware intelligence analysis.

Correlates security findings, component inventory,
and Ghidra binary analysis.
"""

from fwdiff.intelligence.ghidra_analysis import analyze_ghidra_evidence


SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


FINDING_KNOWLEDGE = {
    "world_writable_file": {
        "title": "World-writable file",
        "explanation": (
            "Any local user may be able to modify this file. "
            "If it is used by a privileged process, this could "
            "create a privilege-escalation risk."
        ),
        "recommendation": (
            "Review the file's purpose and restrict write "
            "permissions to trusted users."
        ),
    },
    "suid_file": {
        "title": "Set-user-ID executable",
        "explanation": (
            "This file has the SUID permission. When executed, "
            "it may run with the file owner's privileges."
        ),
        "recommendation": (
            "Verify that SUID is required and audit the executable "
            "for unsafe behavior."
        ),
    },
    "sgid_file": {
        "title": "Set-group-ID executable",
        "explanation": (
            "This file has the SGID permission and may execute "
            "with the file group's privileges."
        ),
        "recommendation": (
            "Verify that SGID is necessary and restrict access "
            "where possible."
        ),
    },
    "possible_hardcoded_credential": {
        "title": "Possible hardcoded credential",
        "explanation": (
            "A credential-like assignment was detected in a file. "
            "It may expose authentication material."
        ),
        "recommendation": (
            "Verify whether the value is a real credential. "
            "Remove exposed secrets and rotate them if confirmed."
        ),
    },
    "private_key_material": {
        "title": "Private key material",
        "explanation": (
            "A private-key marker was found. Exposure of the "
            "corresponding key could compromise authentication "
            "or encrypted communications."
        ),
        "recommendation": (
            "Determine whether the key is expected in the firmware. "
            "Protect or replace it if exposure is unintended."
        ),
    },
}


def analyze_evidence(
    security_report: dict,
    component_report: dict,
    ghidra_report: dict | None = None,
) -> dict:
    """Correlate security, component, and Ghidra evidence."""

    findings = []

    components = {
        item["path"]: item
        for item in component_report.get("components", [])
    }

    for finding in security_report.get("findings", []):
        finding_type = finding.get("type", "unknown")
        knowledge = FINDING_KNOWLEDGE.get(finding_type)

        if knowledge is None:
            continue

        component = components.get(finding.get("path"), {})

        severity = finding.get("severity", "info").lower()

        if severity not in SEVERITY_ORDER:
            severity = "info"

        findings.append({
            "type": finding_type,
            "title": knowledge["title"],
            "severity": severity,
            "path": finding.get("path"),
            "line": finding.get("line"),
            "component": component.get("category", "unknown"),
            "evidence": finding.get("evidence", ""),
            "rule_id": finding.get("rule_id"),
            "evidence_excerpt": finding.get("evidence_excerpt"),
            "explanation": knowledge["explanation"],
            "recommendation": knowledge["recommendation"],
            "confidence": "indicator",
        })

    findings.sort(
        key=lambda item: SEVERITY_ORDER[item["severity"]],
        reverse=True,
    )

    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    for finding in findings:
        summary[finding["severity"]] += 1

    report = {
        "tool": "FWDiff Intelligence",
        "report_type": "evidence_analysis",
        "summary": {
            "total_findings": len(findings),
            "severity_counts": summary,
            "components_analyzed": component_report.get(
                "total_files", 0
            ),
        },
        "findings": findings,
    }

    if ghidra_report is not None:
        report["binary_intelligence"] = analyze_ghidra_evidence(
            ghidra_report
        )

    return report
