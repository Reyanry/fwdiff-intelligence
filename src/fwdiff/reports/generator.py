"""
JSON report generation for FWDiff Intelligence.
"""

import json
from pathlib import Path

from fwdiff.comparison.models import ComparisonResult


def generate_comparison_report(
    result: ComparisonResult,
) -> dict:
    """Convert comparison results into a structured report."""

    return {
        "tool": "FWDiff Intelligence",
        "report_type": "firmware_comparison",
        "summary": result.summary,
        "added": result.added,
        "deleted": result.deleted,
        "modified": result.modified,
        "unchanged": result.unchanged,
    }


def save_json_report(report: dict, output_path: Path) -> Path:
    """Save a report as formatted JSON."""

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return output_path
