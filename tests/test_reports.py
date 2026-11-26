import json

from fwdiff.comparison.models import ComparisonResult
from fwdiff.reports.generator import (
    generate_comparison_report,
    save_json_report,
)


def test_generate_comparison_report():
    result = ComparisonResult(
        added=["new.txt"],
        deleted=["old.txt"],
        modified=["config.conf"],
        unchanged=["readme.txt"],
    )

    report = generate_comparison_report(result)

    assert report["report_type"] == "firmware_comparison"
    assert report["summary"]["total"] == 4
    assert report["added"] == ["new.txt"]
    assert report["deleted"] == ["old.txt"]


def test_save_json_report(tmp_path):
    report = {"status": "success", "total": 5}
    output = tmp_path / "reports" / "report.json"

    saved_path = save_json_report(report, output)

    assert saved_path.exists()

    with saved_path.open(encoding="utf-8") as file:
        loaded = json.load(file)

    assert loaded == report
