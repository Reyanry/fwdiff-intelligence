
import json
from unittest.mock import patch
from urllib.error import URLError

import pytest

from fwdiff.intelligence.ollama import analyze_with_ollama


def make_report():
    return {
        "findings": [
            {
                "rule_id": "SEC-CRED-001",
                "type": "possible_hardcoded_credential",
                "severity": "high",
                "path": "etc/config.conf",
                "line": 2,
                "evidence": "Possible hardcoded credential detected",
                "evidence_excerpt": "password=[REDACTED]",
                "explanation": "Existing explanation",
                "recommendation": "Existing recommendation",
            }
        ]
    }


def mock_ollama_response(content):
    return {
        "message": {
            "content": json.dumps(content),
        }
    }


def test_successful_ai_analysis():
    report = make_report()

    ai_response = {
        "overall_assessment": "A possible credential exposure was detected.",
        "findings": [
            {
                "index": 0,
                "explanation": "The configuration may expose authentication material.",
                "recommendation": "Remove the credential and rotate it if confirmed.",
            }
        ],
    }

    mock_response = mock_ollama_response(ai_response)

    with patch(
        "fwdiff.intelligence.ollama.urlopen"
    ) as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value.read.return_value = (
            json.dumps(mock_response).encode("utf-8")
        )

        result = analyze_with_ollama(report)

    finding = result["findings"][0]

    assert finding["ai_explanation"] == (
        "The configuration may expose authentication material."
    )
    assert finding["ai_recommendation"] == (
        "Remove the credential and rotate it if confirmed."
    )

    assert result["ai_assessment"]["status"] == "completed"
    assert result["ai_assessment"]["model"] == "qwen2.5:3b"


def test_original_evidence_is_preserved():
    report = make_report()
    original_finding = report["findings"][0].copy()

    ai_response = {
        "overall_assessment": "Analysis completed.",
        "findings": [
            {
                "index": 0,
                "explanation": "AI explanation",
                "recommendation": "AI recommendation",
            }
        ],
    }

    mock_response = mock_ollama_response(ai_response)

    with patch(
        "fwdiff.intelligence.ollama.urlopen"
    ) as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value.read.return_value = (
            json.dumps(mock_response).encode("utf-8")
        )

        result = analyze_with_ollama(report)

    for key, value in original_finding.items():
        assert result["findings"][0][key] == value

    assert "ai_explanation" not in report["findings"][0]


def test_no_findings_does_not_call_ollama():
    report = {"findings": []}

    with patch(
        "fwdiff.intelligence.ollama.urlopen"
    ) as mock_urlopen:
        result = analyze_with_ollama(report)

    mock_urlopen.assert_not_called()

    assert result["ai_assessment"]["status"] == "completed"
    assert result["ai_assessment"]["overall_assessment"] == (
        "No security findings were available to analyze."
    )


def test_ollama_connection_error():
    report = make_report()

    with patch(
        "fwdiff.intelligence.ollama.urlopen",
        side_effect=URLError("Connection refused"),
    ):
        with pytest.raises(RuntimeError, match="Could not communicate"):
            analyze_with_ollama(report)


def test_invalid_ai_response():
    report = make_report()

    mock_response = {
        "message": {
            "content": "This is not valid JSON",
        }
    }

    with patch(
        "fwdiff.intelligence.ollama.urlopen"
    ) as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value.read.return_value = (
            json.dumps(mock_response).encode("utf-8")
        )

        with pytest.raises(ValueError, match="invalid AI analysis"):
            analyze_with_ollama(report)


def test_invalid_finding_indices_are_ignored():
    report = make_report()

    ai_response = {
        "overall_assessment": "Analysis completed.",
        "findings": [
            {
                "index": 99,
                "explanation": "Invalid index",
                "recommendation": "Invalid index",
            },
            {
                "index": True,
                "explanation": "Invalid boolean index",
                "recommendation": "Invalid boolean index",
            },
        ],
    }

    mock_response = mock_ollama_response(ai_response)

    with patch(
        "fwdiff.intelligence.ollama.urlopen"
    ) as mock_urlopen:
        mock_urlopen.return_value.__enter__.return_value.read.return_value = (
            json.dumps(mock_response).encode("utf-8")
        )

        result = analyze_with_ollama(report)

    finding = result["findings"][0]

    assert "ai_explanation" not in finding
    assert "ai_recommendation" not in finding
