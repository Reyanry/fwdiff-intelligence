from pathlib import Path

import pytest

from fwdiff.intelligence.security import analyze_security


def test_detect_hardcoded_password(tmp_path):
    config = tmp_path / "config.conf"
    config.write_text("password=admin123")

    result = analyze_security(tmp_path)

    assert result["total_findings"] == 1
    assert result["findings"][0]["type"] == "possible_hardcoded_credential"
    assert result["findings"][0]["severity"] == "high"


def test_detect_private_key(tmp_path):
    key = tmp_path / "server.key"
    key.write_text("-----BEGIN PRIVATE KEY-----")

    result = analyze_security(tmp_path)

    assert result["total_findings"] == 1
    assert result["findings"][0]["type"] == "private_key_material"


def test_clean_directory(tmp_path):
    (tmp_path / "readme.txt").write_text("Welcome to the firmware.")

    result = analyze_security(tmp_path)

    assert result["total_findings"] == 0


def test_missing_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        analyze_security(tmp_path / "missing")


def test_not_a_directory(tmp_path):
    file_path = tmp_path / "firmware.bin"
    file_path.write_text("firmware")

    with pytest.raises(NotADirectoryError):
        analyze_security(file_path)

import stat


def test_detect_world_writable_file(tmp_path):
    target = tmp_path / "public.conf"
    target.write_text("setting=value")
    target.chmod(0o666)

    result = analyze_security(tmp_path)

    assert any(
        finding["type"] == "world_writable_file"
        for finding in result["findings"]
    )


def test_detect_suid_file(tmp_path):
    target = tmp_path / "program"
    target.write_text("test")
    target.chmod(0o4755)

    result = analyze_security(tmp_path)

    assert any(
        finding["type"] == "suid_file"
        for finding in result["findings"]
    )


def test_detect_sgid_file(tmp_path):
    target = tmp_path / "program"
    target.write_text("test")
    target.chmod(0o2755)

    result = analyze_security(tmp_path)

    assert any(
        finding["type"] == "sgid_file"
        for finding in result["findings"]
    )

def test_credential_finding_redacts_secret_from_evidence(tmp_path):
    config = tmp_path / "config.conf"
    config.write_text("password=admin123")

    result = analyze_security(tmp_path)
    finding = result["findings"][0]

    assert finding["rule_id"] == "SEC-CRED-001"
    assert finding["evidence_excerpt"] == "password=[REDACTED]"
    assert "admin123" not in str(finding)
