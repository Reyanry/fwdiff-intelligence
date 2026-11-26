
import json

from fwdiff.cli import main


def create_firmware_samples(tmp_path):
    """Create two small firmware directories for testing."""

    firmware_a = tmp_path / "firmware-A"
    firmware_b = tmp_path / "firmware-B"

    firmware_a.mkdir()
    firmware_b.mkdir()

    (firmware_a / "config.txt").write_text("version=1")
    (firmware_a / "old_service").write_text("old")

    (firmware_b / "config.txt").write_text("version=2")
    (firmware_b / "new_service").write_text("new")

    return firmware_a, firmware_b


def test_cli_compare_human_output(tmp_path, monkeypatch, capsys):
    firmware_a, firmware_b = create_firmware_samples(tmp_path)

    monkeypatch.setattr(
        "sys.argv",
        ["fwdiff", "compare", str(firmware_a), str(firmware_b)]
    )

    main()

    output = capsys.readouterr().out

    assert "Added: 1" in output
    assert "Deleted: 1" in output
    assert "Modified: 1" in output
    assert "new_service" in output
    assert "old_service" in output


def test_cli_compare_json_output(tmp_path, monkeypatch, capsys):
    firmware_a, firmware_b = create_firmware_samples(tmp_path)

    monkeypatch.setattr(
        "sys.argv",
        ["fwdiff", "compare", str(firmware_a), str(firmware_b), "--json"]
    )

    main()

    output = capsys.readouterr().out
    report = json.loads(output)

    assert report["summary"]["added"] == 1
    assert report["summary"]["deleted"] == 1
    assert report["summary"]["modified"] == 1

    assert "new_service" in report["added"]
    assert "old_service" in report["deleted"]
    assert "config.txt" in report["modified"]


def test_cli_identify_file(tmp_path, monkeypatch, capsys):
    sample = tmp_path / "router.bin"
    sample.write_text("router firmware sample")

    monkeypatch.setattr(
        "sys.argv",
        ["fwdiff", "identify", str(sample)]
    )

    main()

    output = capsys.readouterr().out

    assert "router.bin" in output
    assert "ASCII text" in output


def test_cli_identify_missing_file(monkeypatch):
    import pytest

    monkeypatch.setattr(
        "sys.argv",
        ["fwdiff", "identify", "/tmp/does-not-exist.bin"]
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

def test_cli_extract_firmware(tmp_path, monkeypatch, capsys):
    firmware = tmp_path / "router.bin"
    firmware.write_text("sample firmware")

    output_dir = tmp_path / "extracted"

    def fake_extract_firmware(firmware_path, destination):
        assert firmware_path == firmware
        assert destination == output_dir
        return output_dir

    monkeypatch.setattr(
        "fwdiff.cli.extract_firmware",
        fake_extract_firmware,
    )

    monkeypatch.setattr(
        "sys.argv",
        ["fwdiff", "extract", str(firmware), str(output_dir)],
    )

    main()

    output = capsys.readouterr().out
    assert f"Extraction completed: {output_dir}" in output


def test_cli_scan_firmware(tmp_path, monkeypatch, capsys):
    firmware = tmp_path / "router.bin"
    firmware.write_text("sample firmware")

    expected = [{"Analysis": {"file_path": str(firmware)}}]

    monkeypatch.setattr(
        "fwdiff.cli.scan_firmware",
        lambda path: expected,
    )
    monkeypatch.setattr(
        "sys.argv",
        ["fwdiff", "scan", str(firmware)],
    )

    main()

    output = json.loads(capsys.readouterr().out)
    assert output == expected
