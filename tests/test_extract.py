from pathlib import Path
import subprocess
import pytest

from fwdiff.firmware.extract import extract_firmware


def test_extract_firmware(tmp_path):
    firmware = tmp_path / "firmware.bin"
    firmware.write_text("sample firmware data")

    output_dir = tmp_path / "extracted"

    result = extract_firmware(firmware, output_dir)

    assert result == output_dir
    assert output_dir.exists()
    assert (output_dir / "firmware.bin").is_symlink()


def test_extract_missing_firmware(tmp_path):
    firmware = tmp_path / "missing.bin"
    output_dir = tmp_path / "extracted"

    with pytest.raises(FileNotFoundError):
        extract_firmware(firmware, output_dir)


def test_extract_rejects_nonempty_output_directory(tmp_path):
    firmware = tmp_path / "firmware.bin"
    firmware.write_text("sample firmware data")

    output_dir = tmp_path / "extracted"
    output_dir.mkdir()
    (output_dir / "existing.txt").write_text("previous data")

    with pytest.raises(FileExistsError):
        extract_firmware(firmware, output_dir)

def test_extract_squashfs_with_unsquashfs(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware.squashfs"
    firmware.write_bytes(b"fake squashfs image")
    output_dir = tmp_path / "extracted"
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(
            command, 0, stdout="Valid SquashFS", stderr=""
        )

    monkeypatch.setattr(
        "fwdiff.firmware.extract.subprocess.run", fake_run
    )

    result = extract_firmware(firmware, output_dir)

    assert result == output_dir
    assert calls[0][0:2] == ["unsquashfs", "-s"]
    assert calls[1][0:2] == ["unsquashfs", "-d"]


def test_extract_falls_back_when_unsquashfs_missing(tmp_path, monkeypatch):
    firmware = tmp_path / "firmware.bin"
    firmware.write_bytes(b"sample firmware")
    output_dir = tmp_path / "extracted"
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)

        if command[0] == "unsquashfs":
            raise FileNotFoundError

        return subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""
        )

    monkeypatch.setattr(
        "fwdiff.firmware.extract.subprocess.run", fake_run
    )

    result = extract_firmware(firmware, output_dir)

    assert result == output_dir
    assert any(command[0] == "binwalk" for command in calls)
