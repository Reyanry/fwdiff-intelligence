from pathlib import Path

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
