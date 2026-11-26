from pathlib import Path

import pytest

from fwdiff.firmware.scan import scan_firmware


def test_scan_firmware(tmp_path):
    firmware = tmp_path / "firmware.bin"
    firmware.write_text("sample firmware data")

    result = scan_firmware(firmware)

    assert isinstance(result, list)
    assert "Analysis" in result[0]
    assert result[0]["Analysis"]["file_path"] == str(firmware)


def test_scan_missing_firmware():
    with pytest.raises(FileNotFoundError):
        scan_firmware(Path("/tmp/nonexistent-firmware.bin"))
