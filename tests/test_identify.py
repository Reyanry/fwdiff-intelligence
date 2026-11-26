from pathlib import Path

from fwdiff.firmware.identify import identify_file


def test_identify_file(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("This is a text sample.")

    result = identify_file(sample)

    assert "text" in result.lower()


def test_identify_binary_file(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00\x01\x02")

    result = identify_file(sample)

    assert "data" in result.lower()
