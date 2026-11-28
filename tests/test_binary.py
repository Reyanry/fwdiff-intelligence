import struct

import pytest

from fwdiff.reverse.binary import analyze_binary


def make_elf(path, elf_class=2, byte_order=1, elf_type=2, machine=62):
    endian = "<" if byte_order == 1 else ">"
    header = bytearray(20)
    header[:4] = b"\x7fELF"
    header[4] = elf_class
    header[5] = byte_order
    header[6] = 1
    struct.pack_into(endian + "HH", header, 16, elf_type, machine)
    path.write_bytes(header)


def test_analyze_64_bit_x86_elf(tmp_path):
    file_path = tmp_path / "program"
    make_elf(file_path)

    result = analyze_binary(file_path)

    assert result["format"] == "ELF"
    assert result["class"] == "64-bit"
    assert result["byte_order"] == "little-endian"
    assert result["type"] == "executable"
    assert result["machine"] == "x86-64"


def test_analyze_32_bit_big_endian_arm_elf(tmp_path):
    file_path = tmp_path / "program"
    make_elf(file_path, elf_class=1, byte_order=2, machine=40)

    result = analyze_binary(file_path)

    assert result["class"] == "32-bit"
    assert result["byte_order"] == "big-endian"
    assert result["machine"] == "ARM"


def test_reject_non_elf_file(tmp_path):
    file_path = tmp_path / "text.txt"
    file_path.write_text("not an ELF")

    with pytest.raises(ValueError, match="Not a valid ELF"):
        analyze_binary(file_path)


def test_missing_file():
    with pytest.raises(FileNotFoundError):
        analyze_binary("missing-file")
