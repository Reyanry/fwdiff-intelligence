import struct

from fwdiff.reverse.inventory import analyze_binary_inventory


def create_elf(path, machine=62):
    header = bytearray(20)
    header[:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    struct.pack_into("<HH", header, 16, 2, machine)
    path.write_bytes(header)


def test_inventory_finds_elf_binaries(tmp_path):
    (tmp_path / "bin").mkdir()
    create_elf(tmp_path / "bin" / "busybox")
    (tmp_path / "etc.txt").write_text("configuration")

    result = analyze_binary_inventory(tmp_path)

    assert result["binary_count"] == 1
    assert result["binaries"][0]["path"] == "bin/busybox"
    assert result["binaries"][0]["metadata"]["machine"] == "x86-64"


def test_inventory_empty_directory(tmp_path):
    result = analyze_binary_inventory(tmp_path)

    assert result["binary_count"] == 0
    assert result["binaries"] == []


def test_inventory_missing_directory(tmp_path):
    missing = tmp_path / "missing"

    try:
        analyze_binary_inventory(missing)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Expected FileNotFoundError")
