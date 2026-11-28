
import struct

from fwdiff.reverse.compare import compare_binary_inventories


def create_elf(path, machine=62, payload=b"original-code"):
    path.parent.mkdir(parents=True, exist_ok=True)

    header = bytearray(20)
    header[:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    struct.pack_into("<HH", header, 16, 2, machine)

    path.write_bytes(header + payload)


def test_detect_added_and_removed_binaries(tmp_path):
    firmware_a = tmp_path / "firmware_a"
    firmware_b = tmp_path / "firmware_b"

    create_elf(firmware_a / "bin" / "old-tool")
    create_elf(firmware_b / "bin" / "new-tool")

    result = compare_binary_inventories(firmware_a, firmware_b)

    assert result["summary"]["added"] == 1
    assert result["summary"]["removed"] == 1
    assert result["added"] == ["bin/new-tool"]
    assert result["removed"] == ["bin/old-tool"]


def test_detect_modified_binary_metadata(tmp_path):
    firmware_a = tmp_path / "firmware_a"
    firmware_b = tmp_path / "firmware_b"

    create_elf(firmware_a / "bin" / "app", machine=62)
    create_elf(firmware_b / "bin" / "app", machine=183)

    result = compare_binary_inventories(firmware_a, firmware_b)

    assert result["summary"]["modified"] == 1
    assert result["modified"][0]["path"] == "bin/app"


def test_detect_unchanged_binaries(tmp_path):
    firmware_a = tmp_path / "firmware_a"
    firmware_b = tmp_path / "firmware_b"

    create_elf(firmware_a / "bin" / "app")
    create_elf(firmware_b / "bin" / "app")

    result = compare_binary_inventories(firmware_a, firmware_b)

    assert result["summary"]["unchanged"] == 1
    assert result["unchanged"] == ["bin/app"]


def test_detect_changed_content_with_identical_metadata(tmp_path):
    firmware_a = tmp_path / "firmware_a"
    firmware_b = tmp_path / "firmware_b"

    create_elf(
        firmware_a / "bin" / "app",
        payload=b"original-code",
    )
    create_elf(
        firmware_b / "bin" / "app",
        payload=b"modified-code",
    )

    result = compare_binary_inventories(firmware_a, firmware_b)

    assert result["summary"]["modified"] == 1
    assert result["modified"][0]["path"] == "bin/app"
    assert (
        result["modified"][0]["before"]["sha256"]
        != result["modified"][0]["after"]["sha256"]
    )
