from fwdiff.comparison.engine import (
    compare_directories,
    compare_manifests,
    validate_manifest,
)

from fwdiff.comparison.filesystem import build_manifest

import pytest

from fwdiff.comparison.engine import compare_manifests, validate_manifest

from fwdiff.comparison.engine import compare_manifests
from fwdiff.comparison.models import ComparisonResult


def test_all_change_categories():
    firmware_a = {
        "router.bin": "a" * 64,
        "config.txt": "b" * 64,
        "lib.so": "c" * 64,
        "old_service": "d" * 64,
    }

    firmware_b = {
        "router.bin": "e" * 64,
        "config.txt": "f" * 64,
        "lib.so": "c" * 64,
        "new_service": "1" * 64,
    }

    result = compare_manifests(firmware_a, firmware_b)

    assert isinstance(result, ComparisonResult)
    assert result.added == ["new_service"]
    assert result.deleted == ["old_service"]
    assert result.modified == ["config.txt", "router.bin"]
    assert result.unchanged == ["lib.so"]


def test_empty_manifests():
    result = compare_manifests({}, {})

    assert isinstance(result, ComparisonResult)
    assert result.added == []
    assert result.deleted == []
    assert result.modified == []
    assert result.unchanged == []

def test_comparison_summary():
    """Test automatic comparison statistics."""

    result = ComparisonResult(
        added=["new.bin"],
        deleted=["old.bin"],
        modified=["router.bin", "config.txt"],
        unchanged=["lib.so"],
    )

    assert result.summary == {
        "added": 1,
        "deleted": 1,
        "modified": 2,
        "unchanged": 1,
        "total": 5,
    }


def test_invalid_hash_rejected():
    """Reject hashes that are not valid SHA-256 digests."""

    with pytest.raises(ValueError):
        validate_manifest({"router.bin": "12345"})


def test_unsafe_path_rejected():
    """Reject paths that attempt to escape the firmware directory."""

    with pytest.raises(ValueError):
        validate_manifest({"../passwd": "a" * 64})


def test_invalid_manifest_type_rejected():
    """Reject manifests that are not dictionaries."""

    with pytest.raises(TypeError):
        validate_manifest(["router.bin"])


def test_uppercase_hash_normalized():
    """Normalize uppercase SHA-256 hashes to lowercase."""

    from fwdiff.comparison.engine import validate_manifest

    result = validate_manifest({"router.bin": "A" * 64})

    assert result["router.bin"] == "a" * 64


def test_build_manifest(tmp_path):
    """Build a manifest from a real directory structure."""

    firmware = tmp_path / "firmware"
    firmware.mkdir()

    (firmware / "router.bin").write_text("firmware version 1")

    etc = firmware / "etc"
    etc.mkdir()

    (etc / "config.txt").write_text("network=enabled")

    manifest = build_manifest(firmware)

    assert set(manifest.keys()) == {
        "router.bin",
        "etc/config.txt",
    }

    assert len(manifest["router.bin"]) == 64
    assert len(manifest["etc/config.txt"]) == 64

def test_build_manifest_skips_symlinks(tmp_path):
    """Ensure symbolic links are excluded from the manifest."""

    firmware = tmp_path / "firmware"
    firmware.mkdir()

    target = firmware / "real_file.bin"
    target.write_text("firmware data")

    link = firmware / "linked_file.bin"
    link.symlink_to(target)

    manifest = build_manifest(firmware)

    assert "real_file.bin" in manifest
    assert "linked_file.bin" not in manifest

def test_build_manifest_missing_directory(tmp_path):
    """Reject a directory that does not exist."""

    missing = tmp_path / "missing"

    with pytest.raises(FileNotFoundError):
        build_manifest(missing)


def test_build_manifest_file_instead_of_directory(tmp_path):
    """Reject a regular file when a directory is expected."""

    file_path = tmp_path / "firmware.bin"
    file_path.write_text("firmware data")

    with pytest.raises(NotADirectoryError):
        build_manifest(file_path)

def test_compare_directories(tmp_path):
    """Compare two real firmware directories."""

    firmware_a = tmp_path / "firmware_a"
    firmware_b = tmp_path / "firmware_b"

    firmware_a.mkdir()
    firmware_b.mkdir()

    (firmware_a / "router.bin").write_text("version 1")
    (firmware_a / "config.txt").write_text("old config")
    (firmware_a / "old_service").write_text("old service")
    (firmware_a / "lib.so").write_text("shared library")

    (firmware_b / "router.bin").write_text("version 2")
    (firmware_b / "config.txt").write_text("new config")
    (firmware_b / "new_service").write_text("new service")
    (firmware_b / "lib.so").write_text("shared library")

    result = compare_directories(firmware_a, firmware_b)

    assert result.added == ["new_service"]
    assert result.deleted == ["old_service"]
    assert result.modified == ["config.txt", "router.bin"]
    assert result.unchanged == ["lib.so"]
    assert result.summary["total"] == 5
