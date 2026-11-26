from pathlib import Path

from fwdiff.comparison.filesystem import build_manifest

"""
Firmware filesystem comparison engine.
"""

import re
from pathlib import PurePosixPath

from fwdiff.comparison.models import ComparisonResult


def validate_manifest(manifest: dict[str, str]) -> dict[str, str]:
    """Validate file paths and SHA-256 hashes in a manifest."""

    if not isinstance(manifest, dict):
        raise TypeError("Manifest must be a dictionary.")

    validated = {}

    for path, file_hash in manifest.items():

        if not isinstance(path, str) or not path:
            raise ValueError("Manifest contains an invalid file path.")

        if "\\" in path or "\x00" in path:
            raise ValueError(f"Invalid file path: {path!r}")

        parsed_path = PurePosixPath(path)

        if (
            parsed_path.is_absolute()
            or parsed_path.as_posix() != path
            or any(part in ("", ".", "..") for part in path.split("/"))
        ):
            raise ValueError(f"Invalid relative file path: {path!r}")

        if not isinstance(file_hash, str):
            raise ValueError(f"Invalid hash for file: {path}")

        if not re.fullmatch(r"[0-9a-fA-F]{64}", file_hash):
            raise ValueError(f"Invalid SHA-256 hash for file: {path}")

        validated[path] = file_hash.lower()

    return validated


def compare_manifests(
    manifest_a: dict[str, str],
    manifest_b: dict[str, str],
) -> ComparisonResult:
    """Validate and compare two filesystem manifests."""

    manifest_a = validate_manifest(manifest_a)
    manifest_b = validate_manifest(manifest_b)

    files_a = set(manifest_a.keys())
    files_b = set(manifest_b.keys())

    added = files_b - files_a
    deleted = files_a - files_b
    common = files_a & files_b

    modified = {
        path for path in common
        if manifest_a[path] != manifest_b[path]
    }

    unchanged = {
        path for path in common
        if manifest_a[path] == manifest_b[path]
    }

    return ComparisonResult(
        added=sorted(added),
        deleted=sorted(deleted),
        modified=sorted(modified),
        unchanged=sorted(unchanged),
    )


def compare_directories(
    firmware_a: Path,
    firmware_b: Path,
) -> ComparisonResult:
    """Compare two firmware directories directly."""

    manifest_a = build_manifest(firmware_a)
    manifest_b = build_manifest(firmware_b)

    return compare_manifests(manifest_a, manifest_b)
