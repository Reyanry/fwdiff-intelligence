
"""
Discover and analyze ELF binaries in extracted firmware.
"""

import hashlib
from pathlib import Path

from fwdiff.reverse.binary import analyze_binary


def calculate_sha256(file_path: Path) -> str:
    """Calculate the SHA-256 fingerprint of a file."""

    digest = hashlib.sha256()

    with file_path.open("rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)

    return digest.hexdigest()


def analyze_binary_inventory(root_dir: Path) -> dict:
    """Find ELF binaries recursively and collect their metadata and hashes."""

    root_dir = Path(root_dir)

    if not root_dir.exists():
        raise FileNotFoundError(f"Directory does not exist: {root_dir}")

    if not root_dir.is_dir():
        raise NotADirectoryError(f"Not a directory: {root_dir}")

    binaries = []

    for file_path in sorted(root_dir.rglob("*")):
        if file_path.is_symlink() or not file_path.is_file():
            continue

        try:
            metadata = analyze_binary(file_path)
            sha256 = calculate_sha256(file_path)
        except (ValueError, OSError):
            continue

        binaries.append({
            "path": file_path.relative_to(root_dir).as_posix(),
            "metadata": metadata,
            "sha256": sha256,
        })

    return {
        "directory": str(root_dir),
        "binary_count": len(binaries),
        "binaries": binaries,
    }
