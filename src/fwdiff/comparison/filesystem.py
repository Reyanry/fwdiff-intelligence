"""
Filesystem inspection and file hashing for FWDiff Intelligence.
"""

import hashlib
from pathlib import Path


def hash_file(file_path: Path) -> str:
    """Calculate the SHA-256 hash of a file."""

    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            sha256.update(chunk)

    return sha256.hexdigest()


def build_manifest(root: Path) -> dict[str, str]:
    """
    Build a manifest containing relative file paths and SHA-256 hashes.
    """

    root = Path(root).resolve()

    if not root.exists():
        raise FileNotFoundError(f"Directory does not exist: {root}")

    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    manifest = {}

    for file_path in sorted(root.rglob("*")):

        if file_path.is_symlink():
            continue

        if file_path.is_file():
            relative_path = file_path.relative_to(root).as_posix()
            manifest[relative_path] = hash_file(file_path)

    return manifest
