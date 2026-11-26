"""
Identify file types using the system's `file` utility.
"""

import subprocess
from pathlib import Path


def identify_file(file_path: Path) -> str:
    """Return the file type reported by the `file` command."""

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(f"File does not exist: {file_path}")

    if not file_path.is_file():
        raise ValueError(f"Not a regular file: {file_path}")

    result = subprocess.run(
        ["file", "--brief", str(file_path)],
        capture_output=True,
        text=True,
        check=True,
    )

    return result.stdout.strip()
