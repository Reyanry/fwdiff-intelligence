"""
Firmware scanning using Binwalk.
"""

import json
import subprocess
import tempfile
from pathlib import Path


def scan_firmware(firmware_path: Path) -> dict:
    """Scan a firmware image and return Binwalk's JSON results."""

    firmware_path = Path(firmware_path)

    if not firmware_path.is_file():
        raise FileNotFoundError(
            f"Firmware file does not exist: {firmware_path}"
        )

    with tempfile.TemporaryDirectory() as temp_dir:
        log_path = Path(temp_dir) / "binwalk.json"

        subprocess.run(
            [
                "binwalk",
                "--log",
                str(log_path),
                str(firmware_path),
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        with log_path.open("r", encoding="utf-8") as json_file:
            return json.load(json_file)
