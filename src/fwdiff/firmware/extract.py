"""
Firmware extraction using Binwalk.
"""

import subprocess
from pathlib import Path


def extract_firmware(
    firmware_path: Path,
    output_dir: Path,
) -> Path:
    """Extract embedded files from a firmware image using Binwalk."""

    firmware_path = Path(firmware_path)
    output_dir = Path(output_dir)

    if not firmware_path.is_file():
        raise FileNotFoundError(
            f"Firmware file does not exist: {firmware_path}"
        )

    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(
            f"Output directory is not empty: {output_dir}"
        )

    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        result = subprocess.run(
            ["unsquashfs", "-s", str(firmware_path)],
            capture_output=True,
            text=True,
        )

        if result.returncode == 0:
            subprocess.run(
                [
                    "unsquashfs",
                    "-d",
                    str(output_dir),
                    str(firmware_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            return output_dir

    except FileNotFoundError:
        pass


    subprocess.run(
        [
            "binwalk",
            "--extract",
            "--directory",
            str(output_dir),
            str(firmware_path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    return output_dir
