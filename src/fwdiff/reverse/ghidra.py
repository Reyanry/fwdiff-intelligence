"""Ghidra headless analysis integration."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path


def analyze_with_ghidra(binary_path, output_path=None, timeout=300):
    """Analyze a binary using Ghidra headless and export JSON results."""

    binary = Path(binary_path).resolve()

    if not binary.is_file():
        raise FileNotFoundError(f"Binary not found: {binary}")

    ghidra = shutil.which("ghidra-analyzeHeadless")

    if ghidra is None:
        raise RuntimeError(
            "Ghidra headless executable not found. "
            "Install Ghidra and ensure ghidra-analyzeHeadless is in PATH."
        )

    script_dir = Path(__file__).resolve().parent / "ghidra_scripts" 

    script = script_dir / "ExportFwDiffAnalysis.java"

    if not script.is_file():
        raise FileNotFoundError(f"Ghidra script not found: {script}")

    if output_path is None:
        output = Path(tempfile.mktemp(suffix=".json"))
    else:
        output = Path(output_path).resolve()
        output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="fwdiff-ghidra-") as project_dir:
        project_path = Path(project_dir)

        command = [
            ghidra,
            str(project_path),
            "fwdiff-project",
            "-import",
            str(binary),
            "-scriptPath",
            str(script_dir),
            "-postScript",
            script.name,
            str(output),
        ]

        try:
            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Ghidra analysis timed out after {timeout} seconds."
            ) from exc

        if process.returncode != 0 or not output.is_file():
            raise RuntimeError(
                "Ghidra analysis failed.\n"
                f"STDOUT:\n{process.stdout}\n"
                f"STDERR:\n{process.stderr}"
            )

    try:
        with output.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            f"Ghidra produced an invalid JSON report: {output}"
        ) from exc
