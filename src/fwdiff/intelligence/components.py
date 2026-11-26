"""
Firmware component analysis.
"""

from pathlib import Path

from fwdiff.firmware.identify import identify_file


def classify_component(file_path: Path, file_type: str) -> str:
    """Classify a firmware component."""

    description = file_type.lower()
    suffix = file_path.suffix.lower()
    name = file_path.name.lower()

    if "elf" in description or "executable" in description:
        return "executables"

    if (
        "script" in description
        or suffix in {".sh", ".py", ".pl", ".lua"}
    ):
        return "scripts"

    if (
        suffix in {".conf", ".cfg", ".ini", ".json", ".xml", ".yaml", ".yml"}
        or name in {"passwd", "shadow", "hosts", "fstab"}
    ):
        return "configurations"

    return "other"


def analyze_components(root_dir: Path) -> dict:
    """Analyze files inside an extracted firmware directory."""

    root_dir = Path(root_dir)

    if not root_dir.exists():
        raise FileNotFoundError(
            f"Directory does not exist: {root_dir}"
        )

    if not root_dir.is_dir():
        raise NotADirectoryError(
            f"Not a directory: {root_dir}"
        )

    components = []

    summary = {
        "executables": 0,
        "scripts": 0,
        "configurations": 0,
        "other": 0,
    }

    for file_path in sorted(root_dir.rglob("*")):
        if not file_path.is_file() or file_path.is_symlink():
            continue

        file_type = identify_file(file_path)
        category = classify_component(file_path, file_type)

        summary[category] += 1

        components.append({
            "path": file_path.relative_to(root_dir).as_posix(),
            "category": category,
            "file_type": file_type,
        })

    return {
        "total_files": len(components),
        "summary": summary,
        "components": components,
    }
