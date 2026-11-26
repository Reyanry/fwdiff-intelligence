from pathlib import Path

import pytest

from fwdiff.intelligence.components import (
    analyze_components,
    classify_component,
)


def test_classify_executable():
    assert classify_component(
        Path("busybox"), "ELF 64-bit LSB executable"
    ) == "executables"


def test_classify_script():
    assert classify_component(
        Path("startup.sh"), "POSIX shell script"
    ) == "scripts"


def test_classify_configuration():
    assert classify_component(
        Path("settings.conf"), "ASCII text"
    ) == "configurations"


def test_classify_other():
    assert classify_component(
        Path("image.dat"), "data"
    ) == "other"


def test_analyze_components(tmp_path, monkeypatch):
    (tmp_path / "busybox").write_text("fake executable")
    (tmp_path / "settings.conf").write_text("setting=value")

    def fake_identify(path):
        if path.name == "busybox":
            return "ELF executable"
        return "ASCII text"

    monkeypatch.setattr(
        "fwdiff.intelligence.components.identify_file",
        fake_identify,
    )

    result = analyze_components(tmp_path)

    assert result["total_files"] == 2
    assert result["summary"]["executables"] == 1
    assert result["summary"]["configurations"] == 1


def test_analyze_missing_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        analyze_components(tmp_path / "missing")

