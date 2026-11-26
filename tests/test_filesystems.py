
from fwdiff.intelligence.filesystems import analyze_filesystems


def test_detect_squashfs():
    scan_results = [
        {
            "Analysis": {
                "file_map": [
                    {
                        "name": "squashfs",
                        "offset": 0,
                        "size": 610,
                        "confidence": 250,
                        "description": "SquashFS 4.0, xz compressed",
                    }
                ]
            }
        }
    ]

    result = analyze_filesystems(scan_results)

    assert result["filesystem_count"] == 1
    assert result["detected_filesystems"][0]["name"] == "squashfs"
    assert result["detected_filesystems"][0]["offset"] == 0


def test_ignore_unknown_signatures():
    scan_results = [
        {"Analysis": {"file_map": [{"name": "unknown"}]}}
    ]

    result = analyze_filesystems(scan_results)

    assert result["filesystem_count"] == 0


def test_empty_scan_results():
    result = analyze_filesystems([])

    assert result["filesystem_count"] == 0
    assert result["detected_filesystems"] == []
