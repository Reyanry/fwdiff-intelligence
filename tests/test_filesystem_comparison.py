from fwdiff.comparison.filesystems import compare_filesystems


def scan(name, offset, size=100, description="filesystem"):
    return [{
        "Analysis": {
            "file_map": [{
                "name": name,
                "offset": offset,
                "size": size,
                "confidence": 250,
                "description": description,
            }]
        }
    }]


def test_detect_added_and_removed_filesystems():
    result = compare_filesystems(scan("squashfs", 0), scan("cramfs", 100))

    assert result["summary"]["added"] == 1
    assert result["summary"]["removed"] == 1
    assert result["added"][0]["name"] == "cramfs"
    assert result["removed"][0]["name"] == "squashfs"


def test_detect_changed_filesystem_metadata():
    result = compare_filesystems(
        scan("squashfs", 0, size=100),
        scan("squashfs", 0, size=200),
    )

    assert result["summary"]["changed"] == 1
    assert result["changed"][0]["before"]["size"] == 100
    assert result["changed"][0]["after"]["size"] == 200


def test_detect_unchanged_filesystem():
    result = compare_filesystems(scan("squashfs", 0), scan("squashfs", 0))

    assert result["summary"]["unchanged"] == 1
    assert result["changed"] == []


def test_empty_scans():
    result = compare_filesystems([], [])

    assert result["summary"] == {
        "added": 0,
        "removed": 0,
        "changed": 0,
        "unchanged": 0,
    }
