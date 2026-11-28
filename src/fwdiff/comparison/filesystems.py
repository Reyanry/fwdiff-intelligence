"""
Compare filesystem signatures detected in two firmware scans.
"""

from fwdiff.intelligence.filesystems import analyze_filesystems


def compare_filesystems(scan_a: list, scan_b: list) -> dict:
    """Compare detected filesystems by name and offset."""

    filesystems_a = analyze_filesystems(scan_a)["detected_filesystems"]
    filesystems_b = analyze_filesystems(scan_b)["detected_filesystems"]

    def key(filesystem: dict) -> tuple:
        return filesystem["name"], filesystem["offset"]

    map_a = {key(filesystem): filesystem for filesystem in filesystems_a}
    map_b = {key(filesystem): filesystem for filesystem in filesystems_b}

    keys_a = set(map_a)
    keys_b = set(map_b)

    added = [map_b[item] for item in sorted(keys_b - keys_a)]
    removed = [map_a[item] for item in sorted(keys_a - keys_b)]

    changed = []
    unchanged = []

    for item in sorted(keys_a & keys_b):
        before = map_a[item]
        after = map_b[item]

        if before != after:
            changed.append({"before": before, "after": after})
        else:
            unchanged.append(before)

    return {
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(unchanged),
        },
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }
