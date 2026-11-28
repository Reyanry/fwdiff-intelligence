
"""
Compare binary inventories from two extracted firmware versions.
"""

from pathlib import Path

from fwdiff.reverse.inventory import analyze_binary_inventory


def compare_binary_inventories(directory_a: Path, directory_b: Path) -> dict:
    """Compare ELF binaries by path, metadata, and SHA-256 fingerprint."""

    inventory_a = analyze_binary_inventory(directory_a)
    inventory_b = analyze_binary_inventory(directory_b)

    binaries_a = {
        item["path"]: {
            "metadata": item["metadata"],
            "sha256": item["sha256"],
        }
        for item in inventory_a["binaries"]
    }

    binaries_b = {
        item["path"]: {
            "metadata": item["metadata"],
            "sha256": item["sha256"],
        }
        for item in inventory_b["binaries"]
    }

    paths_a = set(binaries_a)
    paths_b = set(binaries_b)

    added = sorted(paths_b - paths_a)
    removed = sorted(paths_a - paths_b)

    modified = []
    unchanged = []

    for path in sorted(paths_a & paths_b):
        before = binaries_a[path]
        after = binaries_b[path]

        if before["sha256"] != after["sha256"]:
            modified.append({
                "path": path,
                "before": before,
                "after": after,
            })
        else:
            unchanged.append(path)

    return {
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "modified": len(modified),
            "unchanged": len(unchanged),
        },
        "added": added,
        "removed": removed,
        "modified": modified,
        "unchanged": unchanged,
    }
