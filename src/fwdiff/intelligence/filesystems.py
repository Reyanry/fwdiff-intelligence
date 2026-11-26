
"""
Filesystem intelligence for firmware images.

Interprets filesystem signatures reported by Binwalk.
"""

FILESYSTEM_SIGNATURES = {
    "squashfs",
    "cramfs",
    "jffs2",
    "ubifs",
    "yaffs2",
    "romfs",
    "cpio",
    "ext",
}


def analyze_filesystems(scan_results: list) -> dict:
    """Extract recognized filesystem information from Binwalk results."""

    detected = []

    for result in scan_results:
        analysis = result.get("Analysis", {})
        file_map = analysis.get("file_map", [])

        for entry in file_map:
            name = entry.get("name", "").lower()

            if name not in FILESYSTEM_SIGNATURES:
                continue

            detected.append({
                "name": name,
                "offset": entry.get("offset"),
                "size": entry.get("size"),
                "confidence": entry.get("confidence"),
                "description": entry.get("description", ""),
            })

    return {
        "filesystem_count": len(detected),
        "detected_filesystems": detected,
    }
