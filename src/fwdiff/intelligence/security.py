
"""
Firmware security intelligence.

Detects security-relevant indicators in extracted firmware.
"""

import re
import stat
from pathlib import Path


CREDENTIAL_PATTERNS = [
    re.compile(r'password\s*=\s*["\']?[^"\']+', re.IGNORECASE),
    re.compile(r'passwd\s*=\s*["\']?[^"\']+', re.IGNORECASE),
    re.compile(r'api[_-]?key\s*=\s*["\']?[^"\']+', re.IGNORECASE),
    re.compile(r'secret\s*=\s*["\']?[^"\']+', re.IGNORECASE),
]

PRIVATE_KEY_MARKERS = [
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
]


def redact_credential_line(line: str) -> str:
    """Return a credential-like line with its value redacted."""

    pattern = re.compile(
        r"""(?i)\b(password|passwd|api[_-]?key|secret)\s*=\s*("[^"]*"|'[^']*'|[^\s,;]+)"""
    )

    return pattern.sub(
        lambda match: f"{match.group(1)}=[REDACTED]",
        line,
    )


def analyze_security(root_dir: Path) -> dict:
    """Scan extracted firmware for basic security indicators."""

    root_dir = Path(root_dir)

    if not root_dir.exists():
        raise FileNotFoundError(f"Directory does not exist: {root_dir}")

    if not root_dir.is_dir():
        raise NotADirectoryError(f"Not a directory: {root_dir}")

    findings = []

    # Check permissions.
    for file_path in sorted(root_dir.rglob("*")):
        if file_path.is_symlink() or not file_path.is_file():
            continue

        try:
            mode = file_path.stat().st_mode
        except OSError:
            continue

        relative_path = file_path.relative_to(root_dir).as_posix()
        permissions = stat.S_IMODE(mode)

        if permissions & stat.S_IWOTH:
            findings.append({
                "type": "world_writable_file",
                "rule_id": "SEC-PERM-001",
                "severity": "high",
                "path": relative_path,
                "evidence": "File can be modified by any local user",
            })

        if mode & stat.S_ISUID:
            findings.append({
                "type": "suid_file",
                "rule_id": "SEC-PERM-002",
                "severity": "high",
                "path": relative_path,
                "evidence": "Set-user-ID permission is enabled",
            })

        if mode & stat.S_ISGID:
            findings.append({
                "type": "sgid_file",
                "rule_id": "SEC-PERM-003",
                "severity": "medium",
                "path": relative_path,
                "evidence": "Set-group-ID permission is enabled",
            })

    # Check file contents.
    for file_path in sorted(root_dir.rglob("*")):
        if file_path.is_symlink() or not file_path.is_file():
            continue

        try:
            content = file_path.read_text(
                encoding="utf-8",
                errors="ignore",
            )
        except OSError:
            continue

        relative_path = file_path.relative_to(root_dir).as_posix()

        for line_number, line in enumerate(content.splitlines(), start=1):

            for pattern in CREDENTIAL_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "type": "possible_hardcoded_credential",
                        "rule_id": "SEC-CRED-001",
                        "severity": "high",
                        "path": relative_path,
                        "line": line_number,
                        "evidence": "Possible hardcoded credential detected",
                        "evidence_excerpt": redact_credential_line(line),
                    })
                    break

            if any(marker in line for marker in PRIVATE_KEY_MARKERS):
                findings.append({
                    "type": "private_key_material",
                    "rule_id": "SEC-KEY-001",
                    "severity": "high",
                    "path": relative_path,
                    "line": line_number,
                    "evidence": "Private key marker detected",
                })

    return {
        "total_findings": len(findings),
        "findings": findings,
    }
