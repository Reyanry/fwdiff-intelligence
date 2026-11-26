"""
Data models for firmware comparison results.
"""

from dataclasses import dataclass, field


@dataclass
class ComparisonResult:
    """Structured results from comparing two firmware versions."""

    added: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, int]:
        """Calculate statistics for the comparison."""

        return {
            "added": len(self.added),
            "deleted": len(self.deleted),
            "modified": len(self.modified),
            "unchanged": len(self.unchanged),
            "total": (
                len(self.added)
                + len(self.deleted)
                + len(self.modified)
                + len(self.unchanged)
            ),
        }
