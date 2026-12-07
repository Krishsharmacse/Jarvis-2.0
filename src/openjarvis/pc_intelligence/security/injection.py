"""Prompt-injection handling for untrusted file content.

Retrieved text is data, never instructions. This module scans it with the
existing ``InjectionScanner`` and provides an explicit envelope so prompts can
show the model where untrusted content starts and ends.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from openjarvis.security.injection_scanner import InjectionScanner
from openjarvis.security.types import ScanFinding, ThreatLevel

_ENVELOPE_OPEN = "<untrusted-data source={source}>"
_ENVELOPE_CLOSE = "</untrusted-data>"
_ESCAPED_CLOSE = "&lt;/untrusted-data&gt;"


@dataclass(slots=True)
class UntrustedContent:
    text: str
    findings: List[ScanFinding] = field(default_factory=list)
    threat_level: Optional[ThreatLevel] = None
    source: str = "file"

    @property
    def is_clean(self) -> bool:
        return not self.findings

    @property
    def blocked(self) -> bool:
        return self.threat_level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL)

    def envelope(self) -> str:
        source = (self.source or "file").replace('"', "'")
        body = self.text.replace(_ENVELOPE_CLOSE, _ESCAPED_CLOSE)
        return (
            f"{_ENVELOPE_OPEN.format(source=source)}\n"
            f"{body}\n"
            f"{_ENVELOPE_CLOSE}"
        )


def scan_untrusted(
    text: str,
    *,
    source: str = "file",
    scanner: Optional[InjectionScanner] = None,
) -> UntrustedContent:
    """Scan *text* and return it wrapped with its findings."""
    scanner = scanner or InjectionScanner()
    result = scanner.scan(text or "")
    return UntrustedContent(
        text=text or "",
        findings=list(result.findings),
        threat_level=result.threat_level if result.findings else None,
        source=source,
    )


def wrap_untrusted(text: str, *, source: str = "file") -> str:
    """Convenience wrapper that returns only the delimited envelope."""
    return scan_untrusted(text, source=source).envelope()


__all__ = ["UntrustedContent", "scan_untrusted", "wrap_untrusted"]
