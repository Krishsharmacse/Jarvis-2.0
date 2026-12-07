"""Redaction helpers for text that may reach a model or the index.

Thin wrappers over the existing ``SecretScanner`` and ``PIIScanner``. They are
reused rather than reimplemented so there is one pattern set to maintain.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from openjarvis.security.scanner import PIIScanner, SecretScanner
from openjarvis.security.types import ScanFinding


@dataclass(slots=True)
class RedactionResult:
    text: str
    findings: List[ScanFinding] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.findings)

    @property
    def clean(self) -> bool:
        return not self.findings


class Redactor:
    """Scan and redact secrets/PII with the platform scanners."""

    def __init__(
        self,
        *,
        secret_scanner: Optional[SecretScanner] = None,
        pii_scanner: Optional[PIIScanner] = None,
    ) -> None:
        self._secret = secret_scanner or SecretScanner()
        self._pii = pii_scanner or PIIScanner()

    def scan(self, text: str) -> List[ScanFinding]:
        if not text:
            return []
        findings: List[ScanFinding] = []
        findings.extend(self._secret.scan(text).findings)
        findings.extend(self._pii.scan(text).findings)
        return findings

    def redact(self, text: str) -> RedactionResult:
        if not text:
            return RedactionResult(text="", findings=[])
        findings = self.scan(text)
        redacted = self._pii.redact(self._secret.redact(text))
        return RedactionResult(text=redacted, findings=findings)


__all__ = ["Redactor", "RedactionResult"]
