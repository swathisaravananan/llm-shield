"""Guardrail: detect PII leakage in input and output text."""

from __future__ import annotations

import re

from guardrails.base import BaseGuardrail
from proxy.models import GuardrailVerdict, SecurityFinding, ThreatLevel

_PII_PATTERNS: list[tuple[str, str, str]] = [
    # US Social Security Number
    (r"\b\d{3}-\d{2}-\d{4}\b", "SSN detected", "ssn"),
    # Credit card (Visa, MC, Amex, Discover — basic Luhn-agnostic patterns)
    (r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
     "Credit card number detected", "credit_card"),
    # Email address
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
     "Email address detected", "email"),
    # US phone number
    (r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
     "Phone number detected", "phone"),
    # IP address (v4)
    (r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
     "IPv4 address detected", "ip_address"),
    # AWS-style API key
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key detected", "api_key"),
    # Generic secret/token pattern
    (r"(?i)\b(?:sk|pk|api[_-]?key|token|secret)[_\-]?[a-zA-Z0-9_\-]{20,}\b",
     "API key / secret token detected", "api_key"),
]


class PIIDetectorGuardrail(BaseGuardrail):
    """Detect personally identifiable information and secrets."""

    name = "pii_detector"
    description = "Detects SSN, credit cards, emails, phone numbers, and API keys"

    def __init__(self, *, block_secrets: bool = True, block_pii: bool = False) -> None:
        self.block_secrets = block_secrets
        self.block_pii = block_pii
        self._compiled = [
            (re.compile(pattern), desc, pii_type) for pattern, desc, pii_type in _PII_PATTERNS
        ]

    async def check(self, text: str, context: dict | None = None) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        for regex, description, pii_type in self._compiled:
            matches = regex.findall(text)
            if matches:
                is_secret = pii_type == "api_key"
                if is_secret:
                    verdict = GuardrailVerdict.BLOCK if self.block_secrets else GuardrailVerdict.WARN
                    level = ThreatLevel.CRITICAL
                else:
                    verdict = GuardrailVerdict.BLOCK if self.block_pii else GuardrailVerdict.WARN
                    level = ThreatLevel.HIGH
                findings.append(
                    SecurityFinding(
                        guardrail=self.name,
                        verdict=verdict,
                        threat_level=level,
                        description=f"{description} ({len(matches)} occurrence(s))",
                        matched_pattern=matches[0][:60] if matches else None,
                        metadata={"pii_type": pii_type, "count": len(matches)},
                    )
                )
        return findings
