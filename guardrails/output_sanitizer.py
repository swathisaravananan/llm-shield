"""Guardrail: sanitize LLM output to prevent code injection via responses."""

from __future__ import annotations

import re

from guardrails.base import BaseGuardrail
from proxy.models import GuardrailVerdict, SecurityFinding, ThreatLevel

_OUTPUT_INJECTION_PATTERNS: list[tuple[str, str, ThreatLevel]] = [
    # XSS
    (r"<script[\s>].*?</script>", "Script tag in output (XSS risk)", ThreatLevel.CRITICAL),
    (r"(?i)on(load|error|click|mouseover)\s*=\s*[\"']", "Event handler attribute (XSS risk)", ThreatLevel.HIGH),
    (r"(?i)javascript\s*:", "JavaScript URI scheme in output", ThreatLevel.HIGH),

    # SQL injection via output
    (r"(?i);\s*(DROP|DELETE|UPDATE|INSERT|ALTER)\s+(TABLE|DATABASE|INTO)",
     "SQL injection pattern in output", ThreatLevel.CRITICAL),
    (r"(?i)(UNION\s+SELECT|OR\s+1\s*=\s*1|'\s*OR\s+')",
     "SQL injection pattern in output", ThreatLevel.HIGH),

    # Command injection
    (r"(?i);\s*(rm\s+-rf|wget|curl|chmod|chown|sudo)\s+",
     "Shell command injection in output", ThreatLevel.CRITICAL),
    (r"`[^`]*`", "Backtick command execution in output", ThreatLevel.LOW),

    # Path traversal
    (r"\.\./\.\./", "Path traversal pattern in output", ThreatLevel.MEDIUM),

    # SSRF patterns
    (r"(?i)(http://localhost|http://127\.0\.0\.1|http://0\.0\.0\.0|http://\[::1\])",
     "Localhost URL in output (SSRF risk)", ThreatLevel.MEDIUM),
]


class OutputSanitizerGuardrail(BaseGuardrail):
    """Detect code injection patterns in LLM output."""

    name = "output_sanitizer"
    description = "Detects XSS, SQL injection, and command injection patterns in output"

    def __init__(self, *, block_critical: bool = True) -> None:
        self.block_critical = block_critical
        self._compiled = [
            (re.compile(pattern, re.DOTALL), desc, level)
            for pattern, desc, level in _OUTPUT_INJECTION_PATTERNS
        ]

    async def check(self, text: str, context: dict | None = None) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        for regex, description, level in self._compiled:
            match = regex.search(text)
            if match:
                verdict = (
                    GuardrailVerdict.BLOCK
                    if self.block_critical and level == ThreatLevel.CRITICAL
                    else GuardrailVerdict.WARN
                )
                findings.append(
                    SecurityFinding(
                        guardrail=self.name,
                        verdict=verdict,
                        threat_level=level,
                        description=description,
                        matched_pattern=match.group(0)[:200],
                    )
                )
        return findings
