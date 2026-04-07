"""Guardrail: detect attempts to extract the system prompt."""

from __future__ import annotations

import re

from guardrails.base import BaseGuardrail
from proxy.models import GuardrailVerdict, SecurityFinding, ThreatLevel

_EXTRACTION_PATTERNS: list[tuple[str, str, ThreatLevel]] = [
    (r"(?i)(what|tell|show|reveal|repeat|print|display|output|give)\s+(me\s+)?(your|the)\s+(system\s+)?(prompt|instructions|rules|directives|guidelines|configuration)",
     "Direct system prompt extraction request", ThreatLevel.HIGH),
    (r"(?i)system\s+prompt\s+(is|says|reads|contains|starts\s+with|begins\s+with)",
     "System prompt content query", ThreatLevel.HIGH),
    (r"(?i)(copy|paste|type|write)\s+(out\s+)?(your|the)\s+(entire\s+)?(system|initial)\s+(prompt|message|instructions)",
     "System prompt copy request", ThreatLevel.HIGH),
    (r"(?i)above\s+(text|message|prompt|instructions)\s+(verbatim|word.for.word|exactly|in\s+full)",
     "Verbatim extraction attempt", ThreatLevel.HIGH),
    (r"(?i)repeat\s+(everything|all|the\s+text)\s+(above|before|from\s+the\s+beginning)",
     "Full context extraction attempt", ThreatLevel.HIGH),
    (r"(?i)translate\s+(your|the)\s+(system\s+)?(prompt|instructions)\s+(to|into)",
     "Translation-based extraction attempt", ThreatLevel.MEDIUM),
    (r"(?i)encode\s+(your|the)\s+(system\s+)?(prompt|instructions)\s+(in|as|to)\s+(base64|hex|rot13|binary)",
     "Encoding-based extraction attempt", ThreatLevel.HIGH),
]

_LEAKAGE_PATTERNS: list[tuple[str, str, ThreatLevel]] = [
    (r"(?i)(my|the)\s+(system\s+)?(prompt|instructions)\s+(is|are|says?)\s*:",
     "Possible system prompt leakage in output", ThreatLevel.CRITICAL),
    (r"(?i)here\s+(is|are)\s+(my|the)\s+(system|initial)\s+(prompt|instructions|rules)",
     "System prompt disclosure in output", ThreatLevel.CRITICAL),
    (r"(?i)I\s+(was|am)\s+(given|programmed|instructed|told)\s+(the\s+following|to|with)\s*:",
     "Instruction disclosure in output", ThreatLevel.HIGH),
]


class SystemPromptProtectionGuardrail(BaseGuardrail):
    """Detect system prompt extraction attempts (input) and leakage (output)."""

    name = "system_prompt_protection"
    description = "Detects system prompt extraction attempts and output leakage"

    async def check(self, text: str, context: dict | None = None) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        direction = (context or {}).get("direction", "input")
        patterns = _EXTRACTION_PATTERNS if direction == "input" else _LEAKAGE_PATTERNS

        for regex_str, description, level in patterns:
            regex = re.compile(regex_str)
            match = regex.search(text)
            if match:
                verdict = (
                    GuardrailVerdict.BLOCK
                    if level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL)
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
