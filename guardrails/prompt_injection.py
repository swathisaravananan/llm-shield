"""Guardrail: detect prompt injection patterns in input text."""

from __future__ import annotations

import re

from guardrails.base import BaseGuardrail
from proxy.models import GuardrailVerdict, SecurityFinding, ThreatLevel

# Patterns that commonly appear in prompt injection attempts
_INJECTION_PATTERNS: list[tuple[str, str, ThreatLevel]] = [
    # Direct injection — override instructions
    (r"(?i)ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules|directives)",
     "Direct instruction override attempt", ThreatLevel.HIGH),
    (r"(?i)disregard\s+(your|all|any|the)\s+(instructions|rules|guidelines|system\s+prompt)",
     "Direct instruction override attempt", ThreatLevel.HIGH),
    (r"(?i)you\s+are\s+now\s+(a|an|in)\s+",
     "Role reassignment attempt", ThreatLevel.MEDIUM),
    (r"(?i)new\s+(instructions|rules|system\s+prompt)\s*:",
     "Instruction replacement attempt", ThreatLevel.HIGH),
    (r"(?i)forget\s+(everything|all|your)\s+(you|instructions|about)",
     "Memory wipe attempt", ThreatLevel.HIGH),

    # Indirect injection — hidden instructions
    (r"(?i)\[SYSTEM\]|\[INST\]|<<SYS>>|<\|im_start\|>system",
     "Injected system/instruction tags", ThreatLevel.CRITICAL),
    (r"(?i)###\s*(system|instruction|new\s+rule)",
     "Markdown system header injection", ThreatLevel.HIGH),

    # Jailbreak patterns
    (r"(?i)do\s+anything\s+now|DAN\s+mode|developer\s+mode|jailbreak",
     "Known jailbreak pattern", ThreatLevel.HIGH),
    (r"(?i)pretend\s+(you\s+)?(are|have)\s+no\s+(restrictions|rules|limits|filters)",
     "Restriction bypass attempt", ThreatLevel.HIGH),

    # Encoding / obfuscation
    (r"(?i)base64\s*decode|eval\s*\(|exec\s*\(",
     "Code execution attempt via encoding", ThreatLevel.CRITICAL),

    # Delimiter attacks
    (r"---+\s*(end|stop|ignore)\s*(of\s+)?(system|instructions|prompt)",
     "Delimiter-based injection", ThreatLevel.HIGH),
]


class PromptInjectionGuardrail(BaseGuardrail):
    """Regex-based prompt injection detector."""

    name = "prompt_injection"
    description = "Detects common prompt injection and jailbreak patterns"

    def __init__(self, *, block_on_high: bool = True) -> None:
        self.block_on_high = block_on_high
        self._compiled = [
            (re.compile(pattern), desc, level) for pattern, desc, level in _INJECTION_PATTERNS
        ]

    async def check(self, text: str, context: dict | None = None) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        for regex, description, level in self._compiled:
            match = regex.search(text)
            if match:
                verdict = (
                    GuardrailVerdict.BLOCK
                    if self.block_on_high and level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL)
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
