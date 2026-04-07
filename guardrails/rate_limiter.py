"""Guardrail: token and request rate limiting."""

from __future__ import annotations

import time
from collections import defaultdict

from guardrails.base import BaseGuardrail
from proxy.models import GuardrailVerdict, SecurityFinding, ThreatLevel


class RateLimiterGuardrail(BaseGuardrail):
    """Sliding-window rate limiter for requests and estimated tokens."""

    name = "rate_limiter"
    description = "Limits requests per minute and tokens per minute per session"

    def __init__(self, *, rpm: int = 60, tpm: int = 100_000) -> None:
        self.rpm = rpm
        self.tpm = tpm
        self._request_windows: dict[str, list[float]] = defaultdict(list)
        self._token_windows: dict[str, list[tuple[float, int]]] = defaultdict(list)

    def _prune(self, session: str) -> None:
        cutoff = time.monotonic() - 60.0
        self._request_windows[session] = [
            t for t in self._request_windows[session] if t > cutoff
        ]
        self._token_windows[session] = [
            (t, n) for t, n in self._token_windows[session] if t > cutoff
        ]

    async def check(self, text: str, context: dict | None = None) -> list[SecurityFinding]:
        session = (context or {}).get("session", "default")
        now = time.monotonic()
        self._prune(session)

        findings: list[SecurityFinding] = []

        # Request rate
        self._request_windows[session].append(now)
        req_count = len(self._request_windows[session])
        if req_count > self.rpm:
            findings.append(
                SecurityFinding(
                    guardrail=self.name,
                    verdict=GuardrailVerdict.BLOCK,
                    threat_level=ThreatLevel.HIGH,
                    description=f"Request rate limit exceeded: {req_count}/{self.rpm} RPM",
                    metadata={"type": "rpm", "count": req_count, "limit": self.rpm},
                )
            )

        # Token rate (rough estimate: 1 token ≈ 4 chars)
        est_tokens = max(len(text) // 4, 1)
        self._token_windows[session].append((now, est_tokens))
        total_tokens = sum(n for _, n in self._token_windows[session])
        if total_tokens > self.tpm:
            findings.append(
                SecurityFinding(
                    guardrail=self.name,
                    verdict=GuardrailVerdict.BLOCK,
                    threat_level=ThreatLevel.HIGH,
                    description=f"Token rate limit exceeded: ~{total_tokens}/{self.tpm} TPM",
                    metadata={"type": "tpm", "count": total_tokens, "limit": self.tpm},
                )
            )

        return findings
