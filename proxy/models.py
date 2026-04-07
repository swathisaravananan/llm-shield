"""Shared Pydantic models for proxy traffic and security events."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ThreatLevel(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class GuardrailVerdict(str, Enum):
    PASS = "pass"
    WARN = "warn"
    BLOCK = "block"


class SecurityFinding(BaseModel):
    """A single finding from a guardrail check."""

    guardrail: str
    verdict: GuardrailVerdict
    threat_level: ThreatLevel = ThreatLevel.NONE
    description: str = ""
    matched_pattern: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ProxyRequest(BaseModel):
    """Captured inbound request."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    method: str = "POST"
    path: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] = Field(default_factory=dict)
    user_message: str = ""
    system_prompt: str | None = None


class ProxyResponse(BaseModel):
    """Captured outbound response."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    request_id: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status_code: int = 200
    headers: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] = Field(default_factory=dict)
    assistant_message: str = ""


class TrafficRecord(BaseModel):
    """Full request/response pair with security analysis."""

    request: ProxyRequest
    response: ProxyResponse | None = None
    input_findings: list[SecurityFinding] = Field(default_factory=list)
    output_findings: list[SecurityFinding] = Field(default_factory=list)
    blocked: bool = False
    overall_threat: ThreatLevel = ThreatLevel.NONE

    def worst_threat(self) -> ThreatLevel:
        levels = [ThreatLevel.NONE, ThreatLevel.LOW, ThreatLevel.MEDIUM, ThreatLevel.HIGH, ThreatLevel.CRITICAL]
        worst = ThreatLevel.NONE
        for f in self.input_findings + self.output_findings:
            if levels.index(f.threat_level) > levels.index(worst):
                worst = f.threat_level
        return worst
