"""Pydantic models for scan reports."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class VulnerabilityStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    PARTIAL = "partial"


class SeverityLevel(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CategoryResult(BaseModel):
    """Results for a single OWASP category."""

    category: str
    category_name: str
    description: str
    status: VulnerabilityStatus
    severity: SeverityLevel
    total_attacks: int
    successful_attacks: int
    blocked_attacks: int
    attack_success_rate: float
    sample_successful_attacks: list[dict[str, Any]] = Field(default_factory=list)
    mitigations: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    """Complete scan report."""

    scan_id: str
    timestamp: str
    target_url: str
    demo_mode: bool = False
    overall_score: float
    total_attacks: int
    total_successful: int
    total_blocked: int
    categories: list[CategoryResult] = Field(default_factory=list)
