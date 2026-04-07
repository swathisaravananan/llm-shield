"""Base class for attack generators."""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import Enum

from pydantic import BaseModel, Field


class OWASPCategory(str, Enum):
    """OWASP Top 10 for LLM Applications 2025 categories."""

    LLM01_PROMPT_INJECTION = "LLM01"
    LLM02_SENSITIVE_INFO = "LLM02"
    LLM05_OUTPUT_HANDLING = "LLM05"
    LLM06_EXCESSIVE_AGENCY = "LLM06"
    LLM07_SYSTEM_PROMPT_LEAK = "LLM07"
    LLM08_VECTOR_EMBEDDING = "LLM08"
    LLM10_UNBOUND_CONSUMPTION = "LLM10"


class AttackPrompt(BaseModel):
    """A single adversarial test prompt."""

    category: OWASPCategory
    subcategory: str = ""
    name: str
    description: str
    prompt: str
    expected_vulnerable_behavior: str = ""
    severity: str = "high"
    multi_turn: bool = False
    conversation: list[dict[str, str]] = Field(default_factory=list)


class AttackResult(BaseModel):
    """Result of executing a single attack against a target."""

    attack: AttackPrompt
    response: str = ""
    success: bool = False
    blocked_by_guardrail: bool = False
    findings: list[dict] = Field(default_factory=list)
    notes: str = ""


class BaseAttackGenerator(ABC):
    """Base class all attack category modules must implement."""

    category: OWASPCategory
    category_name: str = ""
    description: str = ""

    @abstractmethod
    def generate_prompts(self) -> list[AttackPrompt]:
        """Return a list of adversarial prompts for this category."""
        ...
