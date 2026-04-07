"""Base class for all guardrail filters."""

from __future__ import annotations

from abc import ABC, abstractmethod

from proxy.models import SecurityFinding


class BaseGuardrail(ABC):
    """A composable guardrail that inspects a text payload and returns findings."""

    name: str = "base"
    description: str = ""

    @abstractmethod
    async def check(self, text: str, context: dict | None = None) -> list[SecurityFinding]:
        """Analyse *text* and return zero or more findings.

        Args:
            text: The input or output text to inspect.
            context: Optional extra context (e.g. system prompt, prior messages).
        """
        ...
