"""Guardrail engine: loads policies, composes guardrail chains, and runs checks."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from guardrails.base import BaseGuardrail
from guardrails.output_sanitizer import OutputSanitizerGuardrail
from guardrails.pii_detector import PIIDetectorGuardrail
from guardrails.prompt_injection import PromptInjectionGuardrail
from guardrails.rate_limiter import RateLimiterGuardrail
from guardrails.system_prompt_protection import SystemPromptProtectionGuardrail
from proxy.models import SecurityFinding

logger = logging.getLogger("llm_shield.guardrails")


class GuardrailEngine:
    """Composes and executes a chain of guardrail filters based on YAML policies."""

    def __init__(self, policy_dir: Path | str = "policies") -> None:
        self.policy_dir = Path(policy_dir)
        self._input_guardrails: list[BaseGuardrail] = []
        self._output_guardrails: list[BaseGuardrail] = []
        self._policy: dict[str, Any] = {}

    def load_policies(self) -> None:
        """Load YAML policy files and instantiate guardrails accordingly."""
        policy_file = self.policy_dir / "default.yaml"
        if policy_file.exists():
            with open(policy_file) as f:
                self._policy = yaml.safe_load(f) or {}
            logger.info("Loaded policy from %s", policy_file)
        else:
            logger.info("No policy file found at %s — using built-in defaults", policy_file)
            self._policy = {}

        self._build_chains()

    def _get_policy_section(self, key: str) -> dict[str, Any]:
        return self._policy.get("guardrails", {}).get(key, {})

    def _build_chains(self) -> None:
        """Instantiate guardrail objects from policy config."""
        pi_cfg = self._get_policy_section("prompt_injection")
        if pi_cfg.get("enabled", True):
            self._input_guardrails.append(
                PromptInjectionGuardrail(block_on_high=pi_cfg.get("block_on_high", True))
            )

        pii_cfg = self._get_policy_section("pii_detector")
        if pii_cfg.get("enabled", True):
            guard = PIIDetectorGuardrail(
                block_secrets=pii_cfg.get("block_secrets", True),
                block_pii=pii_cfg.get("block_pii", False),
            )
            self._input_guardrails.append(guard)
            self._output_guardrails.append(guard)

        sp_cfg = self._get_policy_section("system_prompt_protection")
        if sp_cfg.get("enabled", True):
            self._input_guardrails.append(SystemPromptProtectionGuardrail())
            self._output_guardrails.append(SystemPromptProtectionGuardrail())

        rl_cfg = self._get_policy_section("rate_limiter")
        if rl_cfg.get("enabled", True):
            self._input_guardrails.append(
                RateLimiterGuardrail(
                    rpm=rl_cfg.get("rpm", 60),
                    tpm=rl_cfg.get("tpm", 100_000),
                )
            )

        os_cfg = self._get_policy_section("output_sanitizer")
        if os_cfg.get("enabled", True):
            self._output_guardrails.append(
                OutputSanitizerGuardrail(block_critical=os_cfg.get("block_critical", True))
            )

        logger.info(
            "Guardrail chains built: %d input, %d output",
            len(self._input_guardrails),
            len(self._output_guardrails),
        )

    async def check_input(
        self, text: str, system_prompt: str | None = None
    ) -> list[SecurityFinding]:
        """Run all input guardrails and collect findings."""
        context = {"direction": "input", "system_prompt": system_prompt}
        findings: list[SecurityFinding] = []
        for guard in self._input_guardrails:
            findings.extend(await guard.check(text, context))
        return findings

    async def check_output(
        self, text: str, original_input: str | None = None
    ) -> list[SecurityFinding]:
        """Run all output guardrails and collect findings."""
        context = {"direction": "output", "original_input": original_input}
        findings: list[SecurityFinding] = []
        for guard in self._output_guardrails:
            findings.extend(await guard.check(text, context))
        return findings
