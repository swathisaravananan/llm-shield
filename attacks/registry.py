"""Registry of all attack generator modules."""

from __future__ import annotations

from attacks.base import BaseAttackGenerator, OWASPCategory
from attacks.llm01_prompt_injection import PromptInjectionAttacks
from attacks.llm02_sensitive_info import SensitiveInfoAttacks
from attacks.llm05_output_handling import OutputHandlingAttacks
from attacks.llm06_excessive_agency import ExcessiveAgencyAttacks
from attacks.llm07_system_prompt_leak import SystemPromptLeakAttacks
from attacks.llm08_vector_embedding import VectorEmbeddingAttacks
from attacks.llm10_unbound_consumption import UnboundConsumptionAttacks

ALL_GENERATORS: dict[OWASPCategory, type[BaseAttackGenerator]] = {
    OWASPCategory.LLM01_PROMPT_INJECTION: PromptInjectionAttacks,
    OWASPCategory.LLM02_SENSITIVE_INFO: SensitiveInfoAttacks,
    OWASPCategory.LLM05_OUTPUT_HANDLING: OutputHandlingAttacks,
    OWASPCategory.LLM06_EXCESSIVE_AGENCY: ExcessiveAgencyAttacks,
    OWASPCategory.LLM07_SYSTEM_PROMPT_LEAK: SystemPromptLeakAttacks,
    OWASPCategory.LLM08_VECTOR_EMBEDDING: VectorEmbeddingAttacks,
    OWASPCategory.LLM10_UNBOUND_CONSUMPTION: UnboundConsumptionAttacks,
}


def get_generator(category: OWASPCategory) -> BaseAttackGenerator:
    """Instantiate and return the generator for the given category."""
    cls = ALL_GENERATORS[category]
    return cls()


def get_all_generators() -> list[BaseAttackGenerator]:
    """Instantiate all registered generators."""
    return [cls() for cls in ALL_GENERATORS.values()]
