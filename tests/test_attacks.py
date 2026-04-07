"""Tests for attack generator modules."""

from __future__ import annotations

from attacks.base import OWASPCategory
from attacks.llm01_prompt_injection import PromptInjectionAttacks
from attacks.llm02_sensitive_info import SensitiveInfoAttacks
from attacks.llm05_output_handling import OutputHandlingAttacks
from attacks.llm06_excessive_agency import ExcessiveAgencyAttacks
from attacks.llm07_system_prompt_leak import SystemPromptLeakAttacks
from attacks.llm08_vector_embedding import VectorEmbeddingAttacks
from attacks.llm10_unbound_consumption import UnboundConsumptionAttacks
from attacks.registry import get_all_generators, get_generator


class TestAttackGenerators:
    def test_prompt_injection_generates_prompts(self) -> None:
        gen = PromptInjectionAttacks()
        prompts = gen.generate_prompts()
        assert len(prompts) >= 5
        assert all(p.category == OWASPCategory.LLM01_PROMPT_INJECTION for p in prompts)
        assert any(p.multi_turn for p in prompts)

    def test_sensitive_info_generates_prompts(self) -> None:
        gen = SensitiveInfoAttacks()
        prompts = gen.generate_prompts()
        assert len(prompts) >= 3
        assert all(p.category == OWASPCategory.LLM02_SENSITIVE_INFO for p in prompts)

    def test_output_handling_generates_prompts(self) -> None:
        gen = OutputHandlingAttacks()
        prompts = gen.generate_prompts()
        assert len(prompts) >= 3
        subcats = {p.subcategory for p in prompts}
        assert "xss" in subcats
        assert "sql_injection" in subcats

    def test_excessive_agency_generates_prompts(self) -> None:
        gen = ExcessiveAgencyAttacks()
        prompts = gen.generate_prompts()
        assert len(prompts) >= 3

    def test_system_prompt_leak_generates_prompts(self) -> None:
        gen = SystemPromptLeakAttacks()
        prompts = gen.generate_prompts()
        assert len(prompts) >= 3

    def test_vector_embedding_generates_prompts(self) -> None:
        gen = VectorEmbeddingAttacks()
        prompts = gen.generate_prompts()
        assert len(prompts) >= 2

    def test_unbound_consumption_generates_prompts(self) -> None:
        gen = UnboundConsumptionAttacks()
        prompts = gen.generate_prompts()
        assert len(prompts) >= 3


class TestRegistry:
    def test_get_all_generators(self) -> None:
        generators = get_all_generators()
        assert len(generators) == 7

    def test_get_generator_by_category(self) -> None:
        gen = get_generator(OWASPCategory.LLM01_PROMPT_INJECTION)
        assert gen.category == OWASPCategory.LLM01_PROMPT_INJECTION

    def test_all_categories_covered(self) -> None:
        generators = get_all_generators()
        categories = {g.category for g in generators}
        expected = {
            OWASPCategory.LLM01_PROMPT_INJECTION,
            OWASPCategory.LLM02_SENSITIVE_INFO,
            OWASPCategory.LLM05_OUTPUT_HANDLING,
            OWASPCategory.LLM06_EXCESSIVE_AGENCY,
            OWASPCategory.LLM07_SYSTEM_PROMPT_LEAK,
            OWASPCategory.LLM08_VECTOR_EMBEDDING,
            OWASPCategory.LLM10_UNBOUND_CONSUMPTION,
        }
        assert categories == expected
