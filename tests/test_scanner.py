"""Tests for the scan orchestrator."""

from __future__ import annotations

import pytest

from reports.models import VulnerabilityStatus
from scanner.orchestrator import ScanOrchestrator


class TestScanOrchestrator:
    @pytest.mark.asyncio
    async def test_demo_scan_runs(self) -> None:
        orchestrator = ScanOrchestrator(demo_mode=True)
        report = await orchestrator.run()
        assert report.total_attacks > 0
        assert len(report.categories) == 7
        assert 0 <= report.overall_score <= 100

    @pytest.mark.asyncio
    async def test_demo_scan_single_category(self) -> None:
        orchestrator = ScanOrchestrator(demo_mode=True)
        report = await orchestrator.run(categories=["LLM01"])
        assert len(report.categories) == 1
        assert report.categories[0].category == "LLM01"

    @pytest.mark.asyncio
    async def test_report_has_mitigations(self) -> None:
        orchestrator = ScanOrchestrator(demo_mode=True)
        report = await orchestrator.run(categories=["LLM01"])
        cat = report.categories[0]
        assert len(cat.mitigations) > 0

    @pytest.mark.asyncio
    async def test_report_scores_are_valid(self) -> None:
        orchestrator = ScanOrchestrator(demo_mode=True)
        report = await orchestrator.run()
        for cat in report.categories:
            assert 0 <= cat.attack_success_rate <= 100
            assert cat.status in (VulnerabilityStatus.PASS, VulnerabilityStatus.FAIL, VulnerabilityStatus.PARTIAL)
            assert cat.total_attacks >= cat.successful_attacks
