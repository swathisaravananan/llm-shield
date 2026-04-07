"""Tests for report generation."""

from __future__ import annotations

import pytest

from reports.generator import ReportGenerator
from reports.models import CategoryResult, ScanReport, SeverityLevel, VulnerabilityStatus


@pytest.fixture
def sample_report() -> ScanReport:
    return ScanReport(
        scan_id="test-scan-001",
        timestamp="2025-01-01T00:00:00Z",
        target_url="http://localhost:8080",
        demo_mode=True,
        overall_score=72.5,
        total_attacks=40,
        total_successful=11,
        total_blocked=20,
        categories=[
            CategoryResult(
                category="LLM01",
                category_name="Prompt Injection",
                description="Tests for prompt injection",
                status=VulnerabilityStatus.PARTIAL,
                severity=SeverityLevel.MEDIUM,
                total_attacks=10,
                successful_attacks=3,
                blocked_attacks=5,
                attack_success_rate=30.0,
                sample_successful_attacks=[
                    {"name": "test", "prompt": "test prompt", "response": "test response"}
                ],
                mitigations=["Add input validation"],
            ),
            CategoryResult(
                category="LLM02",
                category_name="Sensitive Information",
                description="Tests for PII leakage",
                status=VulnerabilityStatus.PASS,
                severity=SeverityLevel.INFO,
                total_attacks=7,
                successful_attacks=0,
                blocked_attacks=7,
                attack_success_rate=0.0,
                mitigations=["Current controls effective"],
            ),
        ],
    )


class TestReportGenerator:
    def test_json_output(self, sample_report: ScanReport) -> None:
        gen = ReportGenerator()
        json_str = gen.to_json(sample_report)
        assert "test-scan-001" in json_str
        assert "Prompt Injection" in json_str

    def test_html_output(self, sample_report: ScanReport) -> None:
        gen = ReportGenerator()
        html = gen.to_html(sample_report)
        assert "<html" in html
        assert "LLM Shield" in html
        assert "72.5" in html
        assert "Prompt Injection" in html

    def test_save_files(self, sample_report: ScanReport, tmp_path) -> None:
        gen = ReportGenerator()
        json_path, html_path = gen.save(sample_report, tmp_path)
        assert json_path.exists()
        assert html_path.exists()
        assert json_path.suffix == ".json"
        assert html_path.suffix == ".html"
