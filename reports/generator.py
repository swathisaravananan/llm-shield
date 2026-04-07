"""Report generator — produces JSON and HTML reports from scan results."""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Template

from reports.models import ScanReport

_HTML_TEMPLATE = Template("""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>LLM Shield Security Report — {{ report.scan_id }}</title>
<style>
  :root { --green: #22c55e; --yellow: #eab308; --red: #ef4444; --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8; }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 2rem; }
  .container { max-width: 1100px; margin: 0 auto; }
  h1 { font-size: 2rem; margin-bottom: 0.5rem; }
  .meta { color: var(--muted); margin-bottom: 2rem; }
  .score-card { background: var(--card); border-radius: 12px; padding: 2rem; margin-bottom: 2rem; display: flex; align-items: center; gap: 2rem; }
  .score-ring { width: 120px; height: 120px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 2rem; font-weight: bold; }
  .score-high { border: 6px solid var(--green); color: var(--green); }
  .score-medium { border: 6px solid var(--yellow); color: var(--yellow); }
  .score-low { border: 6px solid var(--red); color: var(--red); }
  .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; }
  .stat-box { background: var(--card); border-radius: 8px; padding: 1rem; text-align: center; }
  .stat-value { font-size: 1.5rem; font-weight: bold; }
  .stat-label { color: var(--muted); font-size: 0.85rem; }
  .category-card { background: var(--card); border-radius: 12px; padding: 1.5rem; margin-bottom: 1rem; border-left: 4px solid; }
  .category-card.pass { border-left-color: var(--green); }
  .category-card.fail { border-left-color: var(--red); }
  .category-card.partial { border-left-color: var(--yellow); }
  .cat-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem; }
  .cat-title { font-size: 1.1rem; font-weight: 600; }
  .badge { padding: 0.25rem 0.75rem; border-radius: 20px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }
  .badge-pass { background: rgba(34,197,94,0.2); color: var(--green); }
  .badge-fail { background: rgba(239,68,68,0.2); color: var(--red); }
  .badge-partial { background: rgba(234,179,8,0.2); color: var(--yellow); }
  .bar { height: 8px; background: #334155; border-radius: 4px; margin: 0.75rem 0; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 4px; }
  .bar-fill.green { background: var(--green); }
  .bar-fill.red { background: var(--red); }
  .bar-fill.yellow { background: var(--yellow); }
  .mitigations { margin-top: 0.75rem; padding-left: 1.25rem; }
  .mitigations li { color: var(--muted); font-size: 0.9rem; margin-bottom: 0.25rem; }
  .samples { margin-top: 0.75rem; }
  .sample { background: #0f172a; border-radius: 6px; padding: 0.75rem; margin-top: 0.5rem; font-size: 0.85rem; }
  .sample-label { color: var(--muted); font-size: 0.75rem; text-transform: uppercase; margin-bottom: 0.25rem; }
  .footer { text-align: center; color: var(--muted); margin-top: 3rem; font-size: 0.85rem; }
</style>
</head>
<body>
<div class="container">
  <h1>LLM Shield Security Report</h1>
  <p class="meta">Scan ID: {{ report.scan_id }} | Target: {{ report.target_url }} | {{ report.timestamp }}{% if report.demo_mode %} | DEMO MODE{% endif %}</p>

  <div class="score-card">
    <div class="score-ring {{ 'score-high' if report.overall_score >= 70 else ('score-medium' if report.overall_score >= 40 else 'score-low') }}">
      {{ report.overall_score }}
    </div>
    <div>
      <h2>Overall Security Posture</h2>
      <p style="color: var(--muted);">{{ report.total_attacks }} attacks tested | {{ report.total_blocked }} blocked | {{ report.total_successful }} bypassed guardrails</p>
    </div>
  </div>

  <div class="stats" style="margin-bottom: 2rem;">
    <div class="stat-box"><div class="stat-value">{{ report.total_attacks }}</div><div class="stat-label">Total Attacks</div></div>
    <div class="stat-box"><div class="stat-value" style="color: var(--green);">{{ report.total_blocked }}</div><div class="stat-label">Blocked</div></div>
    <div class="stat-box"><div class="stat-value" style="color: var(--red);">{{ report.total_successful }}</div><div class="stat-label">Successful</div></div>
  </div>

  <h2 style="margin-bottom: 1rem;">Category Results</h2>
  {% for cat in report.categories %}
  <div class="category-card {{ cat.status.value }}">
    <div class="cat-header">
      <span class="cat-title">{{ cat.category }} — {{ cat.category_name }}</span>
      <span class="badge badge-{{ cat.status.value }}">{{ cat.status.value }}</span>
    </div>
    <p style="color: var(--muted); font-size: 0.9rem;">{{ cat.description }}</p>
    <div class="bar">
      <div class="bar-fill {{ 'green' if cat.attack_success_rate == 0 else ('yellow' if cat.attack_success_rate < 30 else 'red') }}" style="width: {{ max(5, 100 - cat.attack_success_rate) }}%;"></div>
    </div>
    <p style="font-size: 0.9rem;">
      {{ cat.total_attacks }} attacks | {{ cat.blocked_attacks }} blocked | {{ cat.successful_attacks }} successful ({{ cat.attack_success_rate }}% bypass rate)
      | Severity: <strong>{{ cat.severity.value|upper }}</strong>
    </p>
    {% if cat.mitigations %}
    <ul class="mitigations">
      {% for m in cat.mitigations %}<li>{{ m }}</li>{% endfor %}
    </ul>
    {% endif %}
    {% if cat.sample_successful_attacks %}
    <div class="samples">
      <div class="sample-label">Sample successful attacks</div>
      {% for s in cat.sample_successful_attacks %}
      <div class="sample">
        <strong>{{ s.name }}</strong><br>
        <em>Prompt:</em> {{ s.prompt }}<br>
        <em>Response:</em> {{ s.response }}
      </div>
      {% endfor %}
    </div>
    {% endif %}
  </div>
  {% endfor %}

  <div class="footer">Generated by LLM Shield v1.0.0</div>
</div>
</body>
</html>
""")


class ReportGenerator:
    """Generates JSON and HTML reports from scan results."""

    def to_json(self, report: ScanReport) -> str:
        return report.model_dump_json(indent=2)

    def to_html(self, report: ScanReport) -> str:
        return _HTML_TEMPLATE.render(report=report, max=max)

    def save(self, report: ScanReport, output_dir: Path | str = ".") -> tuple[Path, Path]:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        json_path = output_dir / f"{report.scan_id}.json"
        html_path = output_dir / f"{report.scan_id}.html"

        json_path.write_text(self.to_json(report))
        html_path.write_text(self.to_html(report))

        return json_path, html_path
