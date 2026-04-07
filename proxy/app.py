"""FastAPI application — the LLM Shield reverse proxy and API server."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from guardrails.engine import GuardrailEngine
from proxy.config import settings
from proxy.middleware import proxy_request
from proxy.models import ThreatLevel
from proxy.traffic_log import traffic_log

logger = logging.getLogger("llm_shield")

_guardrail_engine: GuardrailEngine | None = None


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    global _guardrail_engine
    # Re-read settings from env (env vars may have been set after initial module import)
    from proxy.config import Settings
    import proxy.config as _cfg
    _cfg.settings = Settings()

    logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))
    logger.info("LLM Shield starting — demo_mode=%s guardrails=%s", settings.demo_mode, settings.enable_guardrails)
    _guardrail_engine = GuardrailEngine(policy_dir=settings.policy_dir)
    _guardrail_engine.load_policies()
    yield
    logger.info("LLM Shield shutting down")


app = FastAPI(
    title="LLM Shield",
    description="AI Firewall Security Testing Framework",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------- Health & dashboard API ----------

@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "demo_mode": settings.demo_mode}


@app.get("/api/traffic")
async def get_traffic(limit: int = 50) -> list[dict]:
    """Return recent traffic records for the dashboard."""
    records = traffic_log.recent(limit)
    return [r.model_dump(mode="json") for r in records]


@app.get("/api/stats")
async def get_stats() -> dict:
    """Aggregate stats for the dashboard."""
    records = traffic_log.all()
    total = len(records)
    blocked = sum(1 for r in records if r.blocked)
    threat_counts = {level.value: 0 for level in ThreatLevel}
    for r in records:
        threat_counts[r.overall_threat.value] += 1
    return {
        "total_requests": total,
        "blocked_requests": blocked,
        "threat_breakdown": threat_counts,
    }


# ---------- Proxy catch-all ----------

@app.api_route("/v1/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def proxy_v1(request: Request, path: str) -> Response:
    """Proxy all /v1/* traffic (OpenAI-compatible and Anthropic endpoints)."""
    assert _guardrail_engine is not None
    return await proxy_request(request, _guardrail_engine)


# ---------- Scan trigger endpoint ----------

@app.post("/api/scan")
async def trigger_scan(request: Request) -> JSONResponse:
    """Trigger a red-team scan (called from dashboard or CLI)."""
    from scanner.orchestrator import ScanOrchestrator

    body = await request.json()
    target_url = body.get("target_url", f"http://localhost:{settings.proxy_port}")
    categories = body.get("categories")
    demo = body.get("demo_mode", settings.demo_mode)

    orchestrator = ScanOrchestrator(
        target_url=target_url,
        demo_mode=demo,
    )
    report = await orchestrator.run(categories=categories)
    return JSONResponse(content=report.model_dump(mode="json"))


# ---------- Serve React dashboard or fallback landing page ----------

_dashboard_build = Path(__file__).resolve().parent.parent / "dashboard" / "build"
if _dashboard_build.exists():
    app.mount("/", StaticFiles(directory=str(_dashboard_build), html=True), name="dashboard")
else:
    from fastapi.responses import HTMLResponse

    @app.get("/", response_class=HTMLResponse)
    async def landing_page() -> str:
        return """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>LLM Shield</title>
<style>
  body{font-family:system-ui;background:#0f172a;color:#e2e8f0;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
  .c{text-align:center;max-width:600px}
  h1{font-size:2.5rem;margin-bottom:.5rem}
  p{color:#94a3b8}
  a{color:#818cf8;text-decoration:none}
  code{background:#1e293b;padding:2px 8px;border-radius:4px;font-size:.9rem}
  .endpoints{text-align:left;background:#1e293b;padding:1.5rem;border-radius:12px;margin-top:2rem}
  .endpoints li{margin:.5rem 0}
</style></head><body><div class="c">
  <h1>LLM Shield</h1>
  <p>AI Firewall Security Testing Framework</p>
  <div class="endpoints">
    <h3>API Endpoints</h3>
    <ul>
      <li><a href="/health">/health</a> — Health check</li>
      <li><a href="/api/stats">/api/stats</a> — Traffic statistics</li>
      <li><a href="/api/traffic">/api/traffic</a> — Recent traffic log</li>
      <li><code>POST /api/scan</code> — Trigger red-team scan</li>
      <li><code>POST /v1/*</code> — LLM proxy endpoint</li>
    </ul>
    <h3>Dashboard</h3>
    <p>Build the React dashboard: <code>cd dashboard && npm install && npm run build</code></p>
  </div>
</div></body></html>"""
