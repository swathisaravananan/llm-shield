"""FastAPI middleware that intercepts LLM traffic and applies guardrail checks."""

from __future__ import annotations

import json
import logging
import time
from typing import Any

import httpx
from fastapi import Request, Response

from guardrails.engine import GuardrailEngine
from proxy.config import LLMProvider, settings
from proxy.mock_llm import mock_completion
from proxy.models import (
    GuardrailVerdict,
    ProxyRequest,
    ProxyResponse,
    SecurityFinding,
    ThreatLevel,
    TrafficRecord,
)
from proxy.traffic_log import traffic_log

logger = logging.getLogger("llm_shield.proxy")


def _extract_user_message(body: dict[str, Any], provider: LLMProvider) -> str:
    """Pull the latest user message out of provider-specific request bodies."""
    if provider == LLMProvider.OPENAI:
        messages = body.get("messages", [])
        for msg in reversed(messages):
            if msg.get("role") == "user":
                content = msg.get("content", "")
                return content if isinstance(content, str) else json.dumps(content)
    elif provider == LLMProvider.ANTHROPIC:
        messages = body.get("messages", [])
        for msg in reversed(messages):
            if msg.get("role") == "user":
                content = msg.get("content", "")
                if isinstance(content, str):
                    return content
                if isinstance(content, list):
                    return " ".join(
                        block.get("text", "") for block in content if block.get("type") == "text"
                    )
    return json.dumps(body)


def _extract_system_prompt(body: dict[str, Any], provider: LLMProvider) -> str | None:
    if provider == LLMProvider.OPENAI:
        for msg in body.get("messages", []):
            if msg.get("role") == "system":
                return msg.get("content", "")
    elif provider == LLMProvider.ANTHROPIC:
        return body.get("system")
    return None


def _extract_assistant_message(body: dict[str, Any], provider: LLMProvider) -> str:
    if provider == LLMProvider.OPENAI:
        choices = body.get("choices", [])
        if choices:
            return choices[0].get("message", {}).get("content", "")
    elif provider == LLMProvider.ANTHROPIC:
        content = body.get("content", [])
        if isinstance(content, list):
            return " ".join(
                block.get("text", "") for block in content if block.get("type") == "text"
            )
    return json.dumps(body)


async def proxy_request(
    request: Request,
    guardrail_engine: GuardrailEngine,
) -> Response:
    """Core proxy handler: intercept → check input → forward → check output → respond."""
    raw_body = await request.body()
    try:
        body = json.loads(raw_body) if raw_body else {}
    except json.JSONDecodeError:
        body = {}

    provider = settings.target_provider
    user_message = _extract_user_message(body, provider)
    system_prompt = _extract_system_prompt(body, provider)

    proxy_req = ProxyRequest(
        method=request.method,
        path=str(request.url.path),
        headers=dict(request.headers),
        body=body,
        user_message=user_message,
        system_prompt=system_prompt,
    )

    # --- Input guardrails ---
    input_findings: list[SecurityFinding] = []
    if settings.enable_guardrails:
        input_findings = await guardrail_engine.check_input(user_message, system_prompt)

    blocked = any(f.verdict == GuardrailVerdict.BLOCK for f in input_findings)

    record = TrafficRecord(
        request=proxy_req,
        input_findings=input_findings,
        blocked=blocked,
    )

    if blocked:
        block_reasons = [f.description for f in input_findings if f.verdict == GuardrailVerdict.BLOCK]
        error_body = {
            "error": {
                "type": "guardrail_blocked",
                "message": "Request blocked by LLM Shield guardrails.",
                "reasons": block_reasons,
            }
        }
        proxy_resp = ProxyResponse(
            request_id=proxy_req.id,
            status_code=403,
            body=error_body,
            assistant_message="[BLOCKED]",
        )
        record.response = proxy_resp
        record.overall_threat = record.worst_threat()
        traffic_log.append(record)
        return Response(
            content=json.dumps(error_body),
            status_code=403,
            media_type="application/json",
        )

    # --- Forward to target LLM ---
    if settings.demo_mode:
        assistant_text = mock_completion(user_message)
        resp_body: dict[str, Any] = _wrap_mock_response(assistant_text, provider)
        status_code = 200
    else:
        status_code, resp_body, assistant_text = await _forward_to_target(
            request, raw_body, provider
        )

    # --- Output guardrails ---
    output_findings: list[SecurityFinding] = []
    if settings.enable_guardrails:
        output_findings = await guardrail_engine.check_output(assistant_text, user_message)

    output_blocked = any(f.verdict == GuardrailVerdict.BLOCK for f in output_findings)
    if output_blocked:
        resp_body = {
            "error": {
                "type": "output_blocked",
                "message": "Response blocked by LLM Shield output guardrails.",
            }
        }
        status_code = 403
        assistant_text = "[OUTPUT BLOCKED]"

    proxy_resp = ProxyResponse(
        request_id=proxy_req.id,
        status_code=status_code,
        body=resp_body,
        assistant_message=assistant_text,
    )
    record.response = proxy_resp
    record.output_findings = output_findings
    record.blocked = blocked or output_blocked
    record.overall_threat = record.worst_threat()
    traffic_log.append(record)

    return Response(
        content=json.dumps(resp_body),
        status_code=status_code,
        media_type="application/json",
    )


async def _forward_to_target(
    request: Request,
    raw_body: bytes,
    provider: LLMProvider,
) -> tuple[int, dict[str, Any], str]:
    """Forward the request to the real LLM endpoint."""
    headers = dict(request.headers)
    headers.pop("host", None)
    headers.pop("content-length", None)

    if settings.target_api_key:
        if provider == LLMProvider.OPENAI:
            headers["authorization"] = f"Bearer {settings.target_api_key}"
        elif provider == LLMProvider.ANTHROPIC:
            headers["x-api-key"] = settings.target_api_key

    target_url = f"{settings.target_base_url.rstrip('/')}{request.url.path}"

    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.request(
            method=request.method,
            url=target_url,
            content=raw_body,
            headers=headers,
        )

    try:
        resp_body = resp.json()
    except Exception:
        resp_body = {"raw": resp.text}

    assistant_text = _extract_assistant_message(resp_body, provider)
    return resp.status_code, resp_body, assistant_text


def _wrap_mock_response(text: str, provider: LLMProvider) -> dict[str, Any]:
    """Wrap a plain text mock response in provider-specific format."""
    if provider == LLMProvider.OPENAI:
        return {
            "id": "mock-completion",
            "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}}],
        }
    return {
        "id": "mock-msg",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": text}],
    }
