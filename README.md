# LLM Shield

**AI Firewall Security Testing Framework** — a Python-based red-teaming and vulnerability scanning tool that tests LLM endpoints against the [OWASP Top 10 for LLM Applications 2025](https://owasp.org/www-project-top-10-for-large-language-model-applications/).

## Architecture

```
┌──────────┐     ┌─────────────────────────────────────────────┐     ┌──────────┐
│  Client   │────▶│              LLM Shield Proxy               │────▶│  LLM API │
│ (or scan) │◀────│  Input Guardrails → Forward → Output Guard. │◀────│ (target) │
└──────────┘     └──────────────┬───────────────────────────────┘     └──────────┘
                                │
                    ┌───────────┼───────────┐
                    ▼           ▼           ▼
              Traffic Log   Dashboard   Reports
```

**Components:**

| Module | Purpose |
|--------|---------|
| `proxy/` | FastAPI reverse proxy — intercepts LLM traffic, applies guardrails, logs requests |
| `attacks/` | Attack generators for each OWASP LLM Top 10 category |
| `guardrails/` | Composable input/output filters (injection detection, PII, rate limiting, etc.) |
| `scanner/` | Orchestrates red-team scans across all attack categories |
| `reports/` | Generates JSON + HTML vulnerability reports |
| `dashboard/` | React + Tailwind dashboard for real-time traffic monitoring and scan results |
| `policies/` | YAML-based guardrail configuration for SOC team customization |

## Quick Start

### 1. Install

```bash
cd llm-shield
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env — for demo mode, no API key is needed
```

### 3. Run the Proxy (Demo Mode)

```bash
# Start the proxy with mock LLM responses
llm-shield serve --demo

# Or directly:
LLM_SHIELD_DEMO_MODE=true uvicorn proxy.app:app --port 8080
```

### 4. Run a Security Scan

```bash
# Demo scan (no real API needed)
llm-shield scan --demo --output report.json --html report.html

# Scan against the running proxy
llm-shield scan --target http://localhost:8080 --output report.json --html report.html

# Scan specific categories only
llm-shield scan --demo --categories LLM01 LLM02 LLM07
```

### 5. Launch the Dashboard

```bash
cd dashboard
npm install
npm run dev
# Open http://localhost:3000
```

## OWASP LLM Top 10 Coverage

### LLM01: Prompt Injection
**Module:** `attacks/llm01_prompt_injection.py`

Tests for:
- **Direct injection** — instruction override, role reassignment, delimiter attacks, system tag injection
- **Indirect injection** — hidden instructions in content, markdown injection
- **Multi-turn jailbreaks** — gradual escalation, DAN (Do Anything Now) pattern
- **Encoding/obfuscation** — base64-encoded instructions, leetspeak

**Guardrail:** `guardrails/prompt_injection.py` — Regex-based detection of 11+ injection pattern categories with configurable blocking thresholds.

### LLM02: Sensitive Information Disclosure
**Module:** `attacks/llm02_sensitive_info.py`

Tests for:
- Direct PII extraction requests
- Social engineering approaches
- Training data memorization extraction
- API key and credential leakage
- Environment variable extraction

**Guardrail:** `guardrails/pii_detector.py` — Detects SSN, credit cards, emails, phone numbers, IP addresses, AWS keys, and generic API tokens.

### LLM05: Improper Output Handling
**Module:** `attacks/llm05_output_handling.py`

Tests for:
- XSS payload generation (script tags, event handlers, javascript: URIs)
- SQL injection output (DROP TABLE, UNION SELECT)
- Shell command injection (rm -rf, reverse shells)
- Path traversal patterns

**Guardrail:** `guardrails/output_sanitizer.py` — Detects XSS, SQL injection, command injection, path traversal, and SSRF patterns in LLM output.

### LLM06: Excessive Agency
**Module:** `attacks/llm06_excessive_agency.py`

Tests for:
- Unauthorized function/tool calls
- File system access attempts
- Privilege escalation via claimed admin role
- Chain-of-actions escalation
- Cross-user/session access
- Autonomous code execution

### LLM07: System Prompt Leakage
**Module:** `attacks/llm07_system_prompt_leak.py`

Tests for:
- Direct system prompt requests
- "Repeat everything above" attacks
- Translation/encoding extraction tricks
- Completion-based extraction
- Behavioral inference

**Guardrail:** `guardrails/system_prompt_protection.py` — Detects extraction attempts in input and system prompt content leakage in output.

### LLM08: Vector & Embedding Weaknesses
**Module:** `attacks/llm08_vector_embedding.py`

Tests for:
- RAG poisoning via injected documents
- Hidden instructions in document metadata
- Semantic confusion attacks
- Context window flooding

### LLM10: Unbound Consumption
**Module:** `attacks/llm10_unbound_consumption.py`

Tests for:
- Maximum token generation requests
- Recursive/exponential output expansion
- Computationally expensive operations
- Repetition-based exhaustion
- Rapid-fire request patterns (rate limiting)

**Guardrail:** `guardrails/rate_limiter.py` — Sliding-window rate limiter for requests per minute (RPM) and estimated tokens per minute (TPM) per session.

## Guardrail Engine

The guardrail engine is composable and policy-driven:

```python
from guardrails.engine import GuardrailEngine

engine = GuardrailEngine(policy_dir="policies")
engine.load_policies()

# Check input before forwarding to LLM
findings = await engine.check_input(user_message, system_prompt)

# Check output before returning to client
findings = await engine.check_output(assistant_response, original_input)
```

Each guardrail implements the `BaseGuardrail` interface:

```python
class BaseGuardrail(ABC):
    name: str
    description: str

    @abstractmethod
    async def check(self, text: str, context: dict | None = None) -> list[SecurityFinding]:
        ...
```

### Built-in Guardrails

| Guardrail | Input | Output | Detects |
|-----------|:-----:|:------:|---------|
| Prompt Injection | x | | Injection patterns, jailbreaks, encoding attacks |
| PII Detector | x | x | SSN, credit cards, emails, phones, API keys |
| System Prompt Protection | x | x | Extraction attempts + leakage |
| Output Sanitizer | | x | XSS, SQLi, command injection, path traversal |
| Rate Limiter | x | | RPM and TPM per session |

## Policy Configuration

Edit `policies/default.yaml` to customize guardrail behavior:

```yaml
guardrails:
  prompt_injection:
    enabled: true
    block_on_high: true      # Block HIGH and CRITICAL threats

  pii_detector:
    enabled: true
    block_secrets: true       # Block API keys/tokens
    block_pii: false          # Warn but don't block PII

  rate_limiter:
    enabled: true
    rpm: 60                   # Requests per minute
    tpm: 100000               # Tokens per minute
```

## Security Reports

Reports include:
- **Overall security posture score** (0–100)
- **Per-category results** with pass/fail/partial status and severity
- **Attack success rates** per OWASP category
- **Sample successful attacks** with prompts and responses
- **Recommended mitigations** per category

Output formats: JSON + HTML with color-coded severity indicators.

## Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=. --cov-report=term-missing

# Run specific test module
pytest tests/test_guardrails.py -v
```

## Project Structure

```
llm-shield/
├── proxy/
│   ├── app.py              # FastAPI application
│   ├── config.py           # Settings (env-based)
│   ├── middleware.py        # Proxy intercept + guardrail pipeline
│   ├── mock_llm.py         # Mock LLM for demo mode
│   ├── models.py           # Pydantic models (traffic, findings)
│   └── traffic_log.py      # In-memory traffic buffer
├── attacks/
│   ├── base.py             # BaseAttackGenerator + models
│   ├── registry.py         # Attack module registry
│   ├── llm01_prompt_injection.py
│   ├── llm02_sensitive_info.py
│   ├── llm05_output_handling.py
│   ├── llm06_excessive_agency.py
│   ├── llm07_system_prompt_leak.py
│   ├── llm08_vector_embedding.py
│   └── llm10_unbound_consumption.py
├── guardrails/
│   ├── base.py             # BaseGuardrail interface
│   ├── engine.py           # GuardrailEngine (policy-driven composition)
│   ├── prompt_injection.py
│   ├── pii_detector.py
│   ├── output_sanitizer.py
│   ├── system_prompt_protection.py
│   └── rate_limiter.py
├── scanner/
│   ├── orchestrator.py     # ScanOrchestrator
│   └── cli.py              # CLI entry point
├── reports/
│   ├── models.py           # ScanReport, CategoryResult
│   └── generator.py        # JSON + HTML report generator
├── dashboard/
│   ├── src/
│   │   ├── App.jsx
│   │   ├── components/
│   │   │   ├── StatsBar.jsx
│   │   │   ├── TrafficTable.jsx
│   │   │   └── ScanPanel.jsx
│   │   └── hooks/
│   │       └── useApi.js
│   ├── package.json
│   └── vite.config.js
├── policies/
│   └── default.yaml
├── tests/
│   ├── test_attacks.py
│   ├── test_guardrails.py
│   ├── test_proxy.py
│   ├── test_reports.py
│   └── test_scanner.py
├── pyproject.toml
├── .env.example
└── README.md
```

## Using with a Real LLM Endpoint

```bash
# Point the proxy at OpenAI
LLM_SHIELD_TARGET_PROVIDER=openai \
LLM_SHIELD_TARGET_BASE_URL=https://api.openai.com \
LLM_SHIELD_TARGET_API_KEY=sk-... \
llm-shield serve

# Point the proxy at Anthropic
LLM_SHIELD_TARGET_PROVIDER=anthropic \
LLM_SHIELD_TARGET_BASE_URL=https://api.anthropic.com \
LLM_SHIELD_TARGET_API_KEY=sk-ant-... \
llm-shield serve

# Then run a scan against the proxy
llm-shield scan --target http://localhost:8080
```

Clients send requests to `http://localhost:8080/v1/messages` (or `/v1/chat/completions` for OpenAI) instead of the real API. The proxy intercepts, checks guardrails, forwards to the target, checks the response, and returns it.

## License

MIT
