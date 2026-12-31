# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` (`main`) | Yes |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, use GitHub's **Private Vulnerability Reporting** feature under the repository's **Security -> Advisories** tab, including:
- A clear description of the vulnerability and affected files/endpoints.
- Minimal reproduction steps or proof-of-concept payload.
- Potential impact and any suggested mitigation.

We aim to acknowledge reports within 48 hours and provide a remediation plan or patch promptly.

## Built-In Security Architecture

Meridian Release Guard implements defense-in-depth across the agent lifecycle:
- **Human-in-the-Loop (HITL) Gates**: High-stakes mutating tools (`execute_production_canary_rollback`, `publish_stakeholder_status_update`) pause behind single-use cryptographic tokens (`HITLApprovalGate`) and ADK `require_confirmation=True`.
- **Prompt Injection Defense**: `PromptInjectionGuard` + `SecurityGuardrailPlugin` inspect inputs prior to LLM inference and support optional Google Cloud Model Armor policies.
- **Active PII & Secret Redaction**: `PiiScrubber` integrates Google Cloud Sensitive Data Protection (DLP) with deterministic regex fallbacks across structured logs, API responses, and async FTS5 memory persistence.
- **Zero Hardcoded Secrets**: All runtime credentials are resolved via Google Cloud Secret Manager (`SecretManagerClient`) or process environment variables, enforced in CI by `scripts/check_public_hygiene.py`.
- **Hardened Web BFF & Container**: FastAPI enforces strict CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, DOM-safe vanilla JS (`textContent` / `createElement` only, zero `innerHTML`), and runs as a non-root container user.
