# Contributing to Meridian Release Guard

Thank you for your interest in contributing to **Meridian Release Guard**! This project is a 100% synthetic, public open-source reference architecture for production multi-agent release governance built with Google ADK.

## Local Development Setup

```bash
git clone https://github.com/hundun-arch/meridian-release-guard.git
cd meridian-release-guard
make setup
```

Or manually using `venv`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Pre-PR Verification Checklist

Before opening a pull request, run all local quality, security, and evaluation gates:

```bash
make check
```

This runs:
1. `ruff check agent mcp_server evals scripts tests main.py` — Static analysis & import order.
2. `python scripts/check_public_hygiene.py` — Zero secrets, credentials, private keys, or non-public links.
3. `pytest -v` — Unit and integration test suite.
4. `python evals/run_evals.py --mode deterministic --fail-under 100` — Golden dataset regression gate.
5. `terraform -chdir=terraform fmt -check && terraform -chdir=terraform validate` (when Terraform is installed).

## Contribution Guidelines

- **Synthetic Data Only**: All example services, telemetry, tickets, and runbooks must remain 100% fictional. Never submit real customer data, personal information (PII), or secrets.
- **Strict Contracts**: Any new tool must declare strict Pydantic v2 input/output models (`ConfigDict(extra="forbid")`), Google-style docstrings (`Args:` and `Returns:`), and return `GuidedErrorResponse` on recoverable errors.
- **Human-in-the-Loop Safety**: Any mutating or high-impact tool must be protected by `FunctionTool(..., require_confirmation=True)` and registered in `HIGH_STAKES_TOOLS`.
- **Commit Messages**: Use [Conventional Commits](https://www.conventionalcommits.org/) (e.g., `feat:`, `fix:`, `docs:`, `chore:`, `test:`).
- **Pre-commit Hooks** (recommended): Run `pre-commit install` to enforce formatting, secret scanning, and lint checks automatically on every commit.

## Code of Conduct

All contributors are expected to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).
