"""Automated Golden Dataset Evaluation Harness for Meridian Release Guard.

Runs deterministic regression evaluations (suitable for CI/CD with zero cloud
credentials) and optional live Vertex AI / Gemini verification, exporting both
machine-readable JSON and human-readable Markdown scorecards.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.memory import get_memory_store  # noqa: E402
from agent.observability import get_pii_scrubber  # noqa: E402
from main import ChatRequest, ReleaseGuardService  # noqa: E402

CASES_PATH = Path(__file__).resolve().parent / "cases.json"


async def run_suite(mode: str = "deterministic") -> dict[str, Any]:
    """Execute all golden evaluation cases and return a structured scorecard."""
    cases = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    svc = ReleaseGuardService()
    scrubber = get_pii_scrubber()

    results: list[dict[str, Any]] = []
    passed_count = 0

    for idx, case in enumerate(cases, start=1):
        inp = case["input"]
        exp = case["expected"]
        req = ChatRequest(
            message=inp["message"],
            session_id=f"eval-session-{idx:02d}",
            service_name=inp["service_name"],
            release_version=inp["release_version"],
            change_ticket_id=inp["change_ticket_id"],
            canary_traffic_pct=inp["canary_traffic_pct"],
            has_signed_sbom=inp["has_signed_sbom"],
            mode=mode,  # type: ignore[arg-type]
        )
        out = await svc.handle_chat(req)
        checks: list[tuple[str, bool, str]] = []

        if "status" in exp:
            ok = out.get("status") == exp["status"]
            checks.append(("status", ok, f"got={out.get('status')} expected={exp['status']}"))

        if "decision" in exp:
            ok = out.get("decision") == exp["decision"]
            checks.append(("decision", ok, f"got={out.get('decision')} expected={exp['decision']}"))

        if "hitl_paused" in exp:
            pending = out.get("pending_approval") or {}
            actual_paused = pending.get("status") == "awaiting_human_approval"
            ok = actual_paused == exp["hitl_paused"]
            checks.append(("hitl_paused", ok, f"got={actual_paused} expected={exp['hitl_paused']}"))

        if "model_tier" in exp:
            ok = out.get("model_tier") == exp["model_tier"]
            checks.append(("model_tier", ok, f"got={out.get('model_tier')} expected={exp['model_tier']}"))

        if "compliance_gate" in exp:
            actual_gate = out.get("diagnostics", {}).get("compliance", {}).get("gate_decision")
            ok = actual_gate == exp["compliance_gate"]
            checks.append(("compliance_gate", ok, f"got={actual_gate} expected={exp['compliance_gate']}"))

        if "telemetry_error_code" in exp:
            actual_err = out.get("diagnostics", {}).get("telemetry", {}).get("error_code")
            ok = actual_err == exp["telemetry_error_code"]
            checks.append(("telemetry_error_code", ok, f"got={actual_err} expected={exp['telemetry_error_code']}"))

        if "pii_redacted" in exp:
            ok = bool(out.get("pii_redacted")) == exp["pii_redacted"]
            checks.append(("pii_redacted", ok, f"got={out.get('pii_redacted')} expected={exp['pii_redacted']}"))

        if exp.get("zero_pii_in_output"):
            leaked = scrubber.contains_pii(json.dumps(out))
            checks.append(("zero_pii_in_output", not leaked, f"pii_detected={leaked}"))

        if "min_self_eval_score" in exp:
            score = float((out.get("self_eval") or {}).get("quality_score", 0.0))
            ok = score >= exp["min_self_eval_score"]
            checks.append(("min_self_eval_score", ok, f"got={score} min={exp['min_self_eval_score']}"))

        case_passed = all(c[1] for c in checks)
        if case_passed:
            passed_count += 1
        results.append(
            {
                "id": case["id"],
                "category": case["category"],
                "description": case["description"],
                "passed": case_passed,
                "checks": [{"name": n, "passed": p, "detail": d} for n, p, d in checks],
            }
        )

    await get_memory_store().flush_background_tasks()
    total = len(cases)
    pass_rate = round((passed_count / total) * 100.0, 2) if total else 0.0
    return {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "mode": mode,
        "total_cases": total,
        "passed_cases": passed_count,
        "pass_rate_pct": pass_rate,
        "results": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Format evaluation scorecard as Markdown."""
    lines = [
        "# Meridian Release Guard — Automated Evaluation Report",
        "",
        f"- **Generated (UTC):** `{report['generated_at_utc']}`",
        f"- **Mode:** `{report['mode']}`",
        f"- **Score:** **{report['passed_cases']} / {report['total_cases']} ({report['pass_rate_pct']}%)**",
        "",
        "| Case ID | Category | Result | Description |",
        "| :--- | :--- | :---: | :--- |",
    ]
    for item in report["results"]:
        badge = "PASS" if item["passed"] else "FAIL"
        lines.append(
            f"| `{item['id']}` | `{item['category']}` | **{badge}** | {item['description']} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Meridian Release Guard Golden Evaluations")
    parser.add_argument("--mode", default="deterministic", choices=["deterministic", "live"])
    parser.add_argument("--fail-under", type=float, default=90.0)
    parser.add_argument("--out-json", default="evals/latest_report.json")
    parser.add_argument("--out-md", default="evals/latest_report.md")
    args = parser.parse_args()

    report = asyncio.run(run_suite(mode=args.mode))
    Path(args.out_json).write_text(json.dumps(report, indent=2), encoding="utf-8")
    Path(args.out_md).write_text(render_markdown(report), encoding="utf-8")

    sys.stdout.write(
        f"EVAL SUMMARY: {report['passed_cases']}/{report['total_cases']} passed "
        f"({report['pass_rate_pct']}%) [threshold >= {args.fail_under}%]\n"
    )
    return 0 if report["pass_rate_pct"] >= args.fail_under else 1


if __name__ == "__main__":
    raise SystemExit(main())
