## Summary

- What changed and why:
- Related issue (if any):

## Verification Checklist

- [ ] `ruff check agent mcp_server evals scripts tests main.py` passes with zero warnings
- [ ] `python scripts/check_public_hygiene.py` passes with zero violations
- [ ] `pytest -v` passes 100%
- [ ] `python evals/run_evals.py --mode deterministic --fail-under 100` passes 100%
- [ ] Terraform changes (if any) validated via `terraform -chdir=terraform fmt -check && terraform -chdir=terraform validate`
- [ ] Zero real customer data, PII, internal links, or hardcoded credentials introduced
