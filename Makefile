.PHONY: setup lint hygiene test eval check serve adk-web mcp clean

PYTHON := .venv/bin/python
RUFF := .venv/bin/ruff
PYTEST := .venv/bin/pytest

setup:
	python3 -m venv .venv
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -r requirements.txt

lint:
	$(RUFF) check agent mcp_server evals scripts tests main.py

hygiene:
	$(PYTHON) scripts/check_public_hygiene.py

test:
	$(PYTEST) -v

eval:
	$(PYTHON) evals/run_evals.py --mode deterministic --fail-under 100

check: lint hygiene test eval

serve:
	$(PYTHON) main.py serve --host 127.0.0.1 --port 8080

adk-web:
	.venv/bin/adk web .

mcp:
	$(PYTHON) mcp_server/release_tools_mcp.py

clean:
	rm -rf .pytest_cache .ruff_cache data/*.db evals/latest_report.json evals/latest_report.md
	find . -type d -name "__pycache__" -prune -exec rm -rf {} +
