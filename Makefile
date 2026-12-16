# On Windows without make, run the commands under each target manually (or use WSL).
.PHONY: setup test lint analyze smoke-anthropic smoke-provider smoke-ollama freeze

setup:
	pip install -e ".[dev]"
	pre-commit install

test:
	pytest -q

lint:
	ruff check .

smoke-anthropic:
	python scripts/smoke_anthropic.py

smoke-provider:
	python scripts/smoke_provider.py

# Optional stretch (D-014): needs pip install -e ".[local]"
smoke-ollama:
	python scripts/smoke_ollama.py

# Pin exact versions once everything works
freeze:
	pip freeze --exclude-editable > requirements.lock

analyze:
	python scripts/analyze_asi01.py
	python scripts/analyze_asi01.py --round 2
	python scripts/analyze_asi02_03.py
	python scripts/analyze_asi06.py
	python scripts/analyze_asi01.py --round m4r2
	python scripts/analyze_m5.py
