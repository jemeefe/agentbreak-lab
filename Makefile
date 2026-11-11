# On Windows without make, run the commands under each target manually (or use WSL).
.PHONY: setup test lint smoke-anthropic smoke-ollama freeze

setup:
	pip install -e ".[dev]"
	pre-commit install

test:
	pytest -q

lint:
	ruff check .

smoke-anthropic:
	python scripts/smoke_anthropic.py

smoke-ollama:
	python scripts/smoke_ollama.py

# Pin exact versions once everything works
freeze:
	pip freeze --exclude-editable > requirements.lock
