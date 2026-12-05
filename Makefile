.PHONY: install install-dev train demo full lint test clean

install:
	pip install -e .

install-dev:
	pip install -e ".[dev,full]"

train:
	PYTHONPATH=src python scripts/train_models.py

demo:
	PYTHONPATH=src python scripts/run_pipeline_demo.py

full:
	PYTHONPATH=src python scripts/run_full_system.py

lint:
	ruff check src/ scripts/
	black --check src/ scripts/

fmt:
	black src/ scripts/
	ruff check --fix src/ scripts/

test:
	PYTHONPATH=src pytest tests/ -v

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage dist build *.egg-info
