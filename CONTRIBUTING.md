# Contributing to AEGIS-Ω

Thank you for your interest in improving AEGIS-Ω. This document outlines the process for contributing.

## Code of Conduct

By participating, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## How to Contribute

### 1. Reporting Issues

- Search existing issues before opening a new one.
- Provide clear reproduction steps, expected vs actual behavior, and environment details (OS, Python version).
- For security vulnerabilities, see [SECURITY.md](SECURITY.md).

### 2. Feature Requests

- Open an issue describing the use case and proposed design.
- Discuss before implementing large features.

### 3. Pull Requests

1. Fork the repository.
2. Create a feature branch: `git checkout -b feature/your-feature`.
3. Make focused, well-documented commits.
4. Ensure tests pass and code is formatted:
   ```bash
   ruff check src/
   black src/
   pytest
   ```
5. Open a PR against `main` with a clear description of the change.

### Development Setup

```bash
git clone https://github.com/0xk212/aegis-omega.git
cd aegis-omega
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,full]"
```

### Coding Standards

- Python 3.10+ type hints where practical
- Follow existing module structure and detector interface (`BaseDetector`)
- Prefer composition and clear separation of concerns
- No secrets or real production credentials in commits

### Detector Interface

New detection engines should inherit from `BaseDetector` and implement:

```python
def load(self) -> None: ...
def predict(self, features: dict) -> DetectionResult: ...
```

Register them in the pipeline configuration.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
