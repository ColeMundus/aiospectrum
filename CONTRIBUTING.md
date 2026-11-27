# Contributing to `aiospectrum`

Thank you for your interest in contributing to `aiospectrum`.

## Development Setup

```bash
uv sync
```

## Quality Checks

Run all checks locally before opening a pull request:

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest --cov=aiospectrum --cov-report=term-missing --cov-fail-under=95
uv build
```

## Coding Standards

- Python 3.12+ with strict `mypy` typing.
- Pure async `aiohttp` transport only (no synchronous HTTP libraries or blocking sleep calls).
- Use the canonical domain vocabulary defined in [GLOSSARY.md](GLOSSARY.md).
- Never commit real tokens, IP addresses, MAC addresses, serial numbers, or account numbers in tests or fixtures.
- Factory reset operations are intentionally excluded from this library.
