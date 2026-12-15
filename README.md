# promptguard-lint

Static security, secret-leak, and prompt-hygiene linter for AI applications, agent configs, and LLM workflows.

## Why promptguard-lint?

Modern AI repositories mix Python/TypeScript code, `.env` files, YAML agent manifests, and Markdown prompt templates. `promptguard-lint` catches leaked API keys, unsafe user-input prompt interpolation, and missing generation guardrails **before** they reach GitHub — with zero external runtime dependencies.

## Features

- **Secret Leak Detection (`PG001`–`PG003`)**: Detects OpenAI-style keys, GitHub tokens, and AWS access keys with automatic secret redaction in reports.
- **Prompt Hygiene (`PG004`–`PG006`)**: Flags unsafe `f-string` user input interpolation in system prompts, prompt-injection override phrases, and unbounded `chat.completions.create()` calls.
- **CI-Ready Outputs**: Supports `text`, `json`, and **SARIF v2.1.0** (compatible with GitHub Code Scanning).
- **Inline Suppression**: Add `# promptguard:ignore` on intentional test fixtures.

## Installation

```bash
pip install -e .
```

## Quick Start

```bash
# Scan current repository
promptguard scan .

# Output SARIF for GitHub Actions Code Scanning
promptguard scan . --format sarif --fail-on high > results.sarif

# JSON output for custom pipelines
promptguard scan ./prompts --format json --min-severity medium
```

## Python API

```python
from pathlib import Path
from promptguard_lint import scan_directory

findings = scan_directory(Path("."))
for item in findings:
    print(item.rule_id, item.file_path, item.line_number, item.title)
```

## Development

```bash
python -m unittest discover -s tests -v
```

## License

MIT
