# Changelog

## [0.1.0] - 2026-12-15

### Added
- Secret-leak rules `PG001`–`PG003` (OpenAI, GitHub, AWS) and `PG007`–`PG009` (Anthropic, Slack, PEM private keys) with automatic middle-character redaction.
- Prompt hygiene rules `PG004`–`PG006` for unsafe interpolation, injection phrases, and missing `max_tokens`.
- CLI (`promptguard scan`) supporting `text`, `json`, and `sarif` v2.1.0 output formats.
- GitHub Actions CI and PyPI release workflows.
