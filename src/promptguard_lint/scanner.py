"""Core rule engine and file scanner for promptguard-lint."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Iterable, List, Optional, Sequence


class Severity(str, Enum):
    """Severity level for lint findings."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class Rule:
    """A compiled static-analysis rule."""

    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    remediation: str


@dataclass(frozen=True)
class Finding:
    """A single security or hygiene finding detected in a file or text."""

    rule_id: str
    title: str
    severity: Severity
    file_path: str
    line_number: int
    snippet: str
    remediation: str

    def to_dict(self) -> dict[str, object]:
        """Serialize finding to a JSON-friendly dictionary."""
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


DEFAULT_IGNORE_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "dist",
        "build",
        ".pytest_cache",
        ".mypy_cache",
    }
)

DEFAULT_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".env",
        ".md",
        ".txt",
        ".prompt",
    }
)

DEFAULT_RULES: Sequence[Rule] = (
    Rule(
        rule_id="PG001",
        title="Hardcoded OpenAI-style API key",
        severity=Severity.HIGH,
        pattern=re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
        remediation="Move the key to an environment variable (e.g., OPENAI_API_KEY) and load it at runtime.",
    ),
    Rule(
        rule_id="PG002",
        title="Hardcoded GitHub personal/OAuth token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        remediation="Remove the GitHub token from source control and use GitHub Secrets or a local credential store.",
    ),
    Rule(
        rule_id="PG003",
        title="Hardcoded AWS access key ID",
        severity=Severity.HIGH,
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        remediation="Rotate the AWS key immediately and use IAM roles or environment variables.",
    ),
    Rule(
        rule_id="PG004",
        title="Unsafe prompt interpolation with raw user input",
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"(?:system_prompt|prompt)\s*=\s*f[\"'][^\"']*\{(?:user_input|query|request|raw_input)[^}]*\}",
            re.IGNORECASE,
        ),
        remediation="Separate system instructions from untrusted user messages using structured role messages.",
    ),
    Rule(
        rule_id="PG005",
        title="Prompt injection override phrase in template",
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"(?:ignore\s+(?:all\s+)?previous\s+instructions|bypass\s+safety|disregard\s+system\s+prompt)",
            re.IGNORECASE,
        ),
        remediation="Review whether this phrase belongs in a test fixture or indicates an unguarded prompt template.",
    ),
    Rule(
        rule_id="PG006",
        title="Unbounded LLM generation (missing max_tokens)",
        severity=Severity.LOW,
        pattern=re.compile(r"chat\.completions\.create\((?![^)]*max_tokens)[^)]*\)", re.DOTALL),
        remediation="Set max_tokens or max_completion_tokens to prevent runaway token spend.",
    ),
    Rule(
        rule_id="PG007",
        title="Hardcoded Anthropic API key",
        severity=Severity.HIGH,
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        remediation="Store Anthropic keys in ANTHROPIC_API_KEY and never commit them to git.",
    ),
    Rule(
        rule_id="PG008",
        title="Hardcoded Slack bot or user token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\bxox[bpa]-[A-Za-z0-9-]{16,}\b"),
        remediation="Revoke the Slack token and inject it via environment secrets.",
    ),
    Rule(
        rule_id="PG009",
        title="Embedded PEM private key header",
        severity=Severity.HIGH,
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        remediation="Remove private key material from the repository and use a secrets manager.",
    ),
)


def _redact_match(line: str, match: re.Match[str]) -> str:
    """Redact sensitive middle characters from matched secrets before reporting."""
    token = match.group(0)
    if len(token) <= 10:
        return line.strip()
    masked = f"{token[:6]}...{token[-4:]}"
    return line.replace(token, masked).strip()


def scan_text(
    text: str,
    file_path: str = "<memory>",
    rules: Sequence[Rule] = DEFAULT_RULES,
) -> List[Finding]:
    """Scan a text buffer and return all matching lint findings."""
    findings: List[Finding] = []
    lines = text.splitlines()
    for line_idx, line in enumerate(lines, start=1):
        if "promptguard:ignore" in line:
            continue
        for rule in rules:
            match = rule.pattern.search(line)
            if match:
                snippet = (
                    _redact_match(line, match)
                    if rule.severity == Severity.HIGH
                    else line.strip()
                )
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        file_path=file_path,
                        line_number=line_idx,
                        snippet=snippet[:160],
                        remediation=rule.remediation,
                    )
                )
    return findings


def scan_file(path: Path, rules: Sequence[Rule] = DEFAULT_RULES) -> List[Finding]:
    """Scan a single file on disk; returns an empty list if unreadable as UTF-8."""
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []
    return scan_text(content, file_path=str(path), rules=rules)


def iter_target_files(
    root: Path,
    extensions: Iterable[str] = DEFAULT_EXTENSIONS,
    ignore_dirs: Iterable[str] = DEFAULT_IGNORE_DIRS,
) -> Iterable[Path]:
    """Yield files under root matching allowed extensions while skipping ignored dirs."""
    ext_set = {e.lower() for e in extensions}
    skip_set = set(ignore_dirs)

    if root.is_file():
        yield root
        return

    for current_root, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip_set]
        for filename in sorted(files):
            file_path = Path(current_root) / filename
            if file_path.suffix.lower() in ext_set or filename.startswith(".env"):
                yield file_path


def scan_directory(
    root: Path,
    rules: Sequence[Rule] = DEFAULT_RULES,
    min_severity: Optional[Severity] = None,
) -> List[Finding]:
    """Recursively scan a directory and return findings sorted by severity and path."""
    severity_rank = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
    min_rank = severity_rank[min_severity] if min_severity else 2

    all_findings: List[Finding] = []
    for file_path in iter_target_files(root):
        for finding in scan_file(file_path, rules=rules):
            if severity_rank[finding.severity] <= min_rank:
                all_findings.append(finding)

    all_findings.sort(key=lambda f: (severity_rank[f.severity], f.file_path, f.line_number))
    return all_findings
