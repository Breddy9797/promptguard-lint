"""promptguard-lint: Static security & secret-leak linter for AI workflows."""

from .scanner import Finding, Severity, scan_directory, scan_file, scan_text

__all__ = ["Finding", "Severity", "scan_directory", "scan_file", "scan_text"]
__version__ = "0.1.0"
