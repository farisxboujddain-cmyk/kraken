"""API Security Scanner — detect insecure API endpoints and patterns."""

import re
from pathlib import Path

from kraken.models import Finding, EngineType
from kraken.preprocessing.parser import IGNORE_DIRS, PreProcessor


API_PATTERNS = [
    {
        "id": "API001",
        "severity": "CRITICAL",
        "name": "Missing Authentication",
        "pattern": r"@app\.route\([^)]*\)\s*\ndef\s+\w+|app\.(get|post|put|delete)\([^)]*\)\s*(?:async\s+)?(?:function|\()",
        "context_exclude": r"(auth|login|token|jwt|session|@login_required|@authenticated)",
        "message": "API endpoint may lack authentication middleware",
        "example_fix": "Add @login_required or JWT verification before handler",
    },
    {
        "id": "API002",
        "severity": "HIGH",
        "name": "CORS Wildcard",
        "pattern": r"Access-Control-Allow-Origin['\"]:\s*['\"]\*['\"]|cors\(.*origin:\s*['\"]?\*",
        "message": "CORS allows all origins — potential data exposure",
        "example_fix": "Restrict CORS to specific trusted domains",
    },
    {
        "id": "API003",
        "severity": "HIGH",
        "name": "Debug Mode Enabled",
        "pattern": r"DEBUG\s*=\s*True|app\.run\(.*debug\s*=\s*True|NODE_ENV\s*=\s*['\"]development['\"]",
        "message": "Debug mode enabled in production configuration",
        "example_fix": "Set DEBUG=False and use environment-based config",
    },
    {
        "id": "API004",
        "severity": "MEDIUM",
        "name": "Missing Rate Limiting",
        "pattern": r"@app\.(route|get|post)|router\.(get|post|put|delete)|express\(\)",
        "context_require": r"(login|auth|password|reset|register)",
        "message": "Sensitive endpoint may lack rate limiting",
        "example_fix": "Add rate limiting middleware (e.g., flask-limiter, express-rate-limit)",
    },
    {
        "id": "API005",
        "severity": "HIGH",
        "name": "Insecure HTTP",
        "pattern": r"http://(?!localhost|127\.0\.0\.1)",
        "message": "Hardcoded HTTP URL — data transmitted in cleartext",
        "example_fix": "Use HTTPS for all external API calls",
    },
]


class APISecurityScanner:
    """Scan source code for API security misconfigurations."""

    def __init__(self) -> None:
        self.preprocessor = PreProcessor()

    def scan(self, target: str) -> list[Finding]:
        findings: list[Finding] = []
        path = Path(target)
        files = [path] if path.is_file() else list(path.rglob("*"))

        for filepath in files:
            if not filepath.is_file():
                continue
            if any(part in IGNORE_DIRS for part in filepath.parts):
                continue
            lang = self.preprocessor.detect_language(str(filepath))
            if not lang:
                continue
            findings.extend(self._scan_file(filepath, lang))

        return findings

    def _scan_file(self, filepath: Path, lang: str) -> list[Finding]:
        findings = []
        try:
            content = filepath.read_text(encoding="utf-8", errors="ignore")
            lines = content.splitlines()
        except OSError:
            return []

        for rule in API_PATTERNS:
            pattern = re.compile(rule["pattern"], re.IGNORECASE)
            for i, line in enumerate(lines, 1):
                if not pattern.search(line):
                    continue
                if "context_exclude" in rule:
                    window = "\n".join(lines[max(0, i - 3):min(len(lines), i + 3)])
                    if re.search(rule["context_exclude"], window, re.IGNORECASE):
                        continue
                if "context_require" in rule:
                    window = "\n".join(lines[max(0, i - 5):min(len(lines), i + 5)])
                    if not re.search(rule["context_require"], window, re.IGNORECASE):
                        continue
                findings.append(Finding(
                    rule_id=rule["id"],
                    severity=rule["severity"],
                    name=rule["name"],
                    message=rule["message"],
                    example_fix=rule["example_fix"],
                    file=str(filepath),
                    line=i,
                    code=line.rstrip(),
                    engine=EngineType.API.value,
                    language=lang,
                ))
        return findings
