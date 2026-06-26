"""ML-Powered Vulnerability Detector — heuristic risk scoring engine."""

import re
from pathlib import Path

from kraken.models import Finding, EngineType
from kraken.preprocessing.parser import IGNORE_DIRS, PreProcessor


RISK_SIGNALS = [
    (r"password|secret|token|api_key|credential", 0.3, "Sensitive data handling detected"),
    (r"exec\(|eval\(|system\(|shell=True", 0.5, "Dynamic code execution pattern"),
    (r"sql|query|execute|SELECT|INSERT|UPDATE|DELETE", 0.2, "Database query pattern — verify parameterization"),
    (r"pickle|serialize|deserialize|ObjectInputStream", 0.4, "Serialization pattern — verify input source"),
    (r"http://|ftp://", 0.2, "Insecure protocol usage"),
    (r"TODO.*security|FIXME.*vuln|HACK", 0.6, "Developer flagged security concern"),
    (r"disable.*ssl|verify\s*=\s*False|ssl\s*=\s*False", 0.7, "SSL/TLS verification disabled"),
    (r"admin|root|superuser", 0.15, "Privileged account reference"),
]


class MLVulnerabilityDetector:
    """
    Heuristic ML-style detector.
    Scores code blocks by combining multiple risk signals.
    """

    RISK_THRESHOLD = 0.65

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
            findings.extend(self._analyze_file(filepath, lang))

        return findings

    def _analyze_file(self, filepath: Path, lang: str) -> list[Finding]:
        findings = []
        try:
            lines = filepath.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return []

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*")):
                continue

            score, signals = self._score_line(stripped)
            if score >= self.RISK_THRESHOLD:
                severity = "CRITICAL" if score >= 0.85 else "HIGH" if score >= 0.75 else "MEDIUM"
                findings.append(Finding(
                    rule_id=f"ML-{hash(stripped) % 10000:04d}",
                    severity=severity,
                    name="ML Risk Signal Cluster",
                    message=f"Risk score {score:.2f}: {'; '.join(signals)}",
                    example_fix="Review this code block for security implications and apply secure coding practices",
                    file=str(filepath),
                    line=i,
                    code=line.rstrip(),
                    engine=EngineType.ML.value,
                    language=lang,
                    priority_score=score,
                ))
        return findings

    def _score_line(self, line: str) -> tuple[float, list[str]]:
        score = 0.0
        signals = []
        for pattern, weight, desc in RISK_SIGNALS:
            if re.search(pattern, line, re.IGNORECASE):
                score = min(1.0, score + weight)
                signals.append(desc)
        return score, signals
