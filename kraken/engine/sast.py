"""Multi-Language SAST Engine — static application security testing."""

import re
import json
from pathlib import Path
from typing import List

from kraken.models import Finding, EngineType
from kraken.preprocessing.parser import LANG_MAP, IGNORE_DIRS, PreProcessor


class SASTEngine:
    """Pattern-based static analysis across supported languages."""

    def __init__(self, rules_path: Path | None = None) -> None:
        if rules_path is None:
            rules_path = Path(__file__).parent.parent.parent / "rules" / "security-rules.json"
        self.rules = self._load_rules(rules_path)
        self.preprocessor = PreProcessor()

    def _load_rules(self, path: Path) -> dict:
        with open(path, encoding="utf-8") as f:
            return json.load(f)["rules"]

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        path = Path(target)

        if path.is_file():
            lang = self.preprocessor.detect_language(str(path))
            if lang:
                findings.extend(self._scan_file(str(path), lang))
            return findings

        for filepath in path.rglob("*"):
            if not filepath.is_file():
                continue
            if any(part in IGNORE_DIRS for part in filepath.parts):
                continue
            lang = self.preprocessor.detect_language(str(filepath))
            if lang and lang in self.rules:
                findings.extend(self._scan_file(str(filepath), lang))

        return findings

    def _scan_file(self, filepath: str, lang: str) -> List[Finding]:
        findings = []
        try:
            with open(filepath, encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            return []

        for rule in self.rules.get(lang, []):
            pattern = re.compile(rule["pattern"], re.IGNORECASE)
            for i, line in enumerate(lines, 1):
                stripped = line.strip()
                if stripped.startswith(("#", "//", "*", "/*", "'")):
                    continue
                if pattern.search(line):
                    findings.append(Finding(
                        rule_id=rule["id"],
                        severity=rule["severity"],
                        name=rule["name"],
                        message=rule["message"],
                        example_fix=rule["example_fix"],
                        file=filepath,
                        line=i,
                        code=line.rstrip(),
                        engine=EngineType.SAST.value,
                        language=lang,
                    ))
        return findings
