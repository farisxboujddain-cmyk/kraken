"""Kraken Knowledge Base — CVE database and threat intelligence."""

import json
from pathlib import Path


class KnowledgeBase:
    """Global CVE database and threat intelligence lookup."""

    def __init__(self, data_path: Path | None = None) -> None:
        if data_path is None:
            data_path = Path(__file__).parent.parent.parent / "data" / "cve-knowledge.json"
        self._data = self._load(data_path)
        self._pattern_map = self._build_pattern_map()

    def _load(self, path: Path) -> dict:
        if not path.exists():
            return {"cves": [], "patterns": {}}
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def _build_pattern_map(self) -> dict[str, list[str]]:
        mapping: dict[str, list[str]] = {}
        for entry in self._data.get("cves", []):
            for pattern in entry.get("patterns", []):
                mapping.setdefault(pattern, []).append(entry["id"])
        return mapping

    def lookup_by_rule(self, rule_id: str) -> list[str]:
        refs = []
        for entry in self._data.get("cves", []):
            if rule_id in entry.get("rule_ids", []):
                refs.append(entry["id"])
        return refs

    def lookup_by_pattern(self, code: str) -> list[str]:
        refs = []
        for pattern, cve_ids in self._pattern_map.items():
            if pattern.lower() in code.lower():
                refs.extend(cve_ids)
        return list(set(refs))

    def get_cve_details(self, cve_id: str) -> dict | None:
        for entry in self._data.get("cves", []):
            if entry["id"] == cve_id:
                return entry
        return None

    def enrich_finding(self, rule_id: str, code: str) -> dict:
        cve_refs = self.lookup_by_rule(rule_id) + self.lookup_by_pattern(code)
        cve_refs = list(dict.fromkeys(cve_refs))
        cvss = 0.0
        for cve_id in cve_refs:
            details = self.get_cve_details(cve_id)
            if details:
                cvss = max(cvss, details.get("cvss", 0.0))
        return {"cve_refs": cve_refs, "cvss_score": cvss}
