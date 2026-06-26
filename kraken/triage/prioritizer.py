"""Risk prioritization and contextual severity scoring."""

from kraken.models import Finding, SEVERITY_ORDER
from kraken.engine.knowledge_base import KnowledgeBase


SEVERITY_CVSS = {
    "CRITICAL": 9.5,
    "HIGH": 7.5,
    "MEDIUM": 5.0,
    "LOW": 2.5,
}


class RiskPrioritizer:
    """Score and rank findings by severity, context, and CVE data."""

    def __init__(self) -> None:
        self.kb = KnowledgeBase()

    def prioritize(self, findings: list[Finding]) -> list[Finding]:
        enriched = [self._enrich(f) for f in findings]
        enriched.sort(key=lambda f: (
            -f.priority_score,
            SEVERITY_ORDER.get(f.severity, 99),
            f.file,
            f.line,
        ))
        return enriched

    def _enrich(self, finding: Finding) -> Finding:
        kb_data = self.kb.enrich_finding(finding.rule_id, finding.code)
        finding.cve_refs = list(dict.fromkeys(finding.cve_refs + kb_data["cve_refs"]))
        finding.cvss_score = max(finding.cvss_score, kb_data["cvss_score"], SEVERITY_CVSS.get(finding.severity, 0))

        boost = 0.0
        if finding.engine == "ml":
            boost += finding.priority_score * 2
        if finding.cve_refs:
            boost += 1.5
        if finding.severity == "CRITICAL":
            boost += 2.0
        elif finding.severity == "HIGH":
            boost += 1.0

        finding.priority_score = finding.cvss_score + boost
        return finding

    def stats(self, findings: list[Finding]) -> dict:
        stats: dict[str, int] = {}
        for f in findings:
            stats[f.severity] = stats.get(f.severity, 0) + 1
        return stats
