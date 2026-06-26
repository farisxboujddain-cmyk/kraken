"""Integration Hub — CI/CD, SIEM, SOAR, and cloud provider exports."""

import json
from datetime import datetime, timezone

from kraken.models import ScanReport


class IntegrationHub:
    """Export scan results to external security ecosystems."""

    def export_all(self, report: ScanReport) -> dict:
        return {
            "cicd": self.to_cicd(report),
            "siem": self.to_siem(report),
            "soar": self.to_soar(report),
            "sarif": self.to_sarif(report),
        }

    def to_cicd(self, report: ScanReport) -> dict:
        critical = report.stats.get("CRITICAL", 0)
        high = report.stats.get("HIGH", 0)
        return {
            "status": "fail" if critical or high else "pass",
            "exit_code": 1 if critical or high else 0,
            "summary": f"{len(report.findings)} findings ({critical} critical, {high} high)",
            "pipeline_action": "block" if critical else "warn" if high else "proceed",
        }

    def to_siem(self, report: ScanReport) -> list[dict]:
        events = []
        for f in report.findings:
            events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": "vulnerability_detected",
                "severity": f.severity,
                "source": "kraken-cyber-defense",
                "rule_id": f.rule_id,
                "engine": f.engine,
                "file": f.file,
                "line": f.line,
                "message": f.message,
                "cve_refs": f.cve_refs,
            })
        return events

    def to_soar(self, report: ScanReport) -> dict:
        playbooks = []
        for f in report.findings:
            if f.severity in ("CRITICAL", "HIGH"):
                playbooks.append({
                    "playbook": "security_incident_response",
                    "trigger": f.rule_id,
                    "priority": f.severity,
                    "actions": [
                        "notify_security_team",
                        "create_jira_ticket",
                        "block_deployment" if f.severity == "CRITICAL" else "flag_for_review",
                    ],
                    "context": {"file": f.file, "line": f.line, "fix": f.example_fix},
                })
        return {"playbooks": playbooks, "count": len(playbooks)}

    def to_sarif(self, report: ScanReport) -> dict:
        results = []
        for f in report.findings:
            results.append({
                "ruleId": f.rule_id,
                "level": "error" if f.severity in ("CRITICAL", "HIGH") else "warning",
                "message": {"text": f.message},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": f.line},
                    }
                }],
            })
        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Kraken Cyber Defense", "version": "1.0.0"}},
                "results": results,
            }],
        }

    def to_json_file(self, report: ScanReport, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)
