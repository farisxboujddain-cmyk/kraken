"""Mitigation and remediation advisor."""

from kraken.models import Finding


REMEDIATION_MAP = {
    "SQL Injection": "Migrate to parameterized queries/prepared statements. Never concatenate user input into SQL.",
    "Hardcoded Password": "Move secrets to environment variables or a secrets manager (Vault, AWS Secrets Manager).",
    "Hardcoded API Key": "Use .env files with dotenv and add secrets to .gitignore.",
    "XSS": "Sanitize all user output. Use framework auto-escaping or DOMPurify.",
    "Command Injection": "Use subprocess with shell=False and validate all inputs.",
    "Pickle Deserialization": "Replace pickle with JSON for untrusted data.",
    "Vulnerable Dependency": "Run dependency update and verify with SCA rescan.",
    "CORS Wildcard": "Configure CORS to allow only trusted origins.",
    "Debug Mode Enabled": "Disable debug in production via environment config.",
}


class RemediationAdvisor:
    """Generate actionable security recommendations."""

    def advise(self, findings: list[Finding]) -> list[str]:
        recommendations = []
        seen_rules: set[str] = set()

        for finding in findings:
            if finding.rule_id in seen_rules:
                continue
            seen_rules.add(finding.rule_id)

            if finding.name in REMEDIATION_MAP:
                recommendations.append(f"[{finding.severity}] {REMEDIATION_MAP[finding.name]}")
            elif finding.example_fix:
                recommendations.append(f"[{finding.severity}] {finding.name}: {finding.example_fix}")

        if not recommendations:
            recommendations.append("No critical issues found. Continue regular security scanning in CI/CD.")

        critical_count = sum(1 for f in findings if f.severity == "CRITICAL")
        if critical_count > 0:
            recommendations.insert(0, f"URGENT: {critical_count} CRITICAL finding(s) require immediate remediation.")

        return recommendations
