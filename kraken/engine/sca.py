"""Software Composition Analysis — dependency vulnerability scanning."""

import json
import re
from pathlib import Path

from kraken.models import Finding, EngineType


DEPENDENCY_FILES = {
    "requirements.txt": "python",
    "package.json": "javascript",
    "composer.json": "php",
    "pom.xml": "java",
    "go.mod": "go",
    "Cargo.toml": "rust",
}


class SCAEngine:
    """Scan third-party dependencies for known vulnerable packages."""

    def __init__(self, vuln_db_path: Path | None = None) -> None:
        if vuln_db_path is None:
            vuln_db_path = Path(__file__).parent.parent.parent / "data" / "cve-knowledge.json"
        self._vuln_packages = self._load_vuln_packages(vuln_db_path)

    def _load_vuln_packages(self, path: Path) -> list[dict]:
        if not path.exists():
            return []
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data.get("vulnerable_packages", [])

    def scan(self, target: str) -> list[Finding]:
        findings: list[Finding] = []
        root = Path(target)

        search_root = root if root.is_dir() else root.parent
        for dep_file, ecosystem in DEPENDENCY_FILES.items():
            for filepath in search_root.rglob(dep_file):
                deps = self._parse_dependencies(filepath, ecosystem)
                for dep_name, dep_version in deps:
                    vuln = self._check_vulnerability(dep_name, dep_version, ecosystem)
                    if vuln:
                        findings.append(Finding(
                            rule_id=f"SCA-{vuln['id']}",
                            severity=vuln.get("severity", "HIGH"),
                            name=f"Vulnerable Dependency: {dep_name}",
                            message=vuln["message"],
                            example_fix=vuln.get("fix", f"Upgrade {dep_name} to latest secure version"),
                            file=str(filepath),
                            line=1,
                            code=f"{dep_name}=={dep_version}" if dep_version else dep_name,
                            engine=EngineType.SCA.value,
                            language=ecosystem,
                            cve_refs=vuln.get("cves", []),
                            cvss_score=vuln.get("cvss", 7.0),
                        ))
        return findings

    def _parse_dependencies(self, filepath: Path, ecosystem: str) -> list[tuple[str, str]]:
        text = filepath.read_text(encoding="utf-8", errors="ignore")
        deps: list[tuple[str, str]] = []

        if ecosystem == "python":
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = re.match(r"^([a-zA-Z0-9_-]+)(?:[=<>!~]+(.+))?", line)
                if match:
                    deps.append((match.group(1).lower(), match.group(2) or ""))

        elif ecosystem == "javascript":
            try:
                data = json.loads(text)
                for name, version in data.get("dependencies", {}).items():
                    deps.append((name.lower(), str(version).lstrip("^~>=<")))
            except json.JSONDecodeError:
                pass

        elif ecosystem == "go":
            for line in text.splitlines():
                match = re.match(r"^\s*(\S+)\s+v([\d.]+)", line)
                if match:
                    deps.append((match.group(1).lower(), match.group(2)))

        return deps

    def _check_vulnerability(self, name: str, version: str, ecosystem: str) -> dict | None:
        for vuln in self._vuln_packages:
            if vuln["name"].lower() == name and vuln.get("ecosystem") == ecosystem:
                affected = vuln.get("affected_versions", [])
                if not affected or version in affected or any(v in version for v in affected):
                    return vuln
        return None
