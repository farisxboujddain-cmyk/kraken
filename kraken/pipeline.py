"""Main analysis pipeline — orchestrates the full Kraken workflow."""

from kraken.models import ScanReport, SourceType
from kraken.ingestion.base import IngestionHub
from kraken.preprocessing.parser import PreProcessor
from kraken.engine.sast import SASTEngine
from kraken.engine.sca import SCAEngine
from kraken.engine.api_scanner import APISecurityScanner
from kraken.engine.ml_detector import MLVulnerabilityDetector
from kraken.triage.prioritizer import RiskPrioritizer
from kraken.remediation.advisor import RemediationAdvisor
from kraken.integrations.hub import IntegrationHub


class KrakenPipeline:
    """
    Full pipeline matching the Kraken architecture:
    Ingestion → Pre-processing → Core Engine → Triage → Remediation → Integration
    """

    def __init__(self, engines: list[str] | None = None) -> None:
        self.ingestion = IngestionHub()
        self.preprocessor = PreProcessor()
        self.sast = SASTEngine()
        self.sca = SCAEngine()
        self.api_scanner = APISecurityScanner()
        self.ml_detector = MLVulnerabilityDetector()
        self.prioritizer = RiskPrioritizer()
        self.advisor = RemediationAdvisor()
        self.integrations = IntegrationHub()
        self.engines = engines or ["sast", "sca", "api", "ml"]

    def scan(
        self,
        target: str,
        source_type: SourceType | None = None,
    ) -> ScanReport:
        if source_type is None:
            source_type = self.ingestion.detect_source_type(target)

        scan_target = self.ingestion.ingest(target, source_type)
        files = self.preprocessor.discover_files(scan_target.path)
        file_summary = self.preprocessor.summary(files)

        findings = []
        scan_path = scan_target.path

        if "sast" in self.engines:
            findings.extend(self.sast.scan(scan_path))
        if "sca" in self.engines:
            findings.extend(self.sca.scan(scan_path))
        if "api" in self.engines:
            findings.extend(self.api_scanner.scan(scan_path))
        if "ml" in self.engines:
            findings.extend(self.ml_detector.scan(scan_path))

        prioritized = self.prioritizer.prioritize(findings)
        recommendations = self.advisor.advise(prioritized)

        report = ScanReport(
            target=scan_target.path,
            source_type=scan_target.source_type.value,
            findings=prioritized,
            stats=self.prioritizer.stats(prioritized),
            recommendations=recommendations,
        )
        report.integrations = self.integrations.export_all(report)
        report.integrations["file_summary"] = file_summary
        report.integrations["ingestion_metadata"] = scan_target.metadata

        return report
