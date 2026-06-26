"""Base connector for data ingestion."""

from abc import ABC, abstractmethod
from pathlib import Path

from kraken.models import ScanTarget, SourceType


class BaseConnector(ABC):
    source_type: SourceType

    @abstractmethod
    def connect(self, target: str) -> ScanTarget:
        ...

    def validate(self, target: str) -> bool:
        return Path(target).exists()


class IngestionHub:
    """Unified entry point for all ingestion connectors."""

    def __init__(self) -> None:
        from kraken.ingestion.source_code import SourceCodeConnector
        from kraken.ingestion.docker import DockerConnector
        from kraken.ingestion.binary import BinaryConnector

        self._connectors = {
            SourceType.SOURCE_CODE: SourceCodeConnector(),
            SourceType.DOCKER: DockerConnector(),
            SourceType.BINARY: BinaryConnector(),
        }

    def ingest(self, target: str, source_type: SourceType = SourceType.SOURCE_CODE) -> ScanTarget:
        connector = self._connectors[source_type]
        if not connector.validate(target):
            raise FileNotFoundError(f"Target not found: {target}")
        return connector.connect(target)

    def detect_source_type(self, target: str) -> SourceType:
        path = Path(target)
        if path.is_file():
            suffix = path.suffix.lower()
            if suffix in {".tar", ".tar.gz", ".tgz"} or "Dockerfile" in path.name:
                return SourceType.DOCKER
            if suffix in {".exe", ".elf", ".so", ".dll", ".bin"}:
                return SourceType.BINARY
        if path.is_dir() and (path / "Dockerfile").exists():
            return SourceType.DOCKER
        return SourceType.SOURCE_CODE
