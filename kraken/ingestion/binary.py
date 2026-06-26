"""Binary artifact connector for compiled code analysis."""

from pathlib import Path

from kraken.ingestion.base import BaseConnector
from kraken.models import ScanTarget, SourceType


class BinaryConnector(BaseConnector):
    source_type = SourceType.BINARY

    def connect(self, target: str) -> ScanTarget:
        path = Path(target).resolve()
        metadata = {
            "size_bytes": path.stat().st_size if path.is_file() else 0,
            "format": path.suffix.lower().lstrip("."),
            "magic": self._read_magic(path) if path.is_file() else "",
        }
        return ScanTarget(path=str(path), source_type=self.source_type, metadata=metadata)

    def _read_magic(self, path: Path) -> str:
        try:
            return path.read_bytes()[:4].hex()
        except OSError:
            return ""
