"""Source code repository connector (GitHub, GitLab, local paths)."""

from pathlib import Path

from kraken.ingestion.base import BaseConnector
from kraken.models import ScanTarget, SourceType


class SourceCodeConnector(BaseConnector):
    source_type = SourceType.SOURCE_CODE

    def connect(self, target: str) -> ScanTarget:
        path = Path(target).resolve()
        metadata = {
            "name": path.name,
            "is_git": (path / ".git").exists() if path.is_dir() else False,
            "files_count": self._count_files(path),
        }
        return ScanTarget(path=str(path), source_type=self.source_type, metadata=metadata)

    def _count_files(self, path: Path) -> int:
        if path.is_file():
            return 1
        ignore = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
        count = 0
        for item in path.rglob("*"):
            if item.is_file() and not any(part in ignore for part in item.parts):
                count += 1
        return count
