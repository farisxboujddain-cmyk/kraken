"""Docker image and Dockerfile connector."""

import re
from pathlib import Path

from kraken.ingestion.base import BaseConnector
from kraken.models import ScanTarget, SourceType


class DockerConnector(BaseConnector):
    source_type = SourceType.DOCKER

    def connect(self, target: str) -> ScanTarget:
        path = Path(target).resolve()
        dockerfile = self._find_dockerfile(path)
        metadata = {
            "dockerfile": str(dockerfile) if dockerfile else None,
            "base_images": self._extract_base_images(dockerfile) if dockerfile else [],
            "exposed_ports": self._extract_ports(dockerfile) if dockerfile else [],
        }
        return ScanTarget(path=str(path), source_type=self.source_type, metadata=metadata)

    def _find_dockerfile(self, path: Path) -> Path | None:
        if path.is_file() and "dockerfile" in path.name.lower():
            return path
        if path.is_dir():
            for name in ("Dockerfile", "dockerfile", "Dockerfile.dev"):
                candidate = path / name
                if candidate.exists():
                    return candidate
        return None

    def _extract_base_images(self, dockerfile: Path) -> list[str]:
        images = []
        for line in dockerfile.read_text(encoding="utf-8", errors="ignore").splitlines():
            match = re.match(r"^\s*FROM\s+(\S+)", line, re.IGNORECASE)
            if match:
                images.append(match.group(1))
        return images

    def _extract_ports(self, dockerfile: Path) -> list[str]:
        ports = []
        for line in dockerfile.read_text(encoding="utf-8", errors="ignore").splitlines():
            match = re.match(r"^\s*EXPOSE\s+(.+)", line, re.IGNORECASE)
            if match:
                ports.extend(match.group(1).split())
        return ports
