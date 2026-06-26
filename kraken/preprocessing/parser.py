"""Pre-processing and parsing — language detection and file discovery."""

from pathlib import Path

LANG_MAP = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "javascript",
    ".jsx": "javascript",
    ".tsx": "javascript",
    ".php": "php",
    ".java": "java",
    ".go": "go",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".c": "cpp",
    ".h": "cpp",
    ".hpp": "cpp",
}

IGNORE_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", ".next", "target", "vendor",
}


class PreProcessor:
    """Parse and classify files before analysis."""

    def discover_files(self, target_path: str) -> list[dict]:
        path = Path(target_path)
        if path.is_file():
            return [self._classify_file(path)]

        files = []
        for filepath in path.rglob("*"):
            if not filepath.is_file():
                continue
            if any(part in IGNORE_DIRS for part in filepath.parts):
                continue
            lang = self.detect_language(str(filepath))
            if lang:
                files.append(self._classify_file(filepath, lang))
        return files

    def detect_language(self, filepath: str) -> str | None:
        return LANG_MAP.get(Path(filepath).suffix.lower())

    def _classify_file(self, filepath: Path, lang: str | None = None) -> dict:
        lang = lang or self.detect_language(str(filepath))
        return {
            "path": str(filepath),
            "language": lang or "unknown",
            "size": filepath.stat().st_size,
            "extension": filepath.suffix.lower(),
        }

    def summary(self, files: list[dict]) -> dict:
        by_lang: dict[str, int] = {}
        for f in files:
            lang = f["language"]
            by_lang[lang] = by_lang.get(lang, 0) + 1
        return {"total_files": len(files), "by_language": by_lang}
