"""Runtime configuration resolved from CLI flags and environment."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from heimdall.errors import ConfigError

DEFAULT_MAX_ARCHIVE_DEPTH = 5
DEFAULT_MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_EXTRACTED_FILES = 10_000
DEFAULT_MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_DOWNLOAD_TIMEOUT_SEC = 20
DEFAULT_ENRICHMENT_TIMEOUT_SEC = 15
HIGH_EPSS_THRESHOLD = 0.5


def _env_path(name: str, fallback: Path) -> Path:
    raw = os.environ.get(name)
    if raw:
        return Path(raw)
    return fallback


def default_src() -> Path:
    mounted = Path("/src")
    if mounted.is_dir():
        return mounted
    return Path.cwd()


def default_out() -> Path:
    mounted = Path("/out")
    if mounted.is_dir():
        return mounted
    return Path.cwd() / "heimdall-out"


def default_cache() -> Path:
    mounted = Path("/cache")
    if mounted.is_dir():
        return mounted
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return Path(xdg) / "heimdall"
    return Path.home() / ".cache" / "heimdall"


@dataclass(frozen=True)
class ScanConfig:
    src: Path
    out: Path
    cache: Path
    fetch_downloads: bool = False
    images: tuple[str, ...] = ()
    pull_base_images: bool = False
    offline: bool = False
    skip_db_update: bool = False
    max_archive_depth: int = DEFAULT_MAX_ARCHIVE_DEPTH
    max_extracted_bytes: int = DEFAULT_MAX_EXTRACTED_BYTES
    max_extracted_files: int = DEFAULT_MAX_EXTRACTED_FILES
    max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    download_timeout_sec: int = DEFAULT_DOWNLOAD_TIMEOUT_SEC
    generated_at: str | None = None

    def validate(self) -> None:
        if not self.src.exists():
            raise ConfigError(f"source path does not exist: {self.src}")
        if not self.src.is_dir():
            raise ConfigError(f"source path is not a directory: {self.src}")
        if self.max_archive_depth < 1:
            raise ConfigError("max archive depth must be >= 1")
        if self.max_extracted_bytes < 1 or self.max_extracted_files < 1:
            raise ConfigError("archive extraction limits must be positive")


@dataclass(frozen=True)
class RescanConfig:
    sbom: Path
    out: Path
    cache: Path
    offline: bool = False
    skip_db_update: bool = False
    generated_at: str | None = None

    def validate(self) -> None:
        if not self.sbom.is_file():
            raise ConfigError(f"SBOM file does not exist: {self.sbom}")


def resolve_scan_paths(
    src: str | None,
    out: str | None,
    cache: str | None,
) -> tuple[Path, Path, Path]:
    resolved_src = Path(src) if src else _env_path("HEIMDALL_SRC", default_src())
    resolved_out = Path(out) if out else _env_path("HEIMDALL_OUT", default_out())
    resolved_cache = Path(cache) if cache else _env_path("HEIMDALL_CACHE", default_cache())
    return resolved_src, resolved_out, resolved_cache
