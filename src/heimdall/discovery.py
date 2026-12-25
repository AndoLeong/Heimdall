"""Discover manifests, lockfiles, Dockerfiles, scripts, and archives."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from heimdall.archives import discover_archives, is_docker_save_tar
from heimdall.downloads import is_dockerfile, is_script

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        ".tox",
    }
)

MANIFEST_NAMES = frozenset(
    {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "requirements.txt",
        "requirements-dev.txt",
        "pyproject.toml",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.mod",
        "go.sum",
        "cargo.toml",
        "cargo.lock",
        "packages.config",
        "packages.lock.json",
        "composer.json",
        "composer.lock",
        "gemfile",
        "gemfile.lock",
    }
)

MANIFEST_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".nuspec")

FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)",
    re.IGNORECASE | re.MULTILINE,
)
EXPOSE_RE = re.compile(r"^\s*EXPOSE\s+(.+)$", re.IGNORECASE | re.MULTILINE)


@dataclass
class DiscoveryResult:
    manifests: list[str] = field(default_factory=list)
    dockerfiles: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    archives: list[Path] = field(default_factory=list)
    archive_displays: list[str] = field(default_factory=list)
    base_images: list[str] = field(default_factory=list)
    exposed_ports: list[int] = field(default_factory=list)
    ecosystems: list[str] = field(default_factory=list)


def _display(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def _ecosystem_for(path: Path) -> str | None:
    name = path.name.lower()
    mapping = {
        "pom.xml": "maven",
        "build.gradle": "gradle",
        "build.gradle.kts": "gradle",
        "requirements.txt": "python",
        "pyproject.toml": "python",
        "pipfile": "python",
        "pipfile.lock": "python",
        "poetry.lock": "python",
        "package.json": "node",
        "package-lock.json": "node",
        "yarn.lock": "node",
        "pnpm-lock.yaml": "node",
        "go.mod": "go",
        "go.sum": "go",
        "cargo.toml": "rust",
        "cargo.lock": "rust",
        "packages.config": "dotnet",
        "packages.lock.json": "dotnet",
        "composer.json": "php",
        "gemfile": "ruby",
        "gemfile.lock": "ruby",
    }
    if name in mapping:
        return mapping[name]
    if name.endswith(MANIFEST_SUFFIXES):
        return "dotnet"
    if is_dockerfile(path):
        return "docker"
    return None


def parse_expose_ports(text: str) -> list[int]:
    ports: set[int] = set()
    for match in EXPOSE_RE.finditer(text):
        for token in match.group(1).split():
            raw = token.split("/")[0]
            if raw.isdigit():
                ports.add(int(raw))
    return sorted(ports)


def parse_from_images(text: str) -> list[str]:
    images: list[str] = []
    seen: set[str] = set()
    for match in FROM_RE.finditer(text):
        image = match.group(1).strip()
        if image.lower() in {"scratch"} or image.startswith("$"):
            continue
        if image not in seen:
            seen.add(image)
            images.append(image)
    return images


def discover(root: Path) -> DiscoveryResult:
    result = DiscoveryResult()
    ecosystems: set[str] = set()
    ports: set[int] = set()
    images: list[str] = []
    image_seen: set[str] = set()

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            display = _display(root, path)
            lower = filename.lower()
            eco = _ecosystem_for(path)
            if eco:
                ecosystems.add(eco)
            if lower in MANIFEST_NAMES or lower.endswith(MANIFEST_SUFFIXES):
                result.manifests.append(display)
            if is_dockerfile(path):
                result.dockerfiles.append(display)
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
                for port in parse_expose_ports(text):
                    ports.add(port)
                for image in parse_from_images(text):
                    if image not in image_seen:
                        image_seen.add(image)
                        images.append(image)
            if is_script(path):
                result.scripts.append(display)

    archives = discover_archives(root, SKIP_DIRS)
    # Include docker-save tarballs that may not match suffix heuristics.
    extra: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if path not in archives and is_docker_save_tar(path):
                extra.append(path)
    archives = sorted({*archives, *extra}, key=lambda p: _display(root, p))

    result.archives = archives
    result.archive_displays = [_display(root, p) for p in archives]
    result.base_images = images
    result.exposed_ports = sorted(ports)
    result.ecosystems = sorted(ecosystems)
    result.manifests.sort()
    result.dockerfiles.sort()
    result.scripts.sort()
    return result
