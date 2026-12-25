"""Best-effort direct vs transitive and runtime vs dev scope detection."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from heimdall.models import DependencyRelation, DependencyScope

MAVEN_NS = {"m": "http://maven.apache.org/POM/4.0.0"}


@dataclass
class ManifestIndex:
    direct: dict[str, set[str]] = field(default_factory=dict)
    development: dict[str, set[str]] = field(default_factory=dict)
    runtime: dict[str, set[str]] = field(default_factory=dict)

    def relation_for(self, package: str, source_path: str) -> DependencyRelation:
        key = package.lower()
        directs = self._lookup(self.direct, source_path)
        if key in directs:
            return "direct"
        if directs:
            return "transitive"
        return "unknown"

    def scope_for(self, package: str, source_path: str) -> DependencyScope:
        key = package.lower()
        if key in self._lookup(self.development, source_path):
            return "development"
        if key in self._lookup(self.runtime, source_path):
            return "runtime"
        if "test" in source_path.lower() or "dev" in Path(source_path).name.lower():
            return "development"
        return "unknown"

    def _lookup(self, table: dict[str, set[str]], source_path: str) -> set[str]:
        names: set[str] = set()
        source = source_path.replace("\\", "/")
        parent = str(Path(source).parent).replace("\\", "/")
        for manifest, packages in table.items():
            manifest_parent = str(Path(manifest).parent).replace("\\", "/")
            if manifest_parent in {parent, "."} or source.startswith(manifest_parent):
                names.update(packages)
        if not names:
            for packages in table.values():
                names.update(packages)
        return names


def _add(table: dict[str, set[str]], manifest: str, name: str) -> None:
    table.setdefault(manifest, set()).add(name.lower())


def _parse_pom(path: Path, display: str, index: ManifestIndex) -> None:
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return
    root = tree.getroot()
    deps = root.findall("m:dependencies/m:dependency", MAVEN_NS)
    if not deps:
        deps = root.findall("dependencies/dependency")
    for dep in deps:
        artifact = dep.findtext("m:artifactId", default="", namespaces=MAVEN_NS) or dep.findtext(
            "artifactId", default=""
        )
        group = dep.findtext("m:groupId", default="", namespaces=MAVEN_NS) or dep.findtext(
            "groupId", default=""
        )
        if not artifact:
            continue
        name = f"{group}:{artifact}" if group else artifact
        _add(index.direct, display, name)
        _add(index.direct, display, artifact)
        scope = (
            dep.findtext("m:scope", default="compile", namespaces=MAVEN_NS)
            or dep.findtext("scope", default="compile")
            or "compile"
        )
        if scope.lower() in {"test", "provided"}:
            _add(index.development, display, name)
            _add(index.development, display, artifact)
        else:
            _add(index.runtime, display, name)
            _add(index.runtime, display, artifact)


def _parse_package_json(path: Path, display: str, index: ManifestIndex) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(data, dict):
        return
    for section, scope_table in (
        ("dependencies", index.runtime),
        ("optionalDependencies", index.runtime),
        ("peerDependencies", index.runtime),
        ("devDependencies", index.development),
    ):
        block = data.get(section)
        if isinstance(block, dict):
            for name in block:
                _add(index.direct, display, str(name))
                _add(scope_table, display, str(name))


_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9_.-]+)")


def _parse_requirements(path: Path, display: str, index: ManifestIndex) -> None:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    dev_file = "dev" in path.name.lower() or "test" in path.name.lower()
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        match = _REQ_NAME.match(stripped)
        if not match:
            continue
        name = match.group(1)
        _add(index.direct, display, name)
        if dev_file:
            _add(index.development, display, name)
        else:
            _add(index.runtime, display, name)


def _parse_pyproject(path: Path, display: str, index: ManifestIndex) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    in_deps = False
    in_dev = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[project.optional-dependencies]") or stripped.startswith(
            "[tool.poetry.group.dev"
        ):
            in_deps = False
            in_dev = True
            continue
        if stripped.startswith("[project]") or stripped == "dependencies = [":
            in_deps = True
            in_dev = False
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            in_deps = stripped in {"[project]", "[tool.poetry.dependencies]"}
            in_dev = "dev" in stripped or "test" in stripped
            continue
        if stripped.startswith("dependencies") and "[" in stripped:
            in_deps = True
            continue
        match = re.search(r"[\"']([A-Za-z0-9_.-]+)", stripped)
        if not match:
            continue
        name = match.group(1)
        if name in {"python", "name", "version"}:
            continue
        if in_deps or in_dev:
            _add(index.direct, display, name)
            if in_dev:
                _add(index.development, display, name)
            else:
                _add(index.runtime, display, name)


def _parse_go_mod(path: Path, display: str, index: ManifestIndex) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    in_require = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_require = True
            continue
        if in_require and stripped == ")":
            in_require = False
            continue
        if stripped.startswith("require "):
            parts = stripped.split()
            if len(parts) >= 2:
                _add(index.direct, display, parts[1])
                _add(index.runtime, display, parts[1])
            continue
        if in_require and stripped and not stripped.startswith("//"):
            parts = stripped.split()
            if parts:
                _add(index.direct, display, parts[0])
                _add(index.runtime, display, parts[0])


def _parse_cargo(path: Path, display: str, index: ManifestIndex) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped.lower()
            continue
        if "dependencies" not in section:
            continue
        if "=" not in stripped or stripped.startswith("#"):
            continue
        name = stripped.split("=", 1)[0].strip()
        _add(index.direct, display, name)
        if "dev" in section:
            _add(index.development, display, name)
        else:
            _add(index.runtime, display, name)


def build_index(root: Path, manifests: list[str]) -> ManifestIndex:
    index = ManifestIndex()
    for display in manifests:
        path = root / display
        name = path.name.lower()
        if name == "pom.xml":
            _parse_pom(path, display, index)
        elif name == "package.json":
            _parse_package_json(path, display, index)
        elif name.startswith("requirements") and name.endswith(".txt"):
            _parse_requirements(path, display, index)
        elif name == "pyproject.toml":
            _parse_pyproject(path, display, index)
        elif name == "go.mod":
            _parse_go_mod(path, display, index)
        elif name == "cargo.toml":
            _parse_cargo(path, display, index)
    return index
