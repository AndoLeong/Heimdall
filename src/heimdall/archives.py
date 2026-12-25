"""Safe nested archive extraction with zip-bomb and path-traversal guards."""

from __future__ import annotations

import os
import tarfile
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from heimdall.errors import ArchiveSafetyError

ARCHIVE_SUFFIXES = (
    ".tar.gz",
    ".tgz",
    ".tar",
    ".zip",
    ".jar",
    ".war",
    ".ear",
    ".whl",
)

ZIP_LIKE_SUFFIXES = (".zip", ".jar", ".war", ".ear", ".whl")


@dataclass
class ExtractLimits:
    max_depth: int
    max_bytes: int
    max_files: int


@dataclass
class ExtractStats:
    files: int = 0
    bytes: int = 0


@dataclass
class ExtractedArchive:
    source_display: str
    extract_root: Path
    nested_prefix: str
    is_image_tar: bool = False


@dataclass
class ArchiveExtractionResult:
    archives: list[ExtractedArchive] = field(default_factory=list)
    safety_events: list[str] = field(default_factory=list)
    stats: ExtractStats = field(default_factory=ExtractStats)


def is_archive_name(name: str) -> bool:
    lower = name.lower()
    return any(lower.endswith(suffix) for suffix in ARCHIVE_SUFFIXES)


def looks_like_zip(path: Path) -> bool:
    lower = path.name.lower()
    if any(lower.endswith(suffix) for suffix in ZIP_LIKE_SUFFIXES):
        return True
    try:
        return zipfile.is_zipfile(path)
    except OSError:
        return False


def looks_like_tar(path: Path) -> bool:
    lower = path.name.lower()
    if lower.endswith((".tar", ".tar.gz", ".tgz")):
        return True
    try:
        return tarfile.is_tarfile(path)
    except OSError:
        return False


def is_docker_save_tar(path: Path) -> bool:
    if not looks_like_tar(path):
        return False
    try:
        with tarfile.open(path, "r:*") as archive:
            names = {member.name.lstrip("./") for member in archive.getmembers()}
    except (tarfile.TarError, OSError):
        return False
    if "manifest.json" in names and (
        "repositories" in names or any(n.endswith("/layer.tar") or n == "layer.tar" for n in names)
    ):
        return True
    return "oci-layout" in names and "index.json" in names


def _is_within(base: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def safe_destination(base: Path, member_name: str) -> Path:
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("../") or "/../" in f"/{normalized}/":
        raise ArchiveSafetyError(f"path traversal blocked: {member_name}")
    dest = (base / normalized).resolve()
    if not _is_within(base, dest):
        raise ArchiveSafetyError(f"path traversal blocked: {member_name}")
    return dest


def _check_limits(stats: ExtractStats, limits: ExtractLimits, add_bytes: int) -> None:
    if stats.files + 1 > limits.max_files:
        raise ArchiveSafetyError(f"archive file-count limit exceeded ({limits.max_files} files)")
    if stats.bytes + add_bytes > limits.max_bytes:
        raise ArchiveSafetyError(
            f"archive extracted-size limit exceeded ({limits.max_bytes} bytes)"
        )


def _write_file(dest: Path, data: bytes, stats: ExtractStats, limits: ExtractLimits) -> None:
    _check_limits(stats, limits, len(data))
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    stats.files += 1
    stats.bytes += len(data)


def _extract_zip(
    archive_path: Path,
    dest: Path,
    stats: ExtractStats,
    limits: ExtractLimits,
) -> None:
    with zipfile.ZipFile(archive_path) as zf:
        for info in zf.infolist():
            name = info.filename
            if name.endswith("/"):
                target = safe_destination(dest, name)
                target.mkdir(parents=True, exist_ok=True)
                continue
            # Unix symlink stored in external_attr high bits.
            is_symlink = (info.external_attr >> 16) & 0o170000 == 0o120000
            target = safe_destination(dest, name)
            data = zf.read(info)
            if is_symlink:
                link_target = data.decode("utf-8", errors="replace")
                resolved = (target.parent / link_target).resolve()
                if not _is_within(dest, resolved):
                    raise ArchiveSafetyError(f"symlink escape blocked: {name} -> {link_target}")
                _check_limits(stats, limits, len(data))
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                target.symlink_to(link_target)
                stats.files += 1
                stats.bytes += len(data)
                continue
            _write_file(target, data, stats, limits)


def _extract_tar(
    archive_path: Path,
    dest: Path,
    stats: ExtractStats,
    limits: ExtractLimits,
) -> None:
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            target = safe_destination(dest, member.name)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if member.issym() or member.islnk():
                link_target = member.linkname
                if member.issym():
                    resolved = (target.parent / link_target).resolve()
                else:
                    resolved = (dest / link_target).resolve()
                if not _is_within(dest, resolved):
                    raise ArchiveSafetyError(
                        f"symlink escape blocked: {member.name} -> {link_target}"
                    )
                _check_limits(stats, limits, 0)
                target.parent.mkdir(parents=True, exist_ok=True)
                if member.issym():
                    if target.exists() or target.is_symlink():
                        target.unlink()
                    target.symlink_to(link_target)
                else:
                    if not resolved.exists():
                        raise ArchiveSafetyError(f"hardlink target missing: {link_target}")
                    if target.exists():
                        target.unlink()
                    os.link(resolved, target)
                stats.files += 1
                continue
            if not member.isfile():
                continue
            extracted = tf.extractfile(member)
            data = extracted.read() if extracted is not None else b""
            _write_file(target, data, stats, limits)


def extract_one(
    archive_path: Path,
    dest: Path,
    stats: ExtractStats,
    limits: ExtractLimits,
) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if looks_like_zip(archive_path):
        _extract_zip(archive_path, dest, stats, limits)
        return
    if looks_like_tar(archive_path):
        _extract_tar(archive_path, dest, stats, limits)
        return
    raise ArchiveSafetyError(f"unsupported archive type: {archive_path}")


def map_extracted_path(nested_prefix: str, extract_root: Path, found: Path) -> str:
    relative = found.resolve().relative_to(extract_root.resolve()).as_posix()
    if relative == ".":
        return nested_prefix
    return f"{nested_prefix}!/{relative}"


def discover_archives(root: Path, skip_dirs: Iterable[str]) -> list[Path]:
    skip = set(skip_dirs)
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if is_archive_name(filename) or is_docker_save_tar(path):
                found.append(path)
    return found


def extract_nested(
    src_root: Path,
    work_root: Path,
    archive_paths: list[Path],
    limits: ExtractLimits,
) -> ArchiveExtractionResult:
    result = ArchiveExtractionResult()
    queue: list[tuple[Path, str, int]] = []
    for archive in archive_paths:
        display = archive.resolve().relative_to(src_root.resolve()).as_posix()
        queue.append((archive, display, 1))

    index = 0
    while queue:
        archive_path, display, depth = queue.pop(0)
        if depth > limits.max_depth:
            result.safety_events.append(
                f"max nesting depth {limits.max_depth} reached at {display}"
            )
            continue
        if is_docker_save_tar(archive_path):
            result.archives.append(
                ExtractedArchive(
                    source_display=display,
                    extract_root=archive_path,
                    nested_prefix=display,
                    is_image_tar=True,
                )
            )
            continue
        dest = work_root / f"extract-{index:04d}"
        index += 1
        try:
            extract_one(archive_path, dest, result.stats, limits)
        except ArchiveSafetyError as exc:
            result.safety_events.append(f"{display}: {exc}")
            continue
        except (OSError, tarfile.TarError, zipfile.BadZipFile) as exc:
            result.safety_events.append(f"{display}: failed to extract ({exc})")
            continue
        result.archives.append(
            ExtractedArchive(
                source_display=display,
                extract_root=dest,
                nested_prefix=display,
                is_image_tar=False,
            )
        )
        nested = discover_archives(dest, skip_dirs=())
        for child in nested:
            child_rel = child.resolve().relative_to(dest.resolve()).as_posix()
            child_display = f"{display}!/{child_rel}"
            queue.append((child, child_display, depth + 1))
    return result
