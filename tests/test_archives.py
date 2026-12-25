"""Archive extraction safety tests."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from heimdall.archives import (
    ExtractLimits,
    ExtractStats,
    extract_nested,
    extract_one,
    is_docker_save_tar,
    safe_destination,
)
from heimdall.errors import ArchiveSafetyError


def _limits(**overrides: int) -> ExtractLimits:
    values = {"max_depth": 5, "max_bytes": 1024 * 1024, "max_files": 100}
    values.update(overrides)
    return ExtractLimits(**values)


def test_safe_destination_blocks_zip_slip(tmp_path: Path) -> None:
    with pytest.raises(ArchiveSafetyError, match="path traversal"):
        safe_destination(tmp_path, "../escape.txt")
    with pytest.raises(ArchiveSafetyError, match="path traversal"):
        safe_destination(tmp_path, "/abs.txt")


def test_zip_slip_member_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "slip.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../outside.txt", "nope")
    dest = tmp_path / "out"
    with pytest.raises(ArchiveSafetyError, match="path traversal"):
        extract_one(archive, dest, ExtractStats(), _limits())
    assert not (tmp_path / "outside.txt").exists()


def test_tar_symlink_escape_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "link.tar"
    with tarfile.open(archive, "w") as tf:
        info = tarfile.TarInfo(name="escape")
        info.type = tarfile.SYMTYPE
        info.linkname = "../outside"
        tf.addfile(info)
    dest = tmp_path / "out"
    with pytest.raises(ArchiveSafetyError, match="symlink escape"):
        extract_one(archive, dest, ExtractStats(), _limits())


def test_zip_symlink_escape_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "link.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        info = zipfile.ZipInfo("escape")
        info.external_attr = 0o120777 << 16
        zf.writestr(info, "../outside")
    dest = tmp_path / "out"
    with pytest.raises(ArchiveSafetyError, match="symlink escape"):
        extract_one(archive, dest, ExtractStats(), _limits())


def test_file_count_limit(tmp_path: Path) -> None:
    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("a.txt", "a")
        zf.writestr("b.txt", "b")
    dest = tmp_path / "out"
    with pytest.raises(ArchiveSafetyError, match="file-count"):
        extract_one(archive, dest, ExtractStats(), _limits(max_files=1))


def test_extracted_size_limit(tmp_path: Path) -> None:
    archive = tmp_path / "big.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("blob.bin", b"x" * 50)
    dest = tmp_path / "out"
    with pytest.raises(ArchiveSafetyError, match="extracted-size"):
        extract_one(archive, dest, ExtractStats(), _limits(max_bytes=10))


def test_nested_depth_limit_and_path_mapping(tmp_path: Path) -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("lib/foo.txt", "hello")
    inner_bytes = inner.getvalue()

    mid = io.BytesIO()
    with zipfile.ZipFile(mid, "w") as zf:
        zf.writestr("lib/foo.jar", inner_bytes)
    mid_bytes = mid.getvalue()

    outer = tmp_path / "src" / "vendor"
    outer.mkdir(parents=True)
    archive = outer / "app.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("nested.zip", mid_bytes)

    src = tmp_path / "src"
    work = tmp_path / "work"
    result = extract_nested(src, work, [archive], _limits(max_depth=2))
    displays = [item.source_display for item in result.archives]
    assert "vendor/app.zip" in displays
    assert "vendor/app.zip!/nested.zip" in displays
    # Depth 3 jar should be refused.
    assert any("max nesting depth" in event for event in result.safety_events)


def test_nested_extract_maps_inner_files(tmp_path: Path) -> None:
    jar = io.BytesIO()
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
    src = tmp_path / "src"
    src.mkdir()
    archive = src / "app.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("lib/foo.jar", jar.getvalue())
    result = extract_nested(src, tmp_path / "work", [archive], _limits())
    prefixes = {item.nested_prefix for item in result.archives}
    assert "app.zip" in prefixes
    assert "app.zip!/lib/foo.jar" in prefixes
    jar_extract = next(item for item in result.archives if item.nested_prefix.endswith("foo.jar"))
    assert (jar_extract.extract_root / "META-INF" / "MANIFEST.MF").is_file()


def test_docker_save_tar_detected(tmp_path: Path) -> None:
    archive = tmp_path / "image.tar"
    with tarfile.open(archive, "w") as tf:
        manifest = tarfile.TarInfo("manifest.json")
        payload = b'[{"Config":"config.json","Layers":["layer.tar"]}]'
        manifest.size = len(payload)
        tf.addfile(manifest, io.BytesIO(payload))
        repos = tarfile.TarInfo("repositories")
        repos.size = 2
        tf.addfile(repos, io.BytesIO(b"{}"))
        layer = tarfile.TarInfo("layer.tar")
        layer.size = 0
        tf.addfile(layer, io.BytesIO(b""))
    assert is_docker_save_tar(archive)
