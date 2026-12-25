"""Discovery and Dockerfile metadata tests."""

from __future__ import annotations

from pathlib import Path

from heimdall.discovery import discover, parse_expose_ports, parse_from_images
from heimdall.manifests import build_index


def test_parse_from_and_expose() -> None:
    text = """
FROM --platform=linux/amd64 python:3.12-slim AS build
FROM scratch
EXPOSE 8080/tcp 9090
"""
    assert parse_from_images(text) == ["python:3.12-slim"]
    assert parse_expose_ports(text) == [8080, 9090]


def test_discover_multi_ecosystem(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        """
        <project>
          <dependencies>
            <dependency>
              <groupId>org.apache.logging.log4j</groupId>
              <artifactId>log4j-core</artifactId>
              <version>2.14.1</version>
            </dependency>
          </dependencies>
        </project>
        """,
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.18\nEXPOSE 80\n", encoding="utf-8")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "app.zip").write_bytes(b"PK\x03\x04not-a-real-zip")
    result = discover(tmp_path)
    assert "pom.xml" in result.manifests
    assert "requirements.txt" in result.manifests
    assert "Dockerfile" in result.dockerfiles
    assert "vendor/app.zip" in result.archive_displays
    assert "alpine:3.18" in result.base_images
    assert 80 in result.exposed_ports
    assert "maven" in result.ecosystems
    assert "python" in result.ecosystems


def test_direct_dependency_index(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"lodash": "4.17.20"}, "devDependencies": {"mocha": "10.0.0"}}',
        encoding="utf-8",
    )
    index = build_index(tmp_path, ["package.json"])
    assert index.relation_for("lodash", "package-lock.json") == "direct"
    assert index.relation_for("minimist", "package-lock.json") == "transitive"
    assert index.scope_for("mocha", "package.json") == "development"
    assert index.scope_for("lodash", "package.json") == "runtime"
