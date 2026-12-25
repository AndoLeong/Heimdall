"""CLI parsing tests."""

from __future__ import annotations

from heimdall.cli import _normalize_argv, build_parser


def test_default_command_is_scan() -> None:
    assert _normalize_argv([]) == ["scan"]
    assert _normalize_argv(["--offline"]) == ["scan", "--offline"]
    assert _normalize_argv(["rescan-sbom", "sbom.cdx.json"])[0] == "rescan-sbom"


def test_scan_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["scan", "--fetch-downloads", "--pull-base-images", "--image", "alpine:3.20"]
    )
    assert args.fetch_downloads is True
    assert args.pull_base_images is True
    assert args.images == ["alpine:3.20"]
