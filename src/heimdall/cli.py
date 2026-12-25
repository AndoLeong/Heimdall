"""Heimdall command-line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from heimdall import __version__
from heimdall.config import RescanConfig, ScanConfig, resolve_scan_paths
from heimdall.errors import HeimdallError
from heimdall.pipeline import run_rescan, run_scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="heimdall",
        description=(
            "Folder-first SBOM and CVE scanner. Default scan reads the source tree only "
            "and does not pull images or follow download URLs."
        ),
    )
    parser.add_argument("--version", action="version", version=f"heimdall {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan a source folder (default command)")
    _add_common(scan)
    scan.add_argument("--src", help="Source folder (default: /src if mounted, else cwd)")
    scan.add_argument(
        "--fetch-downloads",
        action="store_true",
        help="Follow redirected download URLs into scratch space and scan the artifacts",
    )
    scan.add_argument(
        "--image",
        action="append",
        default=[],
        dest="images",
        help="Scan a container image reference (repeatable, opt-in pull)",
    )
    scan.add_argument(
        "--pull-base-images",
        action="store_true",
        help="Extract FROM images from discovered Dockerfiles and scan them with Trivy",
    )

    rescan = sub.add_parser(
        "rescan-sbom",
        help="Re-check an existing CycloneDX SBOM against the current CVE database",
    )
    _add_common(rescan)
    rescan.add_argument("sbom", help="Path to sbom.cdx.json")
    return parser


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--out",
        help="Output directory (default: /out if mounted, else ./heimdall-out)",
    )
    parser.add_argument(
        "--cache",
        help="Cache directory (default: /cache if mounted, else user cache)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Do not refresh Trivy DB or KEV/EPSS feeds; use caches only",
    )
    parser.add_argument(
        "--skip-db-update",
        action="store_true",
        help="Skip Trivy DB download and use the cached database",
    )


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    args = list(argv)
    if not args:
        return ["scan"]
    if args[0] in {"-h", "--help", "--version"}:
        return args
    if args[0] not in {"scan", "rescan-sbom"}:
        return ["scan", *args]
    return args


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    parsed = parser.parse_args(_normalize_argv(raw))
    try:
        if parsed.command == "rescan-sbom":
            src_unused, out, cache = resolve_scan_paths(None, parsed.out, parsed.cache)
            _ = src_unused
            config = RescanConfig(
                sbom=Path(parsed.sbom),
                out=out,
                cache=cache,
                offline=parsed.offline,
                skip_db_update=parsed.skip_db_update,
            )
            result = run_rescan(config)
        else:
            src, out, cache = resolve_scan_paths(
                getattr(parsed, "src", None),
                parsed.out,
                parsed.cache,
            )
            config_scan = ScanConfig(
                src=src,
                out=out,
                cache=cache,
                fetch_downloads=bool(getattr(parsed, "fetch_downloads", False)),
                images=tuple(getattr(parsed, "images", []) or []),
                pull_base_images=bool(getattr(parsed, "pull_base_images", False)),
                offline=parsed.offline,
                skip_db_update=parsed.skip_db_update,
            )
            result = run_scan(config_scan)
    except HeimdallError as exc:
        print(f"heimdall: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("heimdall: interrupted", file=sys.stderr)
        return 130
    except OSError as exc:
        print(f"heimdall: {exc}", file=sys.stderr)
        return 2

    summary = result["summary"]
    print(
        f"Heimdall scan complete: {result['finding_count']} findings, posture={summary['posture']}"
    )
    return 0
