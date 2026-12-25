"""Opt-in fetch path uses the SSRF guard before any network I/O."""

from __future__ import annotations

from pathlib import Path

import pytest

from heimdall.downloads import DownloadHit, fetch_download
from heimdall.errors import DownloadSafetyError


def test_fetch_blocks_private_url(tmp_path: Path) -> None:
    hit = DownloadHit(
        source_path="Dockerfile",
        url="http://127.0.0.1/payload.bin",
        tool="curl",
        follows_redirects=False,
        version_pinned=False,
        checksum_present=False,
        line_number=1,
        snippet="curl http://127.0.0.1/payload.bin",
    )
    with pytest.raises(DownloadSafetyError):
        fetch_download(hit, tmp_path, max_bytes=1024, max_redirects=3, timeout_sec=2)
