"""Static download-URL extraction and opt-in safe fetching."""

from __future__ import annotations

import hashlib
import re
import ssl
from dataclasses import dataclass
from http.client import HTTPMessage
from pathlib import Path
from typing import IO
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from heimdall.errors import DownloadSafetyError
from heimdall.ssrf import assert_safe_url

URL_RE = re.compile(r"https?://[^\s'\"\\)]+", re.IGNORECASE)
CHECKSUM_RE = re.compile(
    r"(sha256sum|sha256|checksum|Get-FileHash|shasum\s+-a\s+256)",
    re.IGNORECASE,
)
VERSION_RE = re.compile(
    r"(?:/|_|-|v)v?\d+\.\d+(?:\.\d+)?(?:[-._][A-Za-z0-9]+)?",
    re.IGNORECASE,
)
DIGEST_RE = re.compile(r"(?:sha256:|@sha256:)[A-Fa-f0-9]{64}")

DOCKERFILE_NAMES = {"dockerfile", "containerfile"}
SCRIPT_SUFFIXES = {".sh", ".bash", ".ps1", ".psm1"}


@dataclass(frozen=True)
class DownloadHit:
    source_path: str
    url: str
    tool: str
    follows_redirects: bool
    version_pinned: bool
    checksum_present: bool
    line_number: int
    snippet: str


@dataclass(frozen=True)
class FetchedDownload:
    hit: DownloadHit
    dest_path: Path
    sha256: str
    final_url: str
    bytes_written: int


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> Request | None:
        return None


def is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name in DOCKERFILE_NAMES or name.startswith("dockerfile.")


def is_script(path: Path) -> bool:
    return path.suffix.lower() in SCRIPT_SUFFIXES


def _line_follows_redirects(line: str, tool: str) -> bool:
    lowered = line.lower()
    if tool in {"wget", "add", "invoke-webrequest", "iwr", "invoke-restmethod"}:
        return True
    if tool == "curl":
        return bool(re.search(r"(^|\s)(-L|--location)(\s|$)", line))
    return "http" in lowered


def _detect_tool(line: str) -> str | None:
    lowered = line.lower()
    if re.search(r"\badd\s+https?://", lowered):
        return "add"
    if re.search(r"\bcurl(\.exe)?\b", lowered):
        return "curl"
    if re.search(r"\bwget\b", lowered):
        return "wget"
    if "invoke-webrequest" in lowered:
        return "invoke-webrequest"
    if re.search(r"\biwr\b", lowered):
        return "iwr"
    if "invoke-restmethod" in lowered:
        return "invoke-restmethod"
    return None


def extract_from_text(source_path: str, text: str) -> list[DownloadHit]:
    hits: list[DownloadHit] = []
    lines = text.splitlines()
    window_has_checksum = [False] * len(lines)
    for idx, _line in enumerate(lines):
        start = max(0, idx - 3)
        end = min(len(lines), idx + 4)
        nearby = "\n".join(lines[start:end])
        window_has_checksum[idx] = bool(CHECKSUM_RE.search(nearby))

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tool = _detect_tool(line)
        urls = URL_RE.findall(line)
        if not urls:
            continue
        if tool is None and not is_dockerfile(Path(source_path)):
            continue
        if tool is None:
            tool = "url"
        for url in urls:
            cleaned = url.rstrip(".,;\"'")
            pinned = bool(VERSION_RE.search(cleaned) or DIGEST_RE.search(cleaned))
            hits.append(
                DownloadHit(
                    source_path=source_path,
                    url=cleaned,
                    tool=tool,
                    follows_redirects=_line_follows_redirects(line, tool),
                    version_pinned=pinned,
                    checksum_present=window_has_checksum[idx],
                    line_number=idx + 1,
                    snippet=stripped[:240],
                )
            )
    hits.sort(key=lambda h: (h.source_path, h.line_number, h.url))
    return hits


def extract_from_file(path: Path, display_path: str) -> list[DownloadHit]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return extract_from_text(display_path, text)


def _read_limited(fp: IO[bytes], max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = fp.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise DownloadSafetyError(f"download exceeded size cap of {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def fetch_download(
    hit: DownloadHit,
    dest_dir: Path,
    *,
    max_bytes: int,
    max_redirects: int,
    timeout_sec: int,
) -> FetchedDownload:
    """Fetch a URL with manual redirect following and SSRF checks."""
    current = hit.url
    opener = build_opener(_NoRedirect)
    ssl.create_default_context()

    for _hop in range(max_redirects + 1):
        assert_safe_url(current)
        request = Request(current, headers={"User-Agent": "heimdall/1.0"})
        try:
            response = opener.open(request, timeout=timeout_sec)
        except HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                location = exc.headers.get("Location")
                if not location:
                    raise DownloadSafetyError(f"redirect without Location from {current}") from exc
                current = urljoin(current, location)
                continue
            raise DownloadSafetyError(f"download failed for {current}: HTTP {exc.code}") from exc
        except URLError as exc:
            raise DownloadSafetyError(f"download failed for {current}: {exc.reason}") from exc

        status = getattr(response, "status", 200)
        if status in {301, 302, 303, 307, 308}:
            location = response.headers.get("Location")
            response.close()
            if not location:
                raise DownloadSafetyError(f"redirect without Location from {current}")
            current = urljoin(current, location)
            continue

        data = _read_limited(response, max_bytes)
        response.close()
        digest = hashlib.sha256(data).hexdigest()
        parsed = urlparse(current)
        filename = Path(parsed.path).name or "download.bin"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{digest[:12]}-{filename}"
        dest.write_bytes(data)
        return FetchedDownload(
            hit=hit,
            dest_path=dest,
            sha256=digest,
            final_url=current,
            bytes_written=len(data),
        )

    raise DownloadSafetyError(f"exceeded max redirects ({max_redirects}) for {hit.url}")
