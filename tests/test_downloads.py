"""Download URL extractor tests."""

from __future__ import annotations

from heimdall.downloads import extract_from_text


def test_dockerfile_add_and_curl_flags() -> None:
    text = """
FROM alpine:3.20
ADD https://example.com/tool-1.2.3.tar.gz /opt/tool.tgz
RUN curl -L https://cdn.example.com/install.sh | sh
RUN wget https://example.com/latest/app
RUN curl https://example.com/pinned/v2.0.1/app && sha256sum -c SHA256SUMS
"""
    hits = extract_from_text("Dockerfile", text)
    by_url = {hit.url: hit for hit in hits}
    add = by_url["https://example.com/tool-1.2.3.tar.gz"]
    assert add.tool == "add"
    assert add.follows_redirects is True
    assert add.version_pinned is True
    curl = by_url["https://cdn.example.com/install.sh"]
    assert curl.tool == "curl"
    assert curl.follows_redirects is True
    assert curl.version_pinned is False
    wget = by_url["https://example.com/latest/app"]
    assert wget.tool == "wget"
    assert wget.follows_redirects is True
    pinned = by_url["https://example.com/pinned/v2.0.1/app"]
    assert pinned.follows_redirects is False
    assert pinned.version_pinned is True
    assert pinned.checksum_present is True


def test_powershell_invoke_webrequest() -> None:
    text = """
Invoke-WebRequest -Uri https://example.com/pkg.zip -OutFile pkg.zip
Get-FileHash pkg.zip -Algorithm SHA256
"""
    hits = extract_from_text("setup.ps1", text)
    assert len(hits) == 1
    hit = hits[0]
    assert hit.tool == "invoke-webrequest"
    assert hit.follows_redirects is True
    assert hit.checksum_present is True


def test_comments_are_ignored() -> None:
    text = "# curl -L https://example.com/secret\n echo ok\n"
    assert extract_from_text("build.sh", text) == []
