"""SSRF guard tests for --fetch-downloads."""

from __future__ import annotations

import pytest

from heimdall.errors import DownloadSafetyError
from heimdall.ssrf import assert_safe_url, hostname_blocked, is_blocked_ip


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.10",
        "172.16.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
    ],
)
def test_private_and_metadata_ips_blocked(address: str) -> None:
    assert is_blocked_ip(address) is True


def test_public_ip_allowed() -> None:
    assert is_blocked_ip("1.1.1.1") is False
    assert is_blocked_ip("8.8.8.8") is False


def test_blocked_hostnames() -> None:
    assert hostname_blocked("localhost") is True
    assert hostname_blocked("metadata.google.internal") is True
    assert hostname_blocked("foo.internal") is True
    assert hostname_blocked("example.com") is False


def test_assert_safe_url_rejects_localhost_and_file() -> None:
    with pytest.raises(DownloadSafetyError):
        assert_safe_url("http://127.0.0.1/secret")
    with pytest.raises(DownloadSafetyError):
        assert_safe_url("http://localhost/admin")
    with pytest.raises(DownloadSafetyError):
        assert_safe_url("file:///etc/passwd")
    with pytest.raises(DownloadSafetyError):
        assert_safe_url("http://user:pass@example.com/x")
    with pytest.raises(DownloadSafetyError):
        assert_safe_url("http://169.254.169.254/latest/meta-data")
