"""SSRF and private-address guards for opt-in download fetching."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from heimdall.errors import DownloadSafetyError

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "kubernetes",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
)

_BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("2001:db8::/32"),
)


def is_blocked_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return True
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return True
    if ip.is_reserved or ip.is_unspecified:
        return True
    return any(ip in network for network in _BLOCKED_NETWORKS)


def hostname_blocked(hostname: str) -> bool:
    host = hostname.strip(".").lower()
    if host in BLOCKED_HOSTNAMES:
        return True
    return host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal")


def resolve_and_check(hostname: str) -> list[str]:
    if hostname_blocked(hostname):
        raise DownloadSafetyError(f"blocked hostname: {hostname}")
    try:
        ipaddress.ip_address(hostname)
        candidates = [hostname]
    except ValueError:
        try:
            infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise DownloadSafetyError(f"could not resolve host {hostname}: {exc}") from exc
        candidates = sorted({str(item[4][0]) for item in infos})
    if not candidates:
        raise DownloadSafetyError(f"no addresses resolved for {hostname}")
    blocked = [addr for addr in candidates if is_blocked_ip(addr)]
    if blocked:
        raise DownloadSafetyError(
            f"host {hostname} resolves to blocked address(es): {', '.join(blocked)}"
        )
    return candidates


def assert_safe_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise DownloadSafetyError(f"unsupported URL scheme: {parsed.scheme or '(none)'}")
    if parsed.username or parsed.password:
        raise DownloadSafetyError("URLs with embedded credentials are not allowed")
    hostname = parsed.hostname
    if not hostname:
        raise DownloadSafetyError("URL is missing a hostname")
    resolve_and_check(hostname)
