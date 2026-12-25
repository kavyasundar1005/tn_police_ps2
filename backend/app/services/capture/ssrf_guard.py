import ipaddress
import socket
from typing import List, Tuple
from urllib.parse import urlparse

from app.core.config import get_settings

BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata.internal"}
METADATA_IPS = {"169.254.169.254", "100.100.100.200", "fd00:ec2::254"}


class SSRFBlockedError(ValueError):
    """Raised when a URL fails connection-time SSRF validation."""


def is_ip_blocked(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if ip_str in METADATA_IPS:
        return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return False


def _is_demo_allowlisted(hostname: str) -> bool:
    settings = get_settings()
    if not settings.DEMO_ALLOWLIST_ENABLED:
        return False
    host = hostname.lower().rstrip(".")
    allowed = [
        d.strip().lower().rstrip(".")
        for d in settings.DEMO_ALLOWLIST_DOMAINS.split(",")
        if d.strip()
    ]
    if host.endswith(".test") and (not allowed or host in allowed or ".test" in allowed):
        return True
    return host in allowed


def validate_url_for_fetch(
    url: str,
    resolver=socket.getaddrinfo,
) -> Tuple[str, str, List[str]]:
    """Validate URL scheme, hostname, and resolved IPs.

    Returns (normalized_url, hostname, validated_ips).
    Protects against private/loopback/link-local/metadata SSRF and DNS rebinding.
    """
    if not url or not isinstance(url, str):
        raise SSRFBlockedError("Empty URL.")
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        raise SSRFBlockedError(f"Blocked URL scheme '{parsed.scheme}'. Only http/https are permitted.")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFBlockedError("URL has no hostname.")

    if _is_demo_allowlisted(hostname):
        return url.strip(), hostname, ["127.0.0.1"]

    if hostname in BLOCKED_HOSTNAMES:
        raise SSRFBlockedError(f"Blocked hostname '{hostname}'.")

    # Literal IP check
    try:
        ipaddress.ip_address(hostname)
        if is_ip_blocked(hostname):
            raise SSRFBlockedError(f"Blocked IP address '{hostname}'.")
        return url.strip(), hostname, [hostname]
    except ValueError:
        pass

    # DNS resolution check (catches hostnames resolving to internal/metadata IPs)
    try:
        infos = resolver(hostname, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    validated_ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        if is_ip_blocked(ip_str):
            raise SSRFBlockedError(f"Blocked DNS rebinding/internal IP '{ip_str}' for hostname '{hostname}'.")
        if ip_str not in validated_ips:
            validated_ips.append(ip_str)

    if not validated_ips:
        raise SSRFBlockedError(f"No valid public IP addresses resolved for '{hostname}'.")

    return url.strip(), hostname, validated_ips
