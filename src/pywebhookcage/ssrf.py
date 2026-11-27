"""Strict outbound webhook URL validation against SSRF bypasses."""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Callable, Iterable, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

from .errors import WebhookCageError

MAX_URL_LENGTH = 2048
MAX_HOST_LENGTH = 253
MAX_RESOLVED_ADDRESSES = 32

_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_NUMERICISH_RE = re.compile(r"\A(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*\Z")
_BLOCKED_HOSTNAMES = frozenset(
    (
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
    )
)
_BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".test",
    ".invalid",
)
_IPV4_NON_GLOBAL_NETWORKS = tuple(
    ipaddress.IPv4Network(value)
    for value in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "240.0.0.0/4",
    )
)
_IPV4_NON_GLOBAL_EXCEPTIONS = (
    ipaddress.IPv4Network("192.0.0.9/32"),
    ipaddress.IPv4Network("192.0.0.10/32"),
)
_IPV6_NON_GLOBAL_NETWORKS = tuple(
    ipaddress.IPv6Network(value)
    for value in (
        "::1/128",
        "::/128",
        "::ffff:0:0/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "fc00::/7",
        "fe80::/10",
    )
)
_IPV6_NON_GLOBAL_EXCEPTIONS = tuple(
    ipaddress.IPv6Network(value)
    for value in (
        "2001:1::1/128",
        "2001:1::2/128",
        "2001:3::/32",
        "2001:4:112::/48",
        "2001:20::/28",
        "2001:30::/28",
    )
)
_TRANSITIONAL_IPV6_NETWORKS = tuple(
    ipaddress.IPv6Network(value)
    for value in (
        "::/96",
        "::ffff:0:0/96",
        "::ffff:0:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2001::/32",
        "2002::/16",
    )
)
_ISATAP_INTERFACE_PREFIXES = frozenset((0x00005EFE, 0x02005EFE))


@dataclass(frozen=True)
class URLValidationResult:
    """Validated URL metadata. ``addresses`` is empty when DNS is disabled."""

    url: str
    scheme: str
    host: str
    port: int
    addresses: Tuple[str, ...]

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "addresses": list(self.addresses),
        }


def _error(code: str, message: str) -> WebhookCageError:
    return WebhookCageError(code, message)


def _reject_control_or_unicode(url: str) -> None:
    for char in url:
        code = ord(char)
        if code <= 0x20 or code == 0x7F:
            raise _error("invalid_url", "URL contains whitespace or a control character")
        if code > 0x7E:
            raise _error("invalid_url", "URL must be ASCII; internationalized hostnames are not auto-converted")


def _parse_ip(host: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _transitional_ipv6(ip: ipaddress.IPv6Address) -> bool:
    if int(ip) in (0, 1):
        return False
    if ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None:
        return True
    if any(ip in network for network in _TRANSITIONAL_IPV6_NETWORKS):
        return True
    interface_id = int(ip) & 0xFFFFFFFFFFFFFFFF
    return (interface_id >> 32) in _ISATAP_INTERFACE_PREFIXES


def _registry_exception(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in network for network in _IPV4_NON_GLOBAL_EXCEPTIONS)
    return any(ip in network for network in _IPV6_NON_GLOBAL_EXCEPTIONS)


def _registry_non_global(ip: ipaddress._BaseAddress) -> bool:
    if _registry_exception(ip):
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in network for network in _IPV4_NON_GLOBAL_NETWORKS)
    return any(ip in network for network in _IPV6_NON_GLOBAL_NETWORKS)


def validate_ip_address(value: object) -> ipaddress._BaseAddress:
    """Validate that an IP literal is globally routable and not transitional."""
    if isinstance(value, str):
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            raise _error("invalid_ip", "IP address literal is malformed")
    elif isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip = value
    else:
        raise _error("invalid_ip", "IP address must be text or an ipaddress object")

    if isinstance(ip, ipaddress.IPv6Address) and _transitional_ipv6(ip):
        raise _error("transitional_ip", "IPv4-transitional IPv6 addresses are not allowed")
    if ip.is_unspecified:
        raise _error("non_global_ip", "unspecified IP addresses are not allowed")
    if ip.is_loopback:
        raise _error("non_global_ip", "loopback IP addresses are not allowed")
    if ip.is_link_local:
        raise _error("non_global_ip", "link-local and metadata IP addresses are not allowed")
    if ip.is_multicast:
        raise _error("non_global_ip", "multicast IP addresses are not allowed")
    if _registry_non_global(ip):
        raise _error("non_global_ip", "IP address is not globally routable")
    if ip.is_reserved:
        raise _error("non_global_ip", "reserved IP addresses are not allowed")
    if not ip.is_global and not _registry_exception(ip):
        raise _error("non_global_ip", "IP address is not globally routable")
    return ip


def _validate_hostname(host: str) -> str:
    if not host:
        raise _error("invalid_host", "URL host is empty")
    if len(host) > MAX_HOST_LENGTH:
        raise _error("invalid_host", "URL host exceeds the DNS length limit")
    if host.endswith("."):
        raise _error("invalid_host", "trailing-dot hostnames are not accepted")
    lowered = host.lower()
    if lowered in _BLOCKED_HOSTNAMES:
        raise _error("blocked_host", "host is a loopback or cloud metadata hostname")
    if any(lowered.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
        raise _error("blocked_host", "host uses a local, internal, or non-routable suffix")
    labels = lowered.split(".")
    if len(labels) < 2:
        raise _error("blocked_host", "single-label hostnames are not valid outbound webhook targets")
    for label in labels:
        if not label or len(label) > 63 or not _LABEL_RE.match(label):
            raise _error("invalid_host", "host contains an invalid DNS label")
    if "_" in lowered or "%" in lowered or ":" in lowered or "@" in lowered:
        raise _error("invalid_host", "host contains an invalid authority character")
    return lowered


def _reject_numeric_hostname_bypass(host: str) -> None:
    """Reject decimal, octal, hex, and short-form IPv4 written as a hostname."""
    lowered = host.lower()
    if _NUMERICISH_RE.match(lowered):
        raise _error("invalid_ip", "non-canonical numeric IPv4 host forms are not allowed")


def _normalize_policy_host(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _error("invalid_policy", field + " entries must be non-empty strings")
    host = value.strip().lower()
    if host.startswith("*.") or "*" in host or "/" in host or "@" in host or ":" in host:
        raise _error("invalid_policy", field + " entries must be plain hostnames or IPs")
    if host.endswith("."):
        raise _error("invalid_policy", field + " entries must not use a trailing dot")
    if _parse_ip(host) is not None:
        return host
    try:
        return _validate_hostname(host)
    except WebhookCageError:
        raise _error("invalid_policy", field + " entries must be valid hostnames or IPs")


def _host_policy_allows(host: str, exact: Sequence[str], suffixes: Sequence[str]) -> bool:
    if host in exact:
        return True
    for suffix in suffixes:
        if host == suffix or host.endswith("." + suffix):
            return True
    return False


def _default_resolver(host: str) -> Iterable[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    values = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            values.append(str(sockaddr[0]))
    return values


def _resolve_host(host: str, resolver: Optional[Callable[[str], Iterable[object]]]) -> Tuple[str, ...]:
    if _parse_ip(host) is not None:
        return (str(validate_ip_address(host)),)
    resolve = resolver if resolver is not None else _default_resolver
    try:
        raw_values = list(resolve(host))
    except WebhookCageError:
        raise
    except Exception:
        raise _error("dns_resolution", "host could not be resolved for validation")
    if not raw_values:
        raise _error("dns_resolution", "host resolved to no addresses")
    if len(raw_values) > MAX_RESOLVED_ADDRESSES:
        raise _error("dns_resolution", "host resolved to too many addresses")
    validated = []
    seen = set()
    for value in raw_values:
        ip = validate_ip_address(value)
        rendered = str(ip)
        if rendered not in seen:
            seen.add(rendered)
            validated.append(rendered)
    return tuple(validated)


def validate_webhook_url(
    url: object,
    *,
    allow_http: bool = False,
    allowed_hosts: Optional[Sequence[str]] = None,
    allowed_suffixes: Optional[Sequence[str]] = None,
    resolve: bool = True,
    resolver: Optional[Callable[[str], Iterable[object]]] = None,
) -> URLValidationResult:
    """Validate an outbound webhook URL and return canonical metadata.

    The secure default accepts HTTPS only, rejects credentials, fragments,
    non-canonical IP notation, local hostnames, private or non-global IP
    addresses, and resolves DNS names so every returned address is validated.
    ``allowed_hosts`` requires an exact host match. ``allowed_suffixes`` uses
    a dot-boundary match, so ``evil-example.com`` and ``example.com.evil.net``
    never satisfy a policy for ``example.com``.

    DNS validation is necessary but not sufficient against rebinding. A safe
    HTTP client must connect to the validated address or re-validate at connect
    time; this function validates policy and the presently resolved answer.
    """
    if not isinstance(url, str):
        raise _error("invalid_url", "URL must be a string")
    if not url or len(url) > MAX_URL_LENGTH:
        raise _error("invalid_url", "URL must be non-empty and at most 2048 characters")
    if url != url.strip():
        raise _error("invalid_url", "URL must not have leading or trailing whitespace")
    _reject_control_or_unicode(url)
    try:
        split = urlsplit(url)
    except ValueError:
        raise _error("invalid_url", "URL authority is malformed")

    scheme = split.scheme.lower()
    allowed_schemes = {"https"}
    if allow_http:
        allowed_schemes.add("http")
    if scheme not in allowed_schemes:
        raise _error("invalid_scheme", "outbound webhooks require HTTPS unless HTTP is explicitly enabled")
    if split.fragment:
        raise _error("invalid_url", "URL fragments are not allowed")
    if split.username is not None or split.password is not None:
        raise _error("invalid_url", "userinfo credentials are not allowed in webhook URLs")

    try:
        port = split.port
    except ValueError:
        raise _error("invalid_port", "URL port is malformed")
    if port is not None and (port < 1 or port > 65535):
        raise _error("invalid_port", "URL port is outside the valid range")
    if split.hostname is None:
        raise _error("invalid_host", "URL host is missing")
    host = split.hostname.lower()
    if "%" in host:
        raise _error("invalid_host", "zone identifiers and encoded host characters are not allowed")

    ip = _parse_ip(host)
    if ip is not None:
        validate_ip_address(ip)
        canonical_host = str(ip)
    else:
        if ":" in host:
            raise _error("invalid_ip", "IPv6 literal is malformed")
        _reject_numeric_hostname_bypass(host)
        canonical_host = _validate_hostname(host)

    exact = tuple(
        _normalize_policy_host(value, "allowed_hosts") for value in (allowed_hosts or ())
    )
    suffixes = tuple(
        _normalize_policy_host(value, "allowed_suffixes") for value in (allowed_suffixes or ())
    )
    if (exact or suffixes) and not _host_policy_allows(canonical_host, exact, suffixes):
        raise _error("host_policy", "host is outside the configured outbound host policy")

    addresses = _resolve_host(canonical_host, resolver) if resolve else ()
    default_port = 443 if scheme == "https" else 80
    effective_port = port if port is not None else default_port
    bracketed = canonical_host if ip is None or isinstance(ip, ipaddress.IPv4Address) else "[" + canonical_host + "]"
    authority = bracketed
    if port is not None and port != default_port:
        authority += ":" + str(port)
    path = split.path or "/"
    normalized = urlunsplit((scheme, authority, path, split.query, ""))
    return URLValidationResult(
        url=normalized,
        scheme=scheme,
        host=canonical_host,
        port=effective_port,
        addresses=addresses,
    )
