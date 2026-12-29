"""Bounded strict Linux TCP-denial policy normalization; no legacy fallback."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from api.runtime_contract import MachinePolicyRequest, RuntimeMode, RuntimeOS

IPV4_ENV = "GAVEL_RUNTIME_BLOCKED_IPS"
IPV6_ENV = "GAVEL_RUNTIME_BLOCKED_IPV6"
VERSION_ENV = "GAVEL_RUNTIME_POLICY_VERSION"
_UNSUPPORTED = (
    "GAVEL_RUNTIME_MONITORED_PIDS",
    "GAVEL_RUNTIME_MONITORED_PROCESSES",
    "GAVEL_RUNTIME_BLOCKED_TARGETS",
    "GAVEL_RUNTIME_PROXY_IPV4",
    "GAVEL_RUNTIME_PROXY_PORT",
)
_POLICY_ENV = (IPV4_ENV, IPV6_ENV, VERSION_ENV, *_UNSUPPORTED)
_MAX_BYTES = 64 * 1024
_MAX_ADDRESSES = 1024
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


class StrictPolicyError(ValueError):
    """Deliberately contains no configured value."""


@dataclass(frozen=True)
class StrictNetworkPolicy:
    ipv4: tuple[str, ...]
    ipv6: tuple[str, ...]
    version: str


def strict_request_supported(payload: MachinePolicyRequest) -> bool:
    # These fields describe a claimed runtime profile, not kernel attestation.
    return (
        payload.runtime_os == RuntimeOS.LINUX
        and payload.runtime_mode == RuntimeMode.ENFORCE
        and payload.runtime_arch in ("amd64", "arm64")
        and payload.enforcement_capable is True
        and payload.auth_status == "authenticated"
        and payload.control_plane_status == "online"
        and _LABEL.fullmatch(payload.agent_id) is not None
        and _LABEL.fullmatch(payload.component) is not None
    )


def _parse_addresses(raw: str, family: int) -> tuple[list[str], int]:
    if raw == "":
        return [], 0
    tokens = raw.split(",")
    if len(tokens) > _MAX_ADDRESSES:
        raise StrictPolicyError("strict runtime policy invalid")
    addresses: set[int] = set()
    address_type = IPv4Address if family == 4 else IPv6Address
    for token in tokens:
        # Only ordinary ASCII spaces around comma-separated literals.
        value = token.strip(" ")
        if not value or "%" in value:
            raise StrictPolicyError("strict runtime policy invalid")
        try:
            address = address_type(value)
        except ValueError:
            raise StrictPolicyError("strict runtime policy invalid") from None
        if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
            raise StrictPolicyError("strict runtime policy invalid")
        addresses.add(int(address))
    return [str(address_type(n)) for n in sorted(addresses)], len(tokens)


def capture_strict_network_policy() -> StrictNetworkPolicy:
    # Read each relevant operator setting once, before external health checks.
    # Operators must replace configuration by restarting the process; this is
    # not an atomic transaction across concurrent out-of-band environment edits.
    raw = {name: os.environ.get(name) for name in _POLICY_ENV}
    size = 0
    for value in raw.values():
        if value is None:
            continue
        size += len(value)
        if size > _MAX_BYTES or any(not 32 <= ord(char) <= 126 for char in value):
            raise StrictPolicyError("strict runtime policy invalid")
    if any(raw[name] not in (None, "") for name in _UNSUPPORTED):
        raise StrictPolicyError("strict runtime policy invalid")
    version = raw[VERSION_ENV]
    if version is None:
        version = "2026-03-17"
    if _VERSION.fullmatch(version) is None:
        raise StrictPolicyError("strict runtime policy invalid")
    ipv4, count4 = _parse_addresses(raw[IPV4_ENV] or "", 4)
    ipv6, count6 = _parse_addresses(raw[IPV6_ENV] or "", 6)
    if count4 + count6 > _MAX_ADDRESSES or not (ipv4 or ipv6):
        raise StrictPolicyError("strict runtime policy invalid")
    return StrictNetworkPolicy(tuple(ipv4), tuple(ipv6), version)
