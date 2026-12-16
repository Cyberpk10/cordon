"""Known mail-provider infrastructure: IP -> provider label. Pure, offline.

Netblock geolocation of shared cloud mail infrastructure (Microsoft 365, Google, SES...) is
misleading: a Microsoft 365 outbound server says nothing about where the sender is, and DB-IP
often places those ranges in a country unrelated to either party. The email sender-IP panel
(app.analysis.sender_ip) shows the provider instead of a country for these IPs.

Ranges are a bundled snapshot of each provider's published SPF record
(app/geo/data/mail_provider_ranges.json, refreshed by scripts/refresh_mail_provider_ranges.py;
see app/geo/data/sources.md). No network call at runtime.

Display only. Nothing in indicators, scoring, the sender baseline or account-takeover detection
reads this module (tests/unit/test_mail_providers.py checks it), so it can't move a score.
A missing or unreadable snapshot means no IP is labeled: the panel falls back to the country.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from bisect import bisect_right
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

_DEFAULT_PATH = Path(__file__).parent / "data" / "mail_provider_ranges.json"


@dataclass(frozen=True)
class _Table:
    starts: list[int]
    ends: list[int]
    labels: list[str]


@lru_cache(maxsize=4)
def _load(path: Path = _DEFAULT_PATH) -> dict[int, _Table]:
    """Per IP version, non-overlapping ranges sorted by start (the snapshot has no
    cross-provider overlap; within a provider, nested ranges collapse)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        logger.warning("Mail-provider range snapshot missing or unreadable at %s", path)
        return {}
    rows: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
    for provider in data.get("providers", []):
        for cidr in provider.get("ranges", []):
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            rows[net.version].append((int(net.network_address), int(net.broadcast_address), provider["label"]))
    tables: dict[int, _Table] = {}
    for version, items in rows.items():
        items.sort()
        merged: list[tuple[int, int, str]] = []
        for start, end, label in items:
            if merged and start <= merged[-1][1]:
                continue  # nested inside the previous range
            merged.append((start, end, label))
        tables[version] = _Table([m[0] for m in merged], [m[1] for m in merged], [m[2] for m in merged])
    return tables


def mail_provider_for(ip: str | None, path: Path = _DEFAULT_PATH) -> str | None:
    """"Microsoft 365 mail infrastructure" for an IP in a known provider range, else None."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip().strip("[]"))
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    table = _load(path).get(addr.version)
    if not table:
        return None
    value = int(addr)
    i = bisect_right(table.starts, value) - 1
    if i >= 0 and value <= table.ends[i]:
        return table.labels[i]
    return None
