"""Which networks a sender DOMAIN's mail normally comes from, and whether this message's origin
is one of them. Pure: no DB, no network.

Backs AUTH_PASS_ORIGIN_ANOMALY (app.indicators.origin_anomaly) and an extra account-takeover
anomaly (app.indicators.account_takeover). A compromised mailbox sends fully authenticated
mail, so the remaining tell is where it was sent from: sde.dk mail normally leaves from
sde.dk's own 185.19.x relays and its staff's usual networks, then one message is submitted
from 185.92.25.137.

The origin IP is X-Originating-IP (the submitting client, recorded by the sender's provider)
or, failing that, the earliest external Received hop. It's compared at netblock level (IPv4
/16, IPv6 /48) against netblocks seen in the domain's prior trusted mail: both their origins
and the domain's own sending servers (SPF client-ip / sending hop). No ASN dataset is bundled,
so "unrelated network" means a netblock this domain has never used; the country is reported
alongside when it's new too.

Same anti-poisoning rules as the per-address baseline (app.sender_baseline.aggregation): only
clean + authenticated observations define normal, a netblock is known only after 2 sightings
at least a day apart, and the baseline must be ESTABLISHED (enough trusted mail over real
time, mostly not malicious). No baseline, no finding: history is never invented.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime

from app.core.config import settings
from app.sender_baseline.aggregation import KNOWN_MIN_COUNT, KNOWN_MIN_SPAN_DAYS, BaselineStatus

IPV4_PREFIX = 16
IPV6_PREFIX = 48


def netblock(ip: str | None) -> str | None:
    """"185.92.25.137" -> "185.92.0.0/16"; IPv6 -> its /48. None for invalid or non-public."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    if not addr.is_global:
        return None
    prefix = IPV4_PREFIX if addr.version == 4 else IPV6_PREFIX
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


@dataclass(frozen=True)
class DomainOriginRow:
    observed_at: datetime
    origin_netblock: str | None
    sending_netblock: str | None
    origin_country: str | None
    auth_pass: bool
    verdict: str


@dataclass(frozen=True)
class DomainOriginBaseline:
    domain: str
    status: BaselineStatus
    trusted_count: int
    known_netblocks: frozenset[str] = field(default_factory=frozenset)
    known_countries: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class OriginAnomaly:
    origin_ip: str
    origin_netblock: str
    origin_country: str | None
    new_country: bool
    known_netblocks: tuple[str, ...]
    trusted_count: int

    def evidence(self, domain: str) -> list[str]:
        lines = [
            f"Origin IP: {self.origin_ip} (network {self.origin_netblock})",
            f"{domain} mail normally comes from: {', '.join(self.known_netblocks[:4])} "
            f"({self.trusted_count} prior authenticated messages)",
        ]
        if self.new_country and self.origin_country:
            lines.append(f"New origin country for this domain: {self.origin_country}")
        return lines


def _known(rows: list[DomainOriginRow], values_of) -> frozenset[str]:
    seen: dict[str, list[datetime]] = {}
    for r in rows:
        for v in values_of(r):
            if v:
                seen.setdefault(v, []).append(r.observed_at)
    return frozenset(
        v for v, times in seen.items()
        if len(times) >= KNOWN_MIN_COUNT
        and (max(times) - min(times)).total_seconds() / 86400 >= KNOWN_MIN_SPAN_DAYS
    )


def build_domain_origin_baseline(domain: str, rows: list[DomainOriginRow]) -> DomainOriginBaseline:
    trusted = [r for r in rows if r.auth_pass and r.verdict == "safe"]
    malicious = sum(1 for r in rows if r.verdict == "malicious")
    if not trusted:
        return DomainOriginBaseline(domain, "flagged" if malicious else "first_contact", 0)
    span = (max(r.observed_at for r in trusted) - min(r.observed_at for r in trusted)).total_seconds() / 86400
    if (
        len(trusted) >= settings.sender_history_established_min_occurrences
        and span >= settings.sender_history_established_min_span_days
        and malicious < len(trusted)
    ):
        status: BaselineStatus = "established"
    elif malicious:
        status = "flagged"
    else:
        status = "building"
    return DomainOriginBaseline(
        domain=domain,
        status=status,
        trusted_count=len(trusted),
        known_netblocks=_known(trusted, lambda r: (r.origin_netblock, r.sending_netblock)),
        known_countries=_known(trusted, lambda r: (r.origin_country,)),
    )


def assess_origin(
    origin_ip: str | None,
    origin_country: str | None,
    auth_pass: bool,
    baseline: DomainOriginBaseline | None,
) -> OriginAnomaly | None:
    """An anomaly only when: the message authenticates as its domain, the domain has an
    established origin baseline with at least one known netblock, and the origin's netblock
    isn't one of them."""
    if not auth_pass or baseline is None or baseline.status != "established" or not baseline.known_netblocks:
        return None
    block = netblock(origin_ip)
    if block is None or block in baseline.known_netblocks:
        return None
    return OriginAnomaly(
        origin_ip=origin_ip or "",
        origin_netblock=block,
        origin_country=origin_country,
        new_country=bool(origin_country and baseline.known_countries and origin_country not in baseline.known_countries),
        known_netblocks=tuple(sorted(baseline.known_netblocks)),
        trusted_count=baseline.trusted_count,
    )
