#!/usr/bin/env python3
"""Rebuild backend/app/geo/data/mail_provider_ranges.json from each mail provider's own
published SPF record (dev-time only; the backend never makes a DNS call at runtime).

Follows `include:` and `redirect=` recursively, resolves `a:` hosts, and skips SPF macros
(`%{...}`) and bare `mx`/`a`, which can't be expanded without a sender. Needs `dig` on PATH.

    python3 scripts/refresh_mail_provider_ranges.py
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
from datetime import date
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "backend" / "app" / "geo" / "data" / "mail_provider_ranges.json"

# label -> the SPF records the provider publishes for its outbound mail servers.
PROVIDERS: dict[str, list[str]] = {
    "Microsoft 365 mail infrastructure": ["spf.protection.outlook.com"],
    "Google mail infrastructure": ["_spf.google.com"],
    "Amazon SES mail infrastructure": ["amazonses.com"],
    "Proofpoint mail infrastructure": ["ppe-hosted.com"],  # Proofpoint Essentials
    "Mimecast mail infrastructure": ["_netblocks.mimecast.com"],
    "SendGrid mail infrastructure": ["sendgrid.net"],
    "Mailgun mail infrastructure": ["mailgun.org"],
    "Postmark mail infrastructure": ["spf.mtasv.net"],
}
MAX_DEPTH = 10


def _dig(name: str, rtype: str) -> list[str]:
    out = subprocess.run(["dig", "+short", rtype, name], capture_output=True, text=True, timeout=20).stdout
    return [line.strip() for line in out.splitlines() if line.strip()]


def _spf(name: str) -> str | None:
    for record in _dig(name, "TXT"):
        text = record.replace('" "', "").strip('"')
        if text.lower().startswith("v=spf1"):
            return text
    return None


def expand(name: str, depth: int = 0, seen: set[str] | None = None) -> set[str]:
    seen = seen if seen is not None else set()
    if depth > MAX_DEPTH or name in seen:
        return set()
    seen.add(name)
    record = _spf(name)
    if not record:
        return set()
    nets: set[str] = set()
    for term in record.split()[1:]:
        term = term.lstrip("+~-?")
        key, _, value = term.partition(":")
        if "%{" in term:
            continue
        if key in ("ip4", "ip6"):
            nets.add(str(ipaddress.ip_network(value, strict=False)))
        elif key == "include":
            nets |= expand(value, depth + 1, seen)
        elif term.startswith("redirect="):
            nets |= expand(term.split("=", 1)[1], depth + 1, seen)
        elif key == "a" and value:
            host = value.split("/")[0]
            for rtype in ("A", "AAAA"):
                for ip in _dig(host, rtype):
                    try:
                        nets.add(str(ipaddress.ip_network(ip)))
                    except ValueError:
                        pass  # a CNAME line
    return nets


def main() -> None:
    providers = []
    for label, records in PROVIDERS.items():
        nets: set[str] = set()
        for record in records:
            nets |= expand(record)
        print(f"{label}: {len(nets)} ranges")
        providers.append({"label": label, "spf_records": records, "ranges": sorted(nets)})
    OUT.write_text(json.dumps({"snapshot_date": date.today().isoformat(), "providers": providers}, indent=1) + "\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
