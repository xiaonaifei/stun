#!/usr/bin/env python3
"""Convert Warpgate's public STUN/TURN JSON into AdGuard Home domain rules.

Only FQDNs can be converted to DNS block rules. IP-only entries are counted
but intentionally omitted; use a firewall/IP set for those.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SOURCE_URL = "https://www.warpgate.io/servers.json"
ROOT = Path(__file__).resolve().parents[1]
RULE_DIR = ROOT / "rules"
CATEGORIES = {
    "stun": ("STUN(see_ip)", "STUN(test_nat)"),
    "turn": ("TURN",),
}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$")


def fetch_json(url: str) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "webrtc-blocklist-generator/1.0 (+https://github.com/)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=45) as response:
        payload = response.read()
    data = json.loads(payload)
    if not isinstance(data, dict):
        raise ValueError("The source JSON root is not an object")
    return data


def normalize_domain(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    host = value.strip().lower().rstrip(".")
    if not host or any(ch in host for ch in "/:@[]* _\\"):
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not DOMAIN_RE.fullmatch(host):
        return None
    # Reject single-label names: they are not public DNS hostnames.
    if "." not in host:
        return None
    return host


def fqns_values(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        result: list[str] = []
        for item in value:
            if isinstance(item, str):
                result.append(item)
            elif isinstance(item, dict):
                # Be tolerant of alternate representations.
                for key in ("fqns", "fqdn", "hostname", "name"):
                    if key in item:
                        result.extend(fqns_values(item[key]))
        return result
    return []


def walk_servers(node: Any):
    """Yield dictionaries that look like server records, including nested groups."""
    if isinstance(node, dict):
        if any(k in node for k in ("ip", "fqns", "fqdn", "hostname")):
            yield node
        for value in node.values():
            yield from walk_servers(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk_servers(value)


def domains_for(data: dict[str, Any], keys: tuple[str, ...]) -> tuple[set[str], int]:
    domains: set[str] = set()
    records = 0
    for key in keys:
        section = data.get(key)
        if section is None:
            continue
        for record in walk_servers(section):
            records += 1
            raw = []
            for field in ("fqns", "fqdn", "hostname"):
                raw.extend(fqns_values(record.get(field)))
            for item in raw:
                domain = normalize_domain(item)
                if domain:
                    domains.add(domain)
    return domains, records


def render(name: str, domains: set[str], source_timestamp: Any, generated_at: str) -> str:
    lines = [
        "! Title: WebRTC STUN/TURN Blocklist",
        f"! List: {name}",
        "! Source: https://www.warpgate.io/servers.json",
        "! Format: AdGuard Home DNS filter syntax",
        f"! Generated: {generated_at}",
        f"! Source timestamp: {source_timestamp if source_timestamp is not None else 'unknown'}",
        "! Only FQDNs are included; IP-only entries cannot be blocked by DNS rules.",
        "! Review before use: blocking these domains can break WebRTC calls and meetings.",
        "",
    ]
    lines.extend(f"||{domain}^" for domain in sorted(domains))
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", help="Read a local JSON file instead of downloading")
    parser.add_argument("--source-url", default=SOURCE_URL)
    args = parser.parse_args()

    try:
        if args.input:
            data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        else:
            data = fetch_json(args.source_url)
        if not isinstance(data, dict):
            raise ValueError("JSON root must be an object")

        stun, stun_records = domains_for(data, CATEGORIES["stun"])
        turn, turn_records = domains_for(data, CATEGORIES["turn"])
        all_domains = stun | turn

        # Fail closed: don't overwrite published lists if the feed schema changes
        # or the source unexpectedly returns no FQDNs.
        if not all_domains:
            raise ValueError(
                "No valid FQDNs found. Refusing to publish empty rules; "
                "the source schema may have changed or the feed may be unavailable."
            )

        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        source_timestamp = data.get("timestamp")
        RULE_DIR.mkdir(parents=True, exist_ok=True)
        outputs = {
            "webrtc-stun.txt": render("WebRTC STUN", stun, source_timestamp, generated_at),
            "webrtc-turn.txt": render("WebRTC TURN", turn, source_timestamp, generated_at),
            "webrtc-all.txt": render("WebRTC STUN + TURN", all_domains, source_timestamp, generated_at),
        }
        for filename, content in outputs.items():
            (RULE_DIR / filename).write_text(content, encoding="utf-8")

        stats = {
            "generated_at": generated_at,
            "source": args.source_url,
            "source_timestamp": source_timestamp,
            "stun_record_groups_seen": stun_records,
            "turn_record_groups_seen": turn_records,
            "stun_domains": len(stun),
            "turn_domains": len(turn),
            "all_unique_domains": len(all_domains),
            "ip_only_records_are_not_included": True,
        }
        (RULE_DIR / "stats.json").write_text(
            json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(json.dumps(stats, indent=2))
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
