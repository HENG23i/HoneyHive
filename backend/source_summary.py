
"""HoneyHive read-only attack source summary."""

import sqlite3
from pathlib import Path
from ip_classifier import classify_ip

DB = Path(__file__).resolve().parent.parent / "data/honeyhive.db"


def get_source_summary():
    conn = sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)

    try:
        rows = conn.execute("""
            SELECT service, source_ip, COUNT(*)
            FROM honeypot_events
            GROUP BY service, source_ip
        """).fetchall()
    finally:
        conn.close()

    sources = {}

    for service, ip, count in rows:
        address = str(ip or "Unknown")
        category, public = classify_ip(address)

        if address not in sources:
            sources[address] = {
                "recorded_ip": address,
                "classification": category,
                "events": 0,
                "services": {},
                "public_ip": public,
                "original_client_verified": False
            }

        source = sources[address]
        source["events"] += count
        source["services"][service] = count

    return {
        "total_events": sum(s["events"] for s in sources.values()),
        "distinct_recorded_ips": len(sources),
        "sources": sorted(
            sources.values(),
            key=lambda s: s["events"],
            reverse=True
        ),
        "note": (
            "Recorded IPs may represent gateways or proxies. "
            "They are not necessarily original client addresses."
        )
    }


if __name__ == "__main__":
    import json
    print(json.dumps(get_source_summary(), indent=2))
