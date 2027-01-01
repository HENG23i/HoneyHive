
"""HoneyHive recorded source-IP classification."""

import ipaddress


def classify_ip(address):
    try:
        ip = ipaddress.ip_address(str(address))
    except ValueError:
        return "Unknown", False

    if ip.is_loopback:
        return "Loopback", False

    if str(ip) == "172.17.0.1":
        return "Docker Gateway", False

    if str(ip) == "10.0.2.2":
        return "VirtualBox NAT Gateway", False

    if ip.is_global:
        return "Public IP", True

    if ip.is_private:
        return "Private Network", False

    return "Other Non-Public IP", False


if __name__ == "__main__":
    import sqlite3

    with sqlite3.connect("data/honeyhive.db") as db:
        rows = db.execute("""
            SELECT service, source_ip, COUNT(*)
            FROM honeypot_events
            GROUP BY service, source_ip
        """).fetchall()

    for service, address, count in rows:
        category, geolocatable = classify_ip(address)

        print(
            service,
            "|", address,
            "|", category,
            "| Events:", count,
            "| Public:", geolocatable
        )
