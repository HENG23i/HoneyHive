"""HoneyHive local, read-only IP geolocation.

Install as backend/geoip_lookup.py. Uses data/geoip/GeoLite2-City.mmdb.
No HTTP requests, DNS lookups, SQLite writes, or client-identity claims.
A result is an estimate for the supplied address, not a person's location.
"""

from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Dict, Union

DATABASE_FILE = (
    Path(__file__).resolve().parent.parent
    / "data" / "geoip" / "GeoLite2-City.mmdb"
)


def _read_city(address: str, database_file: Path) -> Dict[str, Any]:
    try:
        if not database_file.is_file():
            return {"status": "database_unavailable"}
    except OSError:
        return {"status": "database_unavailable"}

    try:
        from geoip2.database import Reader
        from geoip2.errors import AddressNotFoundError
        from maxminddb.errors import InvalidDatabaseError
    except ImportError:
        return {"status": "dependency_unavailable"}

    metadata_result: Dict[str, Any] = {}
    try:
        # A per-call reader keeps this first, low-volume integration simple
        # and closes the file promptly. Bulk enrichment should reuse a reader.
        with Reader(str(database_file)) as reader:
            metadata = reader.metadata()
            if "City" not in metadata.database_type:
                return {"status": "database_error"}
            metadata_result = {
                "database_type": metadata.database_type,
                "database_build_utc": datetime.fromtimestamp(
                    metadata.build_epoch, timezone.utc
                ).isoformat(),
            }
            record = reader.city(address)
            return {
                **metadata_result,
                "status": "located",
                "country": record.country.name,
                "country_code": record.country.iso_code,
                "region": record.subdivisions.most_specific.name,
                "city": record.city.name,
                "latitude": record.location.latitude,
                "longitude": record.location.longitude,
                "accuracy_radius_km": record.location.accuracy_radius,
            }
    except AddressNotFoundError:
        return {**metadata_result, "status": "not_found"}
    except (OSError, ValueError, InvalidDatabaseError, OverflowError):
        return {"status": "database_error"}


def lookup_ip(
    address: Any,
    database_file: Union[str, Path] = DATABASE_FILE,
) -> Dict[str, Any]:
    """Validate an IP literal and return a local database estimate.

    Missing location fields remain None; they must never become fake map
    coordinates. CIDR prefixes, URLs, hostnames and IPv6 scope IDs are rejected.
    IPv4-mapped IPv6 addresses are normalized before eligibility checks.
    Eligibility follows the installed Python ipaddress registry definitions.
    """
    result: Dict[str, Any] = {
        "ip": None,
        "status": "invalid_ip",
        "provider": "MaxMind GeoLite2 City",
        "country": None,
        "country_code": None,
        "region": None,
        "city": None,
        "latitude": None,
        "longitude": None,
        "accuracy_radius_km": None,
        "database_type": None,
        "database_build_utc": None,
        "note": (
            "Estimated network location, not an exact device location or "
            "proof of client identity. Missing coordinates must remain unmapped."
        ),
    }
    if not isinstance(address, str) or not (1 <= len(address) <= 128):
        return result
    value = address.strip()
    if not value or "%" in value:
        return result
    try:
        ip = ip_address(value)
    except ValueError:
        return result
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    result["ip"] = str(ip)

    if (not ip.is_global or ip.is_multicast or ip.is_reserved
            or ip.is_loopback or ip.is_link_local or ip.is_unspecified):
        result["status"] = "non_public"
        return result

    result.update(_read_city(str(ip), Path(database_file)))
    return result


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Read-only local IP lookup")
    parser.add_argument("ip", help="An IPv4 or IPv6 address, without a prefix")
    args = parser.parse_args()
    print(json.dumps(lookup_ip(args.ip), indent=2, ensure_ascii=False))
