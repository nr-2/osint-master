import ipaddress
import json
import os
import socket
import time
from urllib import error, request


def _http_json(url: str, headers: dict | None = None, timeout: int = 10) -> dict:
    req = request.Request(
        url,
        headers=headers or {"User-Agent": "OSINT-Master/1.0 educational authorized-use tool"},
    )
    with request.urlopen(req, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _is_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_link_local
    )


def _reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None


def _query_ip_api(ip: str) -> dict:
    """Query ip-api.com for IP details."""
    url = f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,city,region,regionName,isp,org,as,asname,query,abuse"
    try:
        return _http_json(url)
    except (error.URLError, json.JSONDecodeError, TimeoutError) as exc:
        return {"status": "fail", "message": str(exc)}


def _query_rdap(ip: str) -> dict:
    """Query RDAP for registration/allocation data."""
    try:
        data = _http_json(f"https://rdap.org/ip/{ip}")
    except (error.URLError, json.JSONDecodeError, TimeoutError) as exc:
        return {"status": "fail", "message": str(exc)}

    events = []
    for item in data.get("events", []):
        events.append(
            {
                "action": item.get("eventAction"),
                "date": item.get("eventDate"),
            }
        )

    return {
        "status": "success",
        "handle": data.get("handle"),
        "name": data.get("name"),
        "type": data.get("type"),
        "country": data.get("country"),
        "start_address": data.get("startAddress"),
        "end_address": data.get("endAddress"),
        "events": events,
        "links": [link.get("href") for link in data.get("links", []) if link.get("href")],
    }


def _query_abuseipdb(ip: str) -> dict:
    """Query AbuseIPDB when OSINTMASTER_ABUSEIPDB_KEY is configured."""
    api_key = os.getenv("OSINTMASTER_ABUSEIPDB_KEY")
    if not api_key:
        return {
            "status": "not_configured",
            "message": "Set OSINTMASTER_ABUSEIPDB_KEY to enable historical abuse reports.",
        }

    url = (
        "https://api.abuseipdb.com/api/v2/check"
        f"?ipAddress={ip}&maxAgeInDays=90&verbose=true"
    )
    headers = {
        "Accept": "application/json",
        "Key": api_key,
        "User-Agent": "OSINT-Master/1.0 educational authorized-use tool",
    }
    try:
        response = _http_json(url, headers=headers)
    except (error.URLError, json.JSONDecodeError, TimeoutError) as exc:
        return {"status": "fail", "message": str(exc)}

    data = response.get("data", {})
    return {
        "status": "success",
        "abuse_confidence_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "num_distinct_users": data.get("numDistinctUsers"),
        "last_reported_at": data.get("lastReportedAt"),
        "usage_type": data.get("usageType"),
        "domain": data.get("domain"),
        "hostnames": data.get("hostnames", []),
        "is_tor": data.get("isTor"),
        "reports": [
            {
                "reported_at": report.get("reportedAt"),
                "comment": report.get("comment"),
                "categories": report.get("categories", []),
            }
            for report in data.get("reports", [])[:5]
        ],
    }


def run(ip: str) -> dict:
    """Validate an IP address and retrieve geolocation, RDAP, and abuse history."""
    ip = ip.strip()
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return {
            "type": "ip",
            "input": ip,
            "status": "error",
            "message": "Invalid IP address.",
            "data": {},
        }

    data = {
        "ip": str(ip_obj),
        "version": f"IPv{ip_obj.version}",
        "is_public": _is_public_ip(ip_obj),
        "reverse_dns": _reverse_dns(ip),
    }

    # Use several passive sources so the report still works if one API is unavailable.
    time.sleep(0.3)
    api_result = _query_ip_api(ip)
    time.sleep(0.2)
    rdap_result = _query_rdap(ip)
    time.sleep(0.2)
    abuse_result = _query_abuseipdb(ip)

    if api_result.get("status") == "success":
        data.update(
            {
                "country": api_result.get("country"),
                "country_code": api_result.get("countryCode"),
                "city": api_result.get("city"),
                "region": api_result.get("regionName"),
                "isp": api_result.get("isp"),
                "organization": api_result.get("org"),
                "asn": api_result.get("as"),
                "asn_name": api_result.get("asname"),
                "abuse_contact": api_result.get("abuse"),
            }
        )
        message = "Geolocation and ISP data retrieved."
    else:
        data["api_error"] = api_result.get("message", "Unknown error")
        message = f"IP validated but API lookup failed: {data['api_error']}"

    data["rdap"] = rdap_result
    data["abuse_history"] = abuse_result

    if rdap_result.get("status") == "success":
        message += " RDAP registration data retrieved."
    if abuse_result.get("status") == "success":
        message += " Historical abuse data retrieved from AbuseIPDB."
    elif abuse_result.get("status") == "not_configured":
        message += " Historical abuse data requires OSINTMASTER_ABUSEIPDB_KEY."

    return {
        "type": "ip",
        "input": ip,
        "status": "success" if api_result.get("status") == "success" or rdap_result.get("status") == "success" else "partial",
        "message": message,
        "data": data,
    }
