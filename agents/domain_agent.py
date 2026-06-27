import json
import re
import socket
import ssl
import time
from urllib import request, error, parse
from datetime import datetime, timezone


CNAME_PATTERNS = {
    "AWS S3": (".s3.amazonaws.com", ".s3-"),
    "Azure": (".azurewebsites.net", ".blob.core.windows.net"),
    "GitHub Pages": (".github.io",),
    "Heroku": (".herokuapp.com",),
    "Netlify": (".netlify.app",),
    "Vercel": (".vercel.app",),
    "Shopify": (".myshopify.com",),
}

MAX_SUBDOMAINS = 75


def _http_text(url: str, headers: dict | None = None, timeout: int = 15) -> str:
    req = request.Request(
        url,
        headers=headers or {"User-Agent": "OSINT-Master/1.0 educational authorized-use tool"},
    )
    with request.urlopen(req, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def _http_json(url: str, headers: dict | None = None, timeout: int = 15) -> dict | list:
    return json.loads(_http_text(url, headers=headers, timeout=timeout))


def _subdomains_from_crtsh(domain: str) -> list[str]:
    """Fetch subdomains from certificate transparency logs via crt.sh."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        data = _http_json(url, timeout=20)
    except (error.URLError, json.JSONDecodeError, TimeoutError):
        return []

    names = set()
    for entry in data:
        for field in ("name_value", "common_name"):
            raw_name = entry.get(field, "")
            for name in str(raw_name).splitlines():
                normalized = _normalize_hostname(name)
                if normalized:
                    names.add(normalized)

    return sorted(n for n in names if n.endswith(f".{domain}") or n == domain)


def _subdomains_from_hackertarget(domain: str) -> list[str]:
    """Fetch passive hostsearch results from HackerTarget."""
    url = f"https://api.hackertarget.com/hostsearch/?q={parse.quote(domain)}"
    try:
        raw = _http_text(url)
    except (error.URLError, TimeoutError):
        return []

    names = set()
    for line in raw.splitlines():
        host = line.split(",", 1)[0].strip()
        normalized = _normalize_hostname(host)
        if normalized and (normalized.endswith(f".{domain}") or normalized == domain):
            names.add(normalized)
    return sorted(names)


def _normalize_hostname(value: str) -> str | None:
    hostname = value.strip().lower().rstrip(".")
    hostname = hostname.replace("*.", "")
    if not hostname or " " in hostname:
        return None
    if not re.fullmatch(r"[a-z0-9.-]+", hostname):
        return None
    return hostname


def _passive_subdomains(domain: str) -> tuple[list[str], dict[str, list[str]]]:
    source_map = {}
    for source, loader in (
        ("crt.sh", _subdomains_from_crtsh),
        ("HackerTarget", _subdomains_from_hackertarget),
    ):
        for name in loader(domain):
            source_map.setdefault(name, []).append(source)

    source_map.setdefault(domain, ["input"])
    ordered = sorted(source_map, key=lambda item: (item != domain, item))
    return ordered[:MAX_SUBDOMAINS], source_map


def _dns_query(hostname: str, record_type: str) -> list[str]:
    url = (
        "https://cloudflare-dns.com/dns-query"
        f"?name={parse.quote(hostname)}&type={record_type}"
    )
    headers = {
        "Accept": "application/dns-json",
        "User-Agent": "OSINT-Master/1.0 educational authorized-use tool",
    }
    try:
        data = _http_json(url, headers=headers, timeout=10)
    except (error.URLError, json.JSONDecodeError, TimeoutError):
        return []

    answers = data.get("Answer", []) if isinstance(data, dict) else []
    values = []
    for answer in answers:
        value = str(answer.get("data", "")).rstrip(".")
        if value:
            values.append(value)
    return values


def _resolve_ips(hostname: str) -> list[str]:
    ips = []
    for record_type in ("A", "AAAA"):
        ips.extend(_dns_query(hostname, record_type))
    if ips:
        return sorted(set(ips))

    try:
        _, _, addresses = socket.gethostbyname_ex(hostname)
        return sorted(set(addresses))
    except socket.gaierror:
        return []


def _resolve_cnames(hostname: str) -> list[str]:
    return sorted(set(_dns_query(hostname, "CNAME")))


def _ssl_expiry(hostname: str) -> str | None:
    """Return SSL certificate notAfter date as ISO string, or None."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not_after:
                    dt = ssl.cert_time_to_seconds(not_after)
                    return datetime.fromtimestamp(dt, tz=timezone.utc).strftime("%Y-%m-%d")
    except (socket.gaierror, socket.timeout, ssl.SSLError, OSError):
        pass
    return None


def _probe_http(hostname: str) -> dict:
    for scheme in ("https", "http"):
        url = f"{scheme}://{hostname}"
        try:
            req = request.Request(
                url,
                headers={"User-Agent": "OSINT-Master/1.0 educational authorized-use tool"},
            )
            with request.urlopen(req, timeout=8) as response:
                sample = response.read(300).decode("utf-8", errors="replace")
                return {"url": url, "status_code": response.status, "body_sample": sample}
        except error.HTTPError as exc:
            try:
                sample = exc.read(300).decode("utf-8", errors="replace")
            except OSError:
                sample = ""
            return {"url": url, "status_code": exc.code, "body_sample": sample}
        except (error.URLError, TimeoutError, OSError):
            continue
    return {"url": None, "status_code": None, "body_sample": ""}


def _detect_takeover(subdomain: str, cnames: list[str], ips: list[str], http_probe: dict) -> dict | None:
    """Flag dangling provider CNAMEs and provider-specific unclaimed responses."""
    if not cnames:
        return None

    joined_cnames = " ".join(cnames).lower()
    body = (http_probe.get("body_sample") or "").lower()
    status_code = http_probe.get("status_code")

    unclaimed_markers = (
        "no such app",
        "there isn't a github pages site here",
        "repository not found",
        "no such bucket",
        "the specified bucket does not exist",
        "not found",
        "project not found",
    )

    for provider, patterns in CNAME_PATTERNS.items():
        if not any(pattern in joined_cnames for pattern in patterns):
            continue

        evidence = []
        confidence = "medium"
        if not ips:
            evidence.append("CNAME exists but no A/AAAA records resolved")
            confidence = "high"
        if status_code in (404, 410) or any(marker in body for marker in unclaimed_markers):
            evidence.append(f"HTTP probe suggests unclaimed provider resource ({status_code})")
            confidence = "high"

        if evidence:
            return {
                "provider": provider,
                "cname": ", ".join(cnames),
                "risk": f"Possible dangling {provider} resource",
                "confidence": confidence,
                "evidence": evidence,
                "recommendation": "Remove or update the DNS record after confirming ownership of the provider resource.",
            }
    return None


def run(domain: str) -> dict:
    """Enumerate subdomains and flag takeover risks."""
    domain = domain.strip().lower().rstrip("/")
    if "://" in domain:
        domain = parse.urlparse(domain).netloc or domain
    domain = domain.split("/", 1)[0].strip().lower()
    if not domain or "." not in domain:
        return {
            "type": "domain",
            "input": domain,
            "status": "error",
            "message": "Invalid domain.",
            "data": {},
        }

    subdomains, source_map = _passive_subdomains(domain)

    results = []
    takeovers = []
    for sub in subdomains:
        # Combine DNS, SSL, and HTTP evidence before deciding takeover risk.
        ips = _resolve_ips(sub)
        cnames = _resolve_cnames(sub)
        ssl_date = _ssl_expiry(sub) if ips else None
        http_probe = _probe_http(sub)
        item = {
            "subdomain": sub,
            "ip": ", ".join(ips) if ips else "Not resolved",
            "ips": ips,
            "cname": ", ".join(cnames) if cnames else None,
            "cnames": cnames,
            "ssl_expiry": ssl_date or "Not found",
            "http_status": http_probe.get("status_code"),
            "sources": source_map.get(sub, []),
            "last_checked": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
        risk = _detect_takeover(sub, cnames, ips, http_probe)
        if risk:
            item["takeover_risk"] = risk
            takeovers.append(risk)
        results.append(item)
        time.sleep(0.1)

    status = "success" if len(subdomains) > 1 else "partial"
    message = f"Found {len(subdomains)} subdomain(s) for {domain}."
    if takeovers:
        message += f" {len(takeovers)} potential takeover risk(s) detected."

    return {
        "type": "domain",
        "input": domain,
        "status": status,
        "message": message,
        "data": {
            "domain": domain,
            "subdomains": results,
            "takeover_count": len(takeovers),
            "sources": sorted({source for sources in source_map.values() for source in sources}),
            "accuracy_note": "Results are based on passive certificate transparency, passive host search, DNS-over-HTTPS, SSL, and HTTP evidence. Verify manually before taking action.",
        },
    }
