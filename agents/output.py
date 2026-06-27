from datetime import datetime, timezone


def _format_name(result: dict) -> str:
    data = result.get("data", {})
    contact = data.get("contact_details", {})
    lines = [
        "=== OSINT Report: Full Name ===",
        f"Query: {result.get('input')}",
        f"First name: {data.get('first_name', 'N/A')}",
        f"Last name:  {data.get('last_name', 'N/A')}",
    ]
    if data.get("middle_names"):
        lines.append(f"Middle name(s): {', '.join(data['middle_names'])}")

    profile = data.get("wikidata_profile")
    if profile:
        lines.extend(
            [
                "",
                "Public profile match:",
                f"  Source: {profile.get('source')}",
                f"  Label: {profile.get('label', 'N/A')}",
                f"  Description: {profile.get('description', 'N/A')}",
                f"  URL: {profile.get('url', 'N/A')}",
            ]
        )

    lines.append("")
    lines.append("Contact details:")
    phone_numbers = contact.get("phone_numbers") or []
    addresses = contact.get("addresses") or []
    websites = contact.get("official_websites") or []
    lines.append(f"  Phone numbers: {', '.join(phone_numbers) if phone_numbers else 'None found from public/authorized sources'}")
    lines.append(f"  Addresses: {', '.join(addresses) if addresses else 'None found from public/authorized sources'}")
    lines.append(f"  Official websites: {', '.join(websites) if websites else 'None found'}")

    social_profiles = data.get("social_profiles", [])
    lines.append("")
    lines.append("Social profiles:")
    if social_profiles:
        for profile_item in social_profiles:
            if isinstance(profile_item, dict):
                platform = profile_item.get("platform", "Unknown")
                url = profile_item.get("url") or profile_item.get("value") or "N/A"
                source = profile_item.get("source", "authorized/public source")
                lines.append(f"  - {platform}: {url} ({source})")
            else:
                lines.append(f"  - {profile_item}")
    else:
        lines.append("  None verified automatically")

    search_links = data.get("social_search_links", [])
    if search_links:
        lines.append("")
        lines.append("Manual social search leads:")
        for item in search_links:
            lines.append(f"  - {item['platform']}: {item['url']}")

    authorized_record = data.get("authorized_record")
    if authorized_record and authorized_record.get("error"):
        lines.append(f"Authorized record warning: {authorized_record['error']}")

    lines.append(f"Note: {data.get('note', '')}")
    return "\n".join(lines)


def _format_ip(result: dict) -> str:
    data = result.get("data", {})
    rdap = data.get("rdap", {})
    abuse = data.get("abuse_history", {})
    lines = [
        "=== OSINT Report: IP Address ===",
        f"Query: {data.get('ip', result.get('input'))}",
        f"ISP:          {data.get('isp', 'N/A')}",
        f"City:         {data.get('city', 'N/A')}",
        f"Country:      {data.get('country', data.get('country_code', 'N/A'))}",
        f"ASN:          {data.get('asn', 'N/A')}",
    ]
    if data.get("reverse_dns"):
        lines.append(f"Reverse DNS:  {data['reverse_dns']}")
    if data.get("abuse_contact"):
        lines.append(f"Abuse contact: {data['abuse_contact']}")
    if data.get("api_error"):
        lines.append(f"API error:    {data['api_error']}")

    if rdap:
        lines.extend(["", "RDAP registration:"])
        if rdap.get("status") == "success":
            lines.append(f"  Network: {rdap.get('name', 'N/A')} ({rdap.get('handle', 'N/A')})")
            lines.append(f"  Range:   {rdap.get('start_address', 'N/A')} - {rdap.get('end_address', 'N/A')}")
            if rdap.get("country"):
                lines.append(f"  Country: {rdap['country']}")
            if rdap.get("events"):
                lines.append("  Events:")
                for event in rdap["events"][:4]:
                    lines.append(f"    - {event.get('action', 'event')}: {event.get('date', 'N/A')}")
        else:
            lines.append(f"  Unavailable: {rdap.get('message', 'Unknown error')}")

    if abuse:
        lines.extend(["", "Historical abuse/reputation:"])
        if abuse.get("status") == "success":
            lines.append(f"  Abuse confidence score: {abuse.get('abuse_confidence_score', 'N/A')}")
            lines.append(f"  Total reports: {abuse.get('total_reports', 'N/A')}")
            lines.append(f"  Distinct reporters: {abuse.get('num_distinct_users', 'N/A')}")
            lines.append(f"  Last reported: {abuse.get('last_reported_at', 'N/A')}")
            lines.append(f"  Usage type: {abuse.get('usage_type', 'N/A')}")
            lines.append(f"  Associated domain: {abuse.get('domain', 'N/A')}")
            if abuse.get("reports"):
                lines.append("  Recent reports:")
                for report in abuse["reports"]:
                    comment = (report.get("comment") or "").replace("\n", " ")[:100]
                    lines.append(f"    - {report.get('reported_at', 'N/A')}: {comment}")
        else:
            lines.append(f"  {abuse.get('message', 'Unavailable')}")
    return "\n".join(lines)


def _format_username(result: dict) -> str:
    data = result.get("data", {})
    lines = [
        "=== OSINT Report: Username ===",
        f"Username: {data.get('username', result.get('input'))}",
    ]
    for platform, details in data.get("results", {}).items():
        if isinstance(details, dict):
            lines.append(f"{platform}: {details.get('status', 'Unknown')} ({details.get('evidence', 'no evidence')})")
            if details.get("url"):
                lines.append(f"  URL: {details['url']}")
        else:
            lines.append(f"{platform}: {details}")

    profiles = data.get("profiles", [])
    if profiles:
        lines.append("")
        lines.append("Detailed public profiles:")
        for profile in profiles:
            lines.append(f"  - {profile.get('platform', 'Unknown')}: {profile.get('status', 'Unknown')}")
            if profile.get("url"):
                lines.append(f"    URL: {profile['url']}")
            if profile.get("display_name"):
                lines.append(f"    Display name: {profile['display_name']}")
            if profile.get("bio"):
                lines.append(f"    Bio: {profile['bio']}")
            if profile.get("followers") is not None:
                lines.append(f"    Followers: {profile['followers']}")
            if profile.get("following") is not None:
                lines.append(f"    Following: {profile['following']}")
            if profile.get("public_repos") is not None:
                lines.append(f"    Public repos: {profile['public_repos']}")
            if profile.get("created_at"):
                lines.append(f"    Created: {profile['created_at']}")
            if profile.get("updated_at"):
                lines.append(f"    Updated: {profile['updated_at']}")
            if profile.get("recent_activity"):
                activity = profile["recent_activity"]
                if isinstance(activity, dict):
                    summary = ", ".join(f"{key}: {value}" for key, value in activity.items() if value is not None)
                    lines.append(f"    Recent activity: {summary or 'None found'}")
            if profile.get("source"):
                lines.append(f"    Source: {profile['source']}")
            if profile.get("error"):
                lines.append(f"    Error: {profile['error']}")
    lines.append(f"Summary: {result.get('message', '')}")
    return "\n".join(lines)


def _format_domain(result: dict) -> str:
    data = result.get("data", {})
    lines = [
        "=== OSINT Report: Domain ===",
        f"Main Domain: {data.get('domain', result.get('input'))}",
        f"Sources: {', '.join(data.get('sources', [])) or 'N/A'}",
        "",
        f"Subdomains found: {len(data.get('subdomains', []))}",
    ]
    for sub in data.get("subdomains", []):
        lines.append(f"  - {sub['subdomain']} (IP: {sub['ip']})")
        lines.append(f"    SSL Certificate: {sub['ssl_expiry']}")
        lines.append(f"    HTTP Status: {sub.get('http_status', 'N/A')}")
        lines.append(f"    Sources: {', '.join(sub.get('sources', [])) or 'N/A'}")
        if sub.get("cname"):
            lines.append(f"    CNAME: {sub['cname']}")
        if sub.get("takeover_risk"):
            risk = sub["takeover_risk"]
            lines.append(f"    Potential Takeover: {risk['risk']}")
            lines.append(f"    Confidence: {risk.get('confidence', 'unknown')}")
            for evidence in risk.get("evidence", []):
                lines.append(f"    Evidence: {evidence}")
            lines.append(f"    Recommended Action: {risk['recommendation']}")

    if data.get("takeover_count", 0) == 0:
        lines.append("\nPotential Subdomain Takeover Risks: None detected")
    if data.get("accuracy_note"):
        lines.append(f"\nAccuracy note: {data['accuracy_note']}")
    return "\n".join(lines)


_FORMATTERS = {
    "name": _format_name,
    "ip": _format_ip,
    "username": _format_username,
    "domain": _format_domain,
}


def format_result(result: dict) -> str:
    """Convert an agent result into a readable text report."""
    formatter = _FORMATTERS.get(result.get("type"))
    if not formatter:
        return f"Unsupported report type: {result.get('type')}"

    header = f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
    body = formatter(result)
    footer = f"\n\nStatus: {result.get('status', 'unknown')}\n{result.get('message', '')}"
    return header + body + footer


def write_report(result: dict, output_path: str) -> str:
    """Format the result and write it to the given file."""
    report = format_result(result)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report)
    return report
