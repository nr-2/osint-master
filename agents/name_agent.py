import json
import os
import re
import unicodedata
from urllib import error, parse, request


WIKIDATA_API = "https://www.wikidata.org/w/api.php"
WIKIDATA_ENTITY_URL = "https://www.wikidata.org/wiki/Special:EntityData/{entity_id}.json"

SOCIAL_SEARCHES = {
    "LinkedIn": "https://www.google.com/search?q=site%3Alinkedin.com%2Fin+%22{query}%22",
    "Facebook": "https://www.google.com/search?q=site%3Afacebook.com+%22{query}%22",
    "Twitter/X": "https://www.google.com/search?q=site%3Ax.com+%22{query}%22",
    "Instagram": "https://www.google.com/search?q=site%3Ainstagram.com+%22{query}%22",
    "GitHub": "https://github.com/search?q=%22{query}%22&type=users",
}

WIKIDATA_SOCIAL_PROPERTIES = {
    "P2002": ("Twitter/X", "https://x.com/{value}"),
    "P2013": ("Facebook", "https://www.facebook.com/{value}"),
    "P2003": ("Instagram", "https://www.instagram.com/{value}"),
    "P2037": ("GitHub", "https://github.com/{value}"),
    "P6634": ("LinkedIn", "https://www.linkedin.com/in/{value}"),
}

WIKIDATA_CONTACT_PROPERTIES = {
    "P856": "official_website",
    "P1329": "phone_number",
    "P6375": "street_address",
}


def _clean_name(full_name: str) -> str:
    cleaned = unicodedata.normalize("NFKC", full_name).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


def _parse_name(cleaned: str) -> dict:
    parts = cleaned.split()
    return {
        "first_name": parts[0],
        "last_name": parts[-1] if len(parts) > 1 else "",
        "middle_names": parts[1:-1] if len(parts) > 2 else [],
        "full_name": cleaned,
        "name_parts": parts,
    }


def _http_json(url: str, timeout: int = 10) -> dict:
    req = request.Request(
        url,
        headers={"User-Agent": "OSINT-Master/1.0 educational authorized-use tool"},
    )
    with request.urlopen(req, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _wikidata_search(full_name: str) -> dict | None:
    params = parse.urlencode(
        {
            "action": "wbsearchentities",
            "format": "json",
            "language": "en",
            "limit": 1,
            "search": full_name,
        }
    )
    try:
        data = _http_json(f"{WIKIDATA_API}?{params}")
    except (error.URLError, TimeoutError, json.JSONDecodeError):
        return None

    matches = data.get("search", [])
    if not matches:
        return None

    match = matches[0]
    entity_id = match.get("id")
    if not entity_id:
        return None

    try:
        entity_data = _http_json(WIKIDATA_ENTITY_URL.format(entity_id=entity_id))
    except (error.URLError, TimeoutError, json.JSONDecodeError):
        entity_data = {}

    claims = entity_data.get("entities", {}).get(entity_id, {}).get("claims", {})
    social_profiles = []
    contact_details = {}

    for prop, (platform, template) in WIKIDATA_SOCIAL_PROPERTIES.items():
        for claim in claims.get(prop, []):
            value = _claim_value(claim)
            if value:
                social_profiles.append(
                    {
                        "platform": platform,
                        "value": value,
                        "url": template.format(value=parse.quote(str(value))),
                        "source": "Wikidata",
                    }
                )

    for prop, key in WIKIDATA_CONTACT_PROPERTIES.items():
        values = [_claim_value(claim) for claim in claims.get(prop, [])]
        values = [value for value in values if value]
        if values:
            contact_details[key] = values

    return {
        "source": "Wikidata",
        "entity_id": entity_id,
        "label": match.get("label"),
        "description": match.get("description"),
        "url": f"https://www.wikidata.org/wiki/{entity_id}",
        "social_profiles": social_profiles,
        "contact_details": contact_details,
    }


def _claim_value(claim: dict) -> str | None:
    mainsnak = claim.get("mainsnak", {})
    datavalue = mainsnak.get("datavalue", {})
    value = datavalue.get("value")
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return value.get("text") or value.get("id")
    return None


def _load_authorized_record(full_name: str) -> dict | None:
    """Load consented contact data from a local JSON file, if configured."""
    path = os.getenv("OSINTMASTER_NAME_RECORDS")
    if not path:
        return None

    try:
        with open(path, "r", encoding="utf-8") as handle:
            records = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {"error": f"Could not read authorized records file: {path}"}

    normalized = full_name.casefold()
    for record in records:
        if str(record.get("full_name", "")).strip().casefold() == normalized:
            return {
                "source": "authorized_local_records",
                "phone_numbers": record.get("phone_numbers", []),
                "addresses": record.get("addresses", []),
                "social_profiles": record.get("social_profiles", []),
            }
    return None


def _social_search_links(full_name: str) -> list[dict]:
    query = parse.quote(full_name)
    return [
        {
            "platform": platform,
            "url": template.format(query=query),
            "status": "manual review required",
        }
        for platform, template in SOCIAL_SEARCHES.items()
    ]


def run(full_name: str) -> dict:
    """Parse and enrich a full-name query using passive, authorized sources."""
    if not full_name or not full_name.strip():
        return {
            "type": "name",
            "input": full_name,
            "status": "error",
            "message": "Empty name provided.",
            "data": {},
        }

    cleaned = _clean_name(full_name)
    parsed = _parse_name(cleaned)

    # Public data is used first; private contact data must come from consented records.
    wikidata_profile = _wikidata_search(cleaned)
    authorized_record = _load_authorized_record(cleaned)

    contact_details = {
        "phone_numbers": [],
        "addresses": [],
        "official_websites": [],
    }
    social_profiles = []

    if wikidata_profile:
        wikidata_contacts = wikidata_profile.get("contact_details", {})
        contact_details["phone_numbers"].extend(wikidata_contacts.get("phone_number", []))
        contact_details["addresses"].extend(wikidata_contacts.get("street_address", []))
        contact_details["official_websites"].extend(wikidata_contacts.get("official_website", []))
        social_profiles.extend(wikidata_profile.get("social_profiles", []))

    if authorized_record and not authorized_record.get("error"):
        contact_details["phone_numbers"].extend(authorized_record.get("phone_numbers", []))
        contact_details["addresses"].extend(authorized_record.get("addresses", []))
        social_profiles.extend(authorized_record.get("social_profiles", []))

    data = parsed | {
        "wikidata_profile": wikidata_profile,
        "authorized_record": authorized_record,
        "contact_details": contact_details,
        "social_profiles": social_profiles,
        "social_search_links": _social_search_links(cleaned),
        "note": (
            "Full-name enrichment uses public Wikidata records, manual social search links, "
            "and optional consented local records from OSINTMASTER_NAME_RECORDS. Private "
            "phone/address scraping is intentionally not performed."
        ),
    }

    found_items = (
        len(contact_details["phone_numbers"])
        + len(contact_details["addresses"])
        + len(contact_details["official_websites"])
        + len(social_profiles)
    )
    status = "success" if wikidata_profile or authorized_record else "partial"
    message = (
        f"Parsed name into {len(parsed['name_parts'])} part(s). "
        f"Found {found_items} public or authorized enrichment item(s)."
    )
    if authorized_record and authorized_record.get("error"):
        message += f" {authorized_record['error']}"

    return {
        "type": "name",
        "input": full_name,
        "status": status,
        "message": message,
        "data": data,
    }
