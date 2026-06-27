import json
import time
from datetime import datetime, timezone
from urllib import request, error


PLATFORMS = {
    "GitHub": "https://github.com/{username}",
    "GitLab": "https://gitlab.com/{username}",
    "Reddit": "https://www.reddit.com/user/{username}",
    "Twitter/X": "https://x.com/{username}",
    "LinkedIn": "https://www.linkedin.com/in/{username}",
    "Instagram": "https://www.instagram.com/{username}",
    "Facebook": "https://www.facebook.com/{username}",
}


def _request(url: str, timeout: int = 10) -> request.addinfourl:
    req = request.Request(
        url,
        headers={
            "User-Agent": "OSINT-Master/1.0 educational authorized-use tool",
            "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
        },
    )
    return request.urlopen(req, timeout=timeout)


def _json(url: str, timeout: int = 10) -> dict | list:
    with _request(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _check_url(url: str) -> dict:
    try:
        with _request(url) as response:
            status = "Likely Found" if response.status == 200 else "Unknown"
            return {"status": status, "url": url, "evidence": f"HTTP {response.status}"}
    except error.HTTPError as exc:
        # 404 and 410 mean the profile does not exist
        if exc.code in (404, 410):
            return {"status": "Not Found", "url": url, "evidence": f"HTTP {exc.code}"}
        if exc.code == 403:
            return {"status": "Unknown", "url": url, "evidence": "HTTP 403 blocked automated check"}
        # 429 means rate limited; treat as unknown
        return {"status": "Rate Limited" if exc.code == 429 else "Unknown", "url": url, "evidence": f"HTTP {exc.code}"}
    except (error.URLError, TimeoutError):
        return {"status": "Error", "url": url, "evidence": "Request failed"}


def _iso_from_unix(timestamp: int | float | None) -> str | None:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d")


def _github_profile(username: str) -> dict | None:
    try:
        user = _json(f"https://api.github.com/users/{username}")
        events = _json(f"https://api.github.com/users/{username}/events/public")
    except error.HTTPError as exc:
        if exc.code == 404:
            return None
        return {"platform": "GitHub", "status": "Unknown", "error": f"HTTP {exc.code}"}
    except (error.URLError, TimeoutError, json.JSONDecodeError):
        return {"platform": "GitHub", "status": "Unknown", "error": "API request failed"}

    recent_event = events[0] if isinstance(events, list) and events else {}
    return {
        "platform": "GitHub",
        "status": "Found",
        "url": user.get("html_url"),
        "display_name": user.get("name"),
        "bio": user.get("bio"),
        "company": user.get("company"),
        "location": user.get("location"),
        "blog": user.get("blog"),
        "public_repos": user.get("public_repos"),
        "followers": user.get("followers"),
        "following": user.get("following"),
        "created_at": user.get("created_at"),
        "updated_at": user.get("updated_at"),
        "recent_activity": {
            "type": recent_event.get("type"),
            "repo": recent_event.get("repo", {}).get("name"),
            "created_at": recent_event.get("created_at"),
        } if recent_event else None,
        "source": "GitHub REST API",
    }


def _gitlab_profile(username: str) -> dict | None:
    try:
        users = _json(f"https://gitlab.com/api/v4/users?username={username}")
    except (error.HTTPError, error.URLError, TimeoutError, json.JSONDecodeError):
        return {"platform": "GitLab", "status": "Unknown", "error": "API request failed"}

    if not users:
        return None

    user = users[0]
    return {
        "platform": "GitLab",
        "status": "Found",
        "url": user.get("web_url"),
        "display_name": user.get("name"),
        "bio": user.get("bio"),
        "location": user.get("location"),
        "followers": user.get("followers"),
        "following": user.get("following"),
        "created_at": user.get("created_at"),
        "source": "GitLab public API",
    }


def _reddit_profile(username: str) -> dict | None:
    try:
        response = _json(f"https://www.reddit.com/user/{username}/about.json")
    except error.HTTPError as exc:
        if exc.code == 404:
            return None
        return {"platform": "Reddit", "status": "Unknown", "error": f"HTTP {exc.code}"}
    except (error.URLError, TimeoutError, json.JSONDecodeError):
        return {"platform": "Reddit", "status": "Unknown", "error": "API request failed"}

    data = response.get("data", {})
    if not data:
        return None

    return {
        "platform": "Reddit",
        "status": "Found",
        "url": f"https://www.reddit.com/user/{username}",
        "display_name": data.get("subreddit", {}).get("title") or data.get("name"),
        "bio": data.get("subreddit", {}).get("public_description"),
        "followers": data.get("subreddit", {}).get("subscribers"),
        "created_at": _iso_from_unix(data.get("created_utc")),
        "recent_activity": {
            "link_karma": data.get("link_karma"),
            "comment_karma": data.get("comment_karma"),
        },
        "source": "Reddit public JSON endpoint",
    }


def run(username: str) -> dict:
    """Check username presence across configured social platforms."""
    cleaned = username.lstrip("@").strip()
    if not cleaned:
        return {
            "type": "username",
            "input": username,
            "status": "error",
            "message": "Empty username provided.",
            "data": {},
        }

    results = {}
    for platform, template in PLATFORMS.items():
        url = template.format(username=cleaned)
        results[platform] = _check_url(url)
        time.sleep(0.25)  # Be polite to platforms

    # Public APIs provide stronger evidence than basic webpage checks.
    profiles = []
    for loader in (_github_profile, _gitlab_profile, _reddit_profile):
        profile = loader(cleaned)
        if profile:
            profiles.append(profile)
            if profile.get("status") == "Found":
                results[profile["platform"]] = {
                    "status": "Found",
                    "url": profile.get("url") or PLATFORMS[profile["platform"]].format(username=cleaned),
                    "evidence": profile.get("source", "public API"),
                }
        time.sleep(0.25)

    found_count = sum(1 for value in results.values() if value.get("status") == "Found")
    likely_count = sum(1 for value in results.values() if value.get("status") == "Likely Found")
    profile_count = sum(1 for profile in profiles if profile.get("status") == "Found")
    message = f"Username confirmed on {found_count} platform(s), with {likely_count} additional likely match(es)."
    message += f" Retrieved detailed public profile metadata from {profile_count} platform(s)."

    return {
        "type": "username",
        "input": username,
        "status": "success" if found_count > 0 else "partial",
        "message": message,
        "data": {"username": cleaned, "results": results, "profiles": profiles},
    }
