"""Site database access: Sherlock's data.json (MIT), cached under ~/.adler/."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import httpx

FIXES_PATH = Path(__file__).with_name("fixes.json")

DB_URL = (
    "https://raw.githubusercontent.com/sherlock-project/sherlock/"
    "master/sherlock_project/resources/data.json"
)

# 31 well-known sites. Every one of them is a key in the Sherlock database.
STARTER: list[str] = [
    "GitHub",
    "GitLab",
    "Reddit",
    "HackerNews",
    "Bluesky",
    "mastodon.social",
    "Instagram",
    "Twitter",
    "TikTok",
    "YouTube",
    "Telegram",
    "Twitch",
    "Steam Community (User)",
    "Pinterest",
    "SoundCloud",
    "Spotify",
    "Medium",
    "Substack",
    "threads",
    "LinkedIn",
    "Snapchat",
    "Kaggle",
    "Keybase",
    "PyPi",
    "npm",
    "Docker Hub",
    "Letterboxd",
    "GoodReads",
    "Duolingo",
    "Patreon",
    "Linktree",
]


def adler_home() -> Path:
    home = Path(os.environ.get("ADLER_HOME") or (Path.home() / ".adler"))
    home.mkdir(parents=True, exist_ok=True)
    return home


def _cache_path() -> Path:
    return adler_home() / "sherlock-data.json"


def _load_fixes() -> dict[str, dict]:
    """Adler's own verified rule repairs (bundled fixes.json)."""
    try:
        raw = json.loads(FIXES_PATH.read_text())
    except Exception:
        return {}
    return {k: v for k, v in raw.items() if not k.startswith("_") and isinstance(v, dict)}


def apply_fixes(db: dict[str, dict]) -> dict[str, dict]:
    """Merge the bundled repairs over a site database (patches, not replacements)."""
    merged = dict(db)
    for site, patch in _load_fixes().items():
        base = dict(merged.get(site, {}))
        base.update(patch)
        merged[site] = base
    return merged


def refresh_db(timeout: float = 30.0) -> dict[str, dict]:
    """Download the Sherlock site database and cache it locally."""
    resp = httpx.get(DB_URL, timeout=timeout, follow_redirects=True)
    resp.raise_for_status()
    raw = resp.json()
    sites = {k: v for k, v in raw.items() if not k.startswith("$") and isinstance(v, dict)}
    _cache_path().write_text(json.dumps(sites, ensure_ascii=False))
    return apply_fixes(sites)


def load_db(max_age_hours: float = 24 * 7) -> dict[str, dict]:
    """Load the cached database, refreshing it when it is older than a week."""
    path = _cache_path()
    if path.exists() and (time.time() - path.stat().st_mtime) < max_age_hours * 3600:
        try:
            return apply_fixes(json.loads(path.read_text()))
        except Exception:
            pass
    try:
        return refresh_db()
    except Exception:
        if path.exists():
            return apply_fixes(json.loads(path.read_text()))
        raise


def resolve_site(db: dict[str, dict], query: str) -> str | None:
    """Case-insensitive exact or unique-substring match for a site name."""
    if query in db:
        return query
    q = query.strip().lower()
    for name in db:
        if name.lower() == q:
            return name
    matches = [n for n in db if q in n.lower()]
    if len(matches) == 1:
        return matches[0]
    return None
