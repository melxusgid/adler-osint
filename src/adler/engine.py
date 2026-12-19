"""The engine: ask a site's rule about a username, then judge the answer.

Site rules come from Sherlock's data.json (MIT). Rule semantics mirror
Sherlock's own checker, with three additions that make the answer honest:

  * a bot-challenge page is "blocked", never "found" or "not found"
  * an HTTP 4xx never counts as "found", even for message-type rules
  * the caller pairs every check with a made-up control name (classify())
"""
from __future__ import annotations

import asyncio
import os
import re
import secrets
import string
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from . import __version__

# Where the local Camofox browser-REST service listens (used by rules with "browser": true).
CAMOFOX_URL = os.environ.get("ADLER_BROWSER_URL", "http://localhost:9377")
BROWSER_SESSION = "adler"
BROWSER_MIN_CHARS = 200

# Requests say what they are. A fake browser UA over a non-browser TLS stack is
# a fingerprint mismatch (and a lie); pass --user-agent or rule headers to change it.
DEFAULT_UA = f"adler/{__version__}"

DEFAULT_HEADERS = {
    "User-Agent": DEFAULT_UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

# Static fallbacks for the rare regexCheck that rejects random names.
CONTROL_NAME = "qzx9notarealuser8472"
CONTROL_FALLBACKS = ("qzx9notreal8472", "qzx9notrealx", "notarealuser9zq")

# Phrases that almost only appear on bot-challenge pages.
WAF_MARKERS = (
    "challenge-error-text",
    "AwsWafIntegration.forceRefreshToken",
    "Just a moment...",
    "Client Challenge",
    "Attention Required! | Cloudflare",
    "cf-browser-verification",
    "perimeterxIdentifiers",
    "Enable JavaScript and cookies to continue",
)


@dataclass
class Probe:
    """One site's answer to one username."""

    site: str
    username: str
    url: str
    state: str  # found | not_found | blocked | error | invalid
    http_status: int | None = None
    reason: str = ""
    elapsed_ms: int = 0

    def as_dict(self) -> dict:
        return {
            "site": self.site,
            "username": self.username,
            "url": self.url,
            "state": self.state,
            "http_status": self.http_status,
            "reason": self.reason,
        }


@dataclass
class SiteVerdict:
    """A handle check judged against its control probe."""

    site: str
    verdict: str  # verified | not_found | rule_broken | blocked | error | invalid | unconfirmed
    url: str
    handle: Probe
    control: Probe | None
    why: str

    def as_dict(self) -> dict:
        return {
            "site": self.site,
            "verdict": self.verdict,
            "url": self.url,
            "why": self.why,
            "handle": self.handle.as_dict(),
            "control": self.control.as_dict() if self.control else None,
        }


def _interpolate(template: str, username: str) -> str:
    return template.replace("{}", quote(username, safe="._-~"))


def _interpolate_payload(payload: Any, username: str) -> Any:
    if isinstance(payload, str):
        return payload.replace("{}", username)
    if isinstance(payload, dict):
        return {k: _interpolate_payload(v, username) for k, v in payload.items()}
    if isinstance(payload, list):
        return [_interpolate_payload(v, username) for v in payload]
    return payload


def _fits(rule: dict, username: str) -> bool:
    """Does the username satisfy the site's own regexCheck (if any)?"""
    pattern = rule.get("regexCheck")
    if not pattern:
        return True
    try:
        return re.search(pattern, username) is not None
    except re.error:
        return True


def control_name(rule: dict) -> str | None:
    """A random made-up username that satisfies this site's own username pattern.

    Fresh every time, so it cannot be blacklisted or used as a signature.
    """
    alphabet = string.ascii_lowercase + string.digits
    for _ in range(300):
        cand = secrets.choice(string.ascii_lowercase) + "".join(
            secrets.choice(alphabet) for _ in range(secrets.randbelow(9) + 7)
        )
        if _fits(rule, cand):
            return cand
    for cand in (CONTROL_NAME, *CONTROL_FALLBACKS):
        if _fits(rule, cand):
            return cand
    return None


def interpret(rule: dict, resp: httpx.Response) -> tuple[str, str]:
    """What does one response mean for this rule?

    Returns (state, reason) with state in found / not_found / blocked / error.
    """
    etype = rule.get("errorType", "status_code")
    types = [etype] if isinstance(etype, str) else list(etype)
    status = resp.status_code
    try:
        text = resp.text or ""
    except Exception:
        text = ""

    if status == 429 or any(m in text for m in WAF_MARKERS):
        return "blocked", f"bot challenge or rate limit (HTTP {status})"
    if status in (401, 403):
        return "blocked", f"the site refused the check (HTTP {status})"
    if status >= 500:
        return "error", f"the site errored (HTTP {status})"

    state: str | None = None
    bits: list[str] = []

    if "message" in types:
        raw = rule.get("errorMsg")
        msgs = raw if isinstance(raw, list) else ([raw] if raw else [])
        msgs = [m for m in msgs if isinstance(m, str) and m]
        if any(m in text for m in msgs):
            state = "not_found"
            bits.append("the page carries the site's “not found” text")
        else:
            state = "found"
            bits.append("the page does not carry the site's “not found” text")

    if "status_code" in types and state != "not_found":
        raw_codes = rule.get("errorCode")
        codes = raw_codes if isinstance(raw_codes, list) else ([raw_codes] if raw_codes is not None else [])
        if status in codes:
            state = "not_found"
            bits.append(f"HTTP {status} is this rule's “missing” code")
        elif status >= 300 or status < 200:
            state = "not_found"
            bits.append(f"HTTP {status} means no profile here")
        else:
            state = "found"
            bits.append(f"HTTP {status} is what a real profile answers")

    if "response_url" in types and state != "not_found":
        if 200 <= status < 300:
            state = "found"
            bits.append(f"HTTP {status} with no redirect")
        else:
            state = "not_found"
            bits.append(f"HTTP {status} — the site redirects missing profiles")

    if state is None:
        return "error", f"rule uses an unknown check type: {types}"

    # A 4xx is never a profile, even when a message rule missed its text.
    if state == "found" and 400 <= status < 500:
        state = "not_found"
        bits = [f"HTTP {status} (a missing page) even though the message check passed"]

    return state, "; ".join(bits)


async def probe(
    client: httpx.AsyncClient,
    site: str,
    rule: dict,
    username: str,
    timeout: float = 10.0,
    browser: bool = False,
    user_agent: str | None = None,
) -> Probe:
    """Run one site's rule for one username. Network errors become states."""
    start = time.perf_counter()

    def elapsed() -> int:
        return int((time.perf_counter() - start) * 1000)

    if not _fits(rule, username):
        return Probe(site, username, "", "invalid", reason="the username doesn't fit this site's pattern")

    if rule.get("browser"):
        if not browser:
            url = _interpolate(rule.get("url", ""), username)
            return Probe(site, username, url, "skipped", reason="needs a real browser — rerun with --browser")
        return await browser_probe(client, site, rule, username, timeout)

    url = _interpolate(rule.get("url", ""), username)
    probe_url = _interpolate(rule.get("urlProbe") or rule.get("url", ""), username)
    headers = {**DEFAULT_HEADERS, **(rule.get("headers") or {})}
    if user_agent:
        headers["User-Agent"] = user_agent
    method = str(rule.get("request_method") or "GET").upper()
    etype = rule.get("errorType", "status_code")
    types = [etype] if isinstance(etype, str) else list(etype)
    follow = "response_url" not in types

    kwargs: dict[str, Any] = {}
    payload = rule.get("request_payload")
    if payload is not None and method != "GET":
        kwargs["json"] = _interpolate_payload(payload, username)

    try:
        resp = await client.request(
            method,
            probe_url,
            headers=headers,
            timeout=timeout,
            follow_redirects=follow,
            **kwargs,
        )
    except httpx.TimeoutException:
        return Probe(site, username, url, "error", reason="timed out", elapsed_ms=elapsed())
    except httpx.HTTPError as exc:
        return Probe(site, username, url, "error", reason=f"connection failed ({type(exc).__name__})", elapsed_ms=elapsed())

    state, reason = interpret(rule, resp)
    return Probe(site, username, url, state, resp.status_code, reason, elapsed())


class BrowserUnavailable(RuntimeError):
    """The local Camofox browser service could not be reached."""


@dataclass
class _SnapshotResponse:
    """Duck-typed response: a browser snapshot has page text but no HTTP status."""

    status_code: int
    text: str


_browser_lock = asyncio.Lock()


async def _camofox_snapshot(client: httpx.AsyncClient, url: str, timeout: float) -> str:
    """Open a tab in Camofox, wait for the rendered accessibility snapshot, close the tab."""
    base = CAMOFOX_URL.rstrip("/")
    try:
        opened = await client.post(
            f"{base}/tabs",
            json={"url": url, "userId": "agent", "sessionKey": BROWSER_SESSION},
            timeout=30.0,
        )
        opened.raise_for_status()
        tab_id = opened.json().get("tabId")
    except (httpx.HTTPError, ValueError) as exc:
        raise BrowserUnavailable(str(exc)) from exc
    if not tab_id:
        raise BrowserUnavailable("Camofox returned no tab id")

    try:
        deadline = time.monotonic() + max(timeout, 12.0)
        text = ""
        while time.monotonic() < deadline:
            await asyncio.sleep(1.0)
            snap = await client.get(
                f"{base}/tabs/{tab_id}/snapshot", params={"userId": "agent"}, timeout=30.0
            )
            snap.raise_for_status()
            data = snap.json()
            text = data.get("snapshot") or ""
            chars = data.get("totalChars") or len(text)
            if chars >= BROWSER_MIN_CHARS:
                break
        return text
    except (httpx.HTTPError, ValueError) as exc:
        raise BrowserUnavailable(f"snapshot failed ({type(exc).__name__})") from exc
    finally:
        try:
            await client.delete(f"{base}/tabs/{tab_id}", params={"userId": "agent"}, timeout=10.0)
        except httpx.HTTPError:
            pass


async def browser_probe(
    client: httpx.AsyncClient,
    site: str,
    rule: dict,
    username: str,
    timeout: float = 20.0,
) -> Probe:
    """Fetch the profile in a real browser (Camofox) and apply the rule to the rendered text."""
    start = time.perf_counter()

    def elapsed() -> int:
        return int((time.perf_counter() - start) * 1000)

    if not _fits(rule, username):
        return Probe(site, username, "", "invalid", reason="the username doesn't fit this site's pattern")

    url = _interpolate(rule.get("url", ""), username)
    need = max(timeout, 12.0) + 5.0
    async with _browser_lock:  # one browser tab at a time
        try:
            text = await _camofox_snapshot(client, url, need)
        except BrowserUnavailable as exc:
            return Probe(
                site,
                username,
                url,
                "blocked",
                reason=f"needs browser — Camofox isn't reachable at {CAMOFOX_URL} ({exc})",
                elapsed_ms=elapsed(),
            )
    if not text.strip():
        return Probe(site, username, url, "error", reason="the browser rendered an empty page", elapsed_ms=elapsed())

    state, reason = interpret(rule, _SnapshotResponse(200, text))
    return Probe(site, username, url, state, None, reason, elapsed())


def classify(handle: Probe, control: Probe | None) -> tuple[str, str]:
    """Judge a handle result against its control probe."""
    if handle.state == "invalid":
        return "invalid", handle.reason
    if handle.state == "skipped":
        return "browser", handle.reason
    if control is None:
        return "unconfirmed", "no made-up name could pass this site's username rule — can't verify"
    if control.state == "found":
        return (
            "rule_broken",
            f"made-up name “{control.username}” was also “found” — this site's rule "
            "can't tell a real account from a missing one",
        )
    if handle.state == "found":
        if control.state == "not_found":
            return "verified", f"found, and made-up name “{control.username}” came back empty"
        return "unconfirmed", f"found, but the control check couldn't run ({control.reason})"
    if handle.state == "not_found":
        if control.state == "not_found":
            return "not_found", "no account at this URL"
        return "unconfirmed", f"not found, but the control check couldn't run ({control.reason})"
    if handle.state == "blocked":
        return "blocked", handle.reason
    return "error", handle.reason


async def check_site(
    client: httpx.AsyncClient,
    site: str,
    rule: dict,
    username: str,
    timeout: float = 10.0,
    browser: bool = False,
    user_agent: str | None = None,
) -> SiteVerdict:
    """Ask a site about the handle and about a made-up name; return the verdict."""
    if not _fits(rule, username):
        p = Probe(site, username, "", "invalid", reason="the username doesn't fit this site's pattern")
        return SiteVerdict(site, "invalid", "", p, None, p.reason)

    ctrl = control_name(rule)
    if rule.get("browser"):
        # Browser tabs are serialized inside browser_probe, so run the two checks in order.
        handle = await probe(client, site, rule, username, timeout, browser=browser, user_agent=user_agent)
        control = await probe(client, site, rule, ctrl, timeout, browser=browser, user_agent=user_agent) if ctrl else None
    else:
        jobs = [probe(client, site, rule, username, timeout, user_agent=user_agent)]
        if ctrl:
            jobs.append(probe(client, site, rule, ctrl, timeout, user_agent=user_agent))
        got = await asyncio.gather(*jobs)
        handle = got[0]
        control = got[1] if ctrl else None
    verdict, why = classify(handle, control)
    return SiteVerdict(site, verdict, handle.url, handle, control, why)


async def health_probe(
    client: httpx.AsyncClient,
    site: str,
    rule: dict,
    timeout: float = 10.0,
    browser: bool = False,
    user_agent: str | None = None,
) -> Probe:
    """The doctor's question: does this site still say no to a made-up name?"""
    ctrl = control_name(rule)
    if ctrl is None:
        return Probe(site, "", "", "error", reason="no made-up name fits this site's username rule")
    return await probe(client, site, rule, ctrl, timeout, browser=browser, user_agent=user_agent)


async def check_many(
    sites: list[str],
    db: dict[str, dict],
    username: str,
    timeout: float = 10.0,
    concurrency: int = 32,
    browser: bool = False,
    user_agent: str | None = None,
    proxy: str | None = None,
) -> list[SiteVerdict]:
    sem = asyncio.Semaphore(concurrency)

    async with httpx.AsyncClient(proxy=proxy) as client:
        async def one(name: str) -> SiteVerdict:
            async with sem:
                return await check_site(client, name, db[name], username, timeout, browser=browser, user_agent=user_agent)

        return list(await asyncio.gather(*(one(s) for s in sites)))


async def doctor_many(
    sites: list[str],
    db: dict[str, dict],
    timeout: float = 10.0,
    concurrency: int = 32,
    browser: bool = False,
    user_agent: str | None = None,
    proxy: str | None = None,
) -> list[Probe]:
    sem = asyncio.Semaphore(concurrency)

    async with httpx.AsyncClient(proxy=proxy) as client:
        async def one(name: str) -> Probe:
            async with sem:
                return await health_probe(client, name, db[name], timeout, browser=browser, user_agent=user_agent)

        return list(await asyncio.gather(*(one(s) for s in sites)))


async def explain_probes(
    site: str,
    rule: dict,
    timeout: float = 10.0,
    browser: bool = False,
    user_agent: str | None = None,
    proxy: str | None = None,
) -> tuple[Probe, Probe | None, str]:
    """Live evidence for `adler explain`: control name + the site's reference account."""
    ctrl = control_name(rule) or CONTROL_NAME
    claimed = rule.get("username_claimed")
    async with httpx.AsyncClient(proxy=proxy) as client:
        if rule.get("browser"):
            c = await probe(client, site, rule, ctrl, timeout, browser=browser, user_agent=user_agent)
            k = await probe(client, site, rule, str(claimed), timeout, browser=browser, user_agent=user_agent) if claimed else None
        else:
            jobs = [probe(client, site, rule, ctrl, timeout, user_agent=user_agent)]
            if claimed:
                jobs.append(probe(client, site, rule, str(claimed), timeout, user_agent=user_agent))
            got = await asyncio.gather(*jobs)
            c, k = got[0], (got[1] if claimed else None)
    return c, k, ctrl
