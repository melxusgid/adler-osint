"""Tests for the rule interpreter and the control-probe classification."""
from __future__ import annotations

import asyncio
import re

import httpx

from adler.engine import (
    Probe,
    SiteVerdict,
    check_site,
    classify,
    control_name,
    interpret,
    probe,
)


def _p(state: str, username: str = "someone") -> Probe:
    return Probe(site="S", username=username, url="https://s.example/x", state=state)


# --------------------------------------------------------------------------- #
# interpret()
# --------------------------------------------------------------------------- #


def test_status_code_rule():
    rule = {"errorType": "status_code", "url": "https://example.com/{}"}
    assert interpret(rule, httpx.Response(200, text=""))[0] == "found"
    assert interpret(rule, httpx.Response(404, text=""))[0] == "not_found"
    assert interpret(rule, httpx.Response(500, text=""))[0] == "error"
    assert interpret(rule, httpx.Response(403, text=""))[0] == "blocked"
    assert interpret(rule, httpx.Response(429, text=""))[0] == "blocked"


def test_status_code_errorcode_extra():
    rule = {"errorType": "status_code", "errorCode": 204}
    assert interpret(rule, httpx.Response(204, text=""))[0] == "not_found"
    assert interpret(rule, httpx.Response(200, text=""))[0] == "found"


def test_message_rule():
    rule = {"errorType": "message", "errorMsg": "No such user."}
    assert interpret(rule, httpx.Response(200, text="... No such user. ..."))[0] == "not_found"
    assert interpret(rule, httpx.Response(200, text="a normal profile"))[0] == "found"


def test_message_rule_accepts_a_list():
    rule = {"errorType": "message", "errorMsg": ["No such user.", "Sorry."]}
    assert interpret(rule, httpx.Response(200, text="Sorry."))[0] == "not_found"
    assert interpret(rule, httpx.Response(200, text="ok"))[0] == "found"


def test_message_rule_never_calls_a_4xx_found():
    # A message rule whose text vanished must not turn a 404 into a "found".
    rule = {"errorType": "message", "errorMsg": "No such user."}
    assert interpret(rule, httpx.Response(404, text="gone"))[0] == "not_found"


def test_response_url_rule():
    rule = {"errorType": "response_url"}
    assert interpret(rule, httpx.Response(200, text=""))[0] == "found"
    assert interpret(rule, httpx.Response(302, text=""))[0] == "not_found"


def test_waf_marker_is_blocked():
    rule = {"errorType": "status_code"}
    page = '<div id="challenge-error-text">Checking your browser…</div>'
    assert interpret(rule, httpx.Response(200, text=page))[0] == "blocked"


# --------------------------------------------------------------------------- #
# classify()
# --------------------------------------------------------------------------- #


def test_classify_verified():
    assert classify(_p("found"), _p("not_found", "qzx9notarealuser8472"))[0] == "verified"


def test_classify_rule_broken():
    v, why = classify(_p("found"), _p("found", "qzx9"))
    assert v == "rule_broken"
    assert "made-up name" in why


def test_classify_not_found():
    assert classify(_p("not_found"), _p("not_found", "qzx9"))[0] == "not_found"


def test_classify_unconfirmed_without_control():
    assert classify(_p("found"), None)[0] == "unconfirmed"
    assert classify(_p("found"), _p("blocked", "qzx9"))[0] == "unconfirmed"


def test_classify_blocked_and_invalid():
    assert classify(_p("blocked"), _p("not_found", "qzx9"))[0] == "blocked"
    assert classify(_p("invalid"), None)[0] == "invalid"


def test_classify_skipped_is_browser():
    assert classify(_p("skipped"), None)[0] == "browser"


def test_bundled_fixes_merge_over_sherlock_rules():
    from adler.rules import apply_fixes

    db = {
        "Twitch": {"errorType": "message", "errorMsg": "old"},
        "Reddit": {"errorType": "message"},
        "GitHub": {"errorType": "status_code"},
    }
    merged = apply_fixes(db)
    assert merged["Twitch"]["urlProbe"] == "https://gql.twitch.tv/gql"
    assert merged["Twitch"]["request_method"] == "POST"
    assert merged["Twitch"]["errorMsg"] == '"user":null'
    assert merged["Reddit"].get("browser") is True
    assert merged["GitHub"] == {"errorType": "status_code"}


def test_twitch_gql_rule_finds_and_misses():
    """The Twitch fix: a POST to the GraphQL endpoint, user:null means missing."""
    rule = {
        "errorType": "message",
        "errorMsg": '"user":null',
        "url": "https://www.twitch.tv/{}",
        "urlProbe": "https://gql.twitch.tv/gql",
        "request_method": "POST",
        "request_payload": {
            "query": "query($login: String!){user(login:$login){id login}}",
            "variables": {"login": "{}"},
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        if '"login":"xqc"' in body.replace(" ", "").replace("\n", ""):
            return httpx.Response(200, json={"data": {"user": {"id": "1", "login": "xqc"}}})
        return httpx.Response(200, json={"data": {"user": None}})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            a = await probe(client, "Twitch", rule, "xqc", 5.0)
            b = await probe(client, "Twitch", rule, "qzx9notarealuser8472", 5.0)
            return a, b

    found, missing = asyncio.run(go())
    assert found.state == "found"
    assert missing.state == "not_found"


# --------------------------------------------------------------------------- #
# control_name()
# --------------------------------------------------------------------------- #


def test_control_name_respects_regex_check():
    rule = {"regexCheck": r"^[a-z]{3,10}$"}
    name = control_name(rule)
    assert name and re.search(rule["regexCheck"], name)


def test_control_name_is_random_and_fits():
    names = {control_name({}) for _ in range(5)}
    assert len(names) == 5
    for n in names:
        assert n and re.fullmatch(r"[a-z][a-z0-9]{7,15}", n)


def test_control_name_never_returns_a_static_name_when_random_fits():
    names = {control_name({}) for _ in range(5)}
    assert "qzx9notarealuser8472" not in names


# --------------------------------------------------------------------------- #
# probe() and check_site() over a mock transport
# --------------------------------------------------------------------------- #


def test_probe_found_via_mock_transport():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/exists":
            return httpx.Response(200, text="profile")
        return httpx.Response(404, text="nope")

    rule = {"errorType": "status_code", "url": "https://example.com/{}"}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await probe(client, "Example", rule, "exists", 5.0)

    res = asyncio.run(go())
    assert res.state == "found"
    assert res.http_status == 200


def test_probe_invalid_username_skips_the_network():
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("should not be called")

    rule = {"errorType": "status_code", "url": "https://example.com/{}", "regexCheck": r"^[a-z]+$"}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await probe(client, "Example", rule, "Has-Caps-123", 5.0)

    res = asyncio.run(go())
    assert res.state == "invalid"


def test_check_site_verified_with_control():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/real":
            return httpx.Response(200, text="profile")
        return httpx.Response(404, text="nope")

    rule = {"errorType": "status_code", "url": "https://example.com/{}"}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_site(client, "Example", rule, "real", 5.0)

    v = asyncio.run(go())
    assert v.verdict == "verified"
    assert v.control is not None and v.control.state == "not_found"


def test_check_site_rule_broken_when_everything_is_200():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="welcome to my profile")

    rule = {"errorType": "status_code", "url": "https://example.com/{}"}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_site(client, "Example", rule, "real", 5.0)

    v = asyncio.run(go())
    assert v.verdict == "rule_broken"


def test_check_site_message_rule_via_mock():
    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.path.strip("/")
        if name == "real":
            return httpx.Response(200, text="<h1>real's page</h1>")
        return httpx.Response(200, text="Sorry, nobody by that name.")

    rule = {
        "errorType": "message",
        "errorMsg": "Sorry, nobody by that name.",
        "url": "https://example.com/{}",
    }

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await check_site(client, "Example", rule, "real", 5.0)

    v = asyncio.run(go())
    assert v.verdict == "verified"


# --------------------------------------------------------------------------- #
# Request identity (User-Agent) and CSV output
# --------------------------------------------------------------------------- #


def test_default_user_agent_names_adler():
    from adler.engine import DEFAULT_UA

    assert DEFAULT_UA.startswith("adler/")


def test_probe_sends_the_default_and_custom_user_agent():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["ua"] = request.headers.get("User-Agent")
        return httpx.Response(404, text="")

    rule = {"errorType": "status_code", "url": "https://example.com/{}"}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            await probe(client, "Example", rule, "someone", 5.0)
            default_ua = seen["ua"]
            await probe(client, "Example", rule, "someone", 5.0, user_agent="my-agent/1.0")
            return default_ua, seen["ua"]

    default_ua, custom_ua = asyncio.run(go())
    assert default_ua.startswith("adler/")
    assert custom_ua == "my-agent/1.0"


def test_write_csv_rows(tmp_path):
    from adler.cli import _write_csv

    v = SiteVerdict(
        "GitHub",
        "verified",
        "https://github.com/x",
        _p("found", "x"),
        _p("not_found", "k3f9xq2m7w"),
        "found, and made-up name came back empty",
    )
    out = tmp_path / "r.csv"
    _write_csv([v], str(out))
    lines = out.read_text().splitlines()
    assert lines[0] == "site,verdict,url,handle,control,why"
    assert lines[1].startswith("GitHub,verified,https://github.com/x,found,not_found,")
