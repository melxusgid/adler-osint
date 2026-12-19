"""adler — a small CLI that checks usernames honestly, and explains itself."""
from __future__ import annotations

import asyncio
import csv
import difflib
import json
import sys
from typing import List, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__
from .engine import (
    Probe,
    SiteVerdict,
    check_many,
    doctor_many,
    explain_probes,
)
from .rules import STARTER, load_db, refresh_db, resolve_site

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    context_settings={"help_option_names": ["-h", "--help"]},
    help=(
        "[bold]adler[/bold] — username OSINT that proves its hits. "
        "Every check is paired with a made-up control name, and every verdict says why."
    ),
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"adler {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the version and exit.",
    ),
) -> None:
    """adler — username OSINT that proves its hits."""


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _load_db(refresh: bool) -> dict[str, dict]:
    try:
        return refresh_db() if refresh else load_db()
    except Exception as exc:  # offline with no cache
        console.print(f"[red]Could not load the site database: {escape(str(exc))}[/red]")
        console.print("Adler needs to fetch the rules once, then they are cached in ~/.adler/.")
        raise typer.Exit(1)


def _short(url: str) -> str:
    if not url:
        return ""
    u = url
    for prefix in ("https://", "http://"):
        if u.startswith(prefix):
            u = u[len(prefix):]
    if u.startswith("www."):
        u = u[4:]
    return u.rstrip("/")


def _name_list(items: list[Probe], n: int = 8) -> str:
    names = [p.site for p in items]
    shown = ", ".join(escape(s) for s in names[:n])
    if len(names) > n:
        shown += f" +{len(names) - n} more"
    return shown


def _probe_line(p: Probe) -> str:
    mark = {
        "found": "[green]found[/green]",
        "not_found": "[green]not found[/green]",
        "blocked": "[red]blocked[/red]",
        "error": "[red]no answer[/red]",
        "invalid": "[dim]skipped[/dim]",
        "skipped": "[cyan]needs browser[/cyan]",
    }.get(p.state, escape(p.state))
    bits = mark
    if p.http_status is not None:
        bits += f" [dim](HTTP {p.http_status})[/dim]"
    if p.reason:
        bits += f"  [dim]{escape(p.reason)}[/dim]"
    return bits


def _describe_rule(rule: dict) -> tuple[str, str]:
    etype = rule.get("errorType", "status_code")
    types = [etype] if isinstance(etype, str) else list(etype)
    names: list[str] = []
    hows: list[str] = []
    if "status_code" in types:
        names.append("status_code")
        extra = ""
        if rule.get("errorCode"):
            raw = rule["errorCode"]
            codes = raw if isinstance(raw, list) else [raw]
            extra = f" (HTTP {', '.join(str(c) for c in codes)} also counts as missing)"
        hows.append(f"HTTP 2xx means the account exists; anything else means it doesn't{extra}.")
    if "message" in types:
        names.append("message")
        hows.append("The page is downloaded and searched for the site's “not found” text. Present = missing; absent = exists.")
    if "response_url" in types:
        names.append("response_url")
        hows.append("Requests are sent without following redirects. 2xx in place = exists; a redirect = missing.")
    if not names:
        names.append(str(etype))
        hows.append("Unknown check type.")
    return " + ".join(names), " ".join(hows)


_VERDICT_SECTIONS = (
    ("verified", "FOUND — verified", "bold green", "●"),
    ("rule_broken", "UNPROVEN — the site's rule can't tell a real account from a made-up one", "bold yellow", "!"),
    ("unconfirmed", "UNCONFIRMED — found or not, the control check couldn't run", "yellow", "?"),
    ("browser", "NEEDS BROWSER — this site blocks plain HTTP, so it was not checked", "cyan", "▶"),
    ("blocked", "BLOCKED — the site refused to answer", "bold red", "✗"),
    ("error", "NO ANSWER — the request failed", "red", "✗"),
)


def _render_check(verdicts: list[SiteVerdict], show_missing: bool) -> None:
    buckets: dict[str, list[SiteVerdict]] = {}
    for v in verdicts:
        buckets.setdefault(v.verdict, []).append(v)

    for key, title, style, glyph in _VERDICT_SECTIONS:
        rows = buckets.get(key) or []
        if not rows:
            continue
        console.print(f"  [{style}]{escape(title)}[/{style}]  [dim]({len(rows)})[/dim]")
        table = Table.grid(padding=(0, 2))
        table.add_column(width=1)
        table.add_column(no_wrap=True)
        table.add_column(style="cyan")
        table.add_column(style="dim")
        for v in rows:
            if key == "verified":
                via = f"HTTP {v.handle.http_status}" if v.handle.http_status is not None else "browser render"
                detail = f"{via} · control came back empty"
            elif key == "rule_broken":
                detail = "control name also “found” → rule stale"
            elif key == "unconfirmed":
                detail = v.why
            elif key == "browser":
                detail = "rerun with --browser (uses a real browser)"
            else:
                detail = v.handle.reason
                if detail.startswith("bot challenge"):
                    detail = f"bot challenge (HTTP {v.handle.http_status})"
                elif detail.startswith("the site refused"):
                    detail = f"refused (HTTP {v.handle.http_status})"
            table.add_row(
                f"[{style}]{glyph}[/{style}]",
                f"[bold]{escape(v.site)}[/bold]",
                escape(_short(v.url)),
                escape(detail),
            )
        console.print(table)
        console.print()

    missing = buckets.get("not_found") or []
    invalid = buckets.get("invalid") or []
    console.print(f"  [dim]not found: {len(missing)}[/dim]   [dim]not a valid name there: {len(invalid)}[/dim]")
    if show_missing:
        if missing:
            console.print("  [dim]not found on:[/dim] " + ", ".join(escape(v.site) for v in missing))
        for v in invalid:
            console.print(f"  [dim]invalid on {escape(v.site)}: {escape(v.why)}[/dim]")
    else:
        console.print("  [dim]add --show-missing to list them[/dim]")
    console.print()


def _render_tips(verdicts: list[SiteVerdict]) -> None:
    broken = [v for v in verdicts if v.verdict == "rule_broken"]
    blocked = [v for v in verdicts if v.verdict in ("blocked", "error")]
    browser = [v for v in verdicts if v.verdict == "browser"]
    lines: list[str] = []
    if broken:
        lines.append(
            f"{len(broken)} site(s) said “found” to a made-up name too — a soft 404. "
            f"See it explained: adler explain {broken[0].site}"
        )
    if browser:
        lines.append(
            f"{len(browser)} site(s) block plain HTTP ({', '.join(v.site for v in browser[:4])}{'…' if len(browser) > 4 else ''}). "
            "Rerun with --browser to check them in a real browser (local Camofox)."
        )
    if blocked:
        lines.append(
            f"{len(blocked)} site(s) refused the check. Adler never counts a blocked page "
            "as a hit — or as a miss."
        )
    lines.append(
        "A hit is only listed as FOUND when the same site stayed empty for a made-up name. "
        "That is the whole trick; adler tutor teaches the rest."
    )
    console.print("  [bold]what you just saw[/bold]")
    for line in lines:
        console.print(f"  [dim]·[/dim] {escape(line)}")
    console.print()


def _write_csv(verdicts: list[SiteVerdict], dest: str) -> None:
    """Write site,verdict,url,handle,control,why rows; '-' = stdout."""
    rows = [("site", "verdict", "url", "handle", "control", "why")]
    for v in verdicts:
        rows.append(
            (
                v.site,
                v.verdict,
                v.url,
                v.handle.state,
                v.control.state if v.control else "",
                v.why,
            )
        )
    if dest == "-":
        csv.writer(sys.stdout).writerows(rows)
        return
    with open(dest, "w", newline="", encoding="utf-8") as fh:
        csv.writer(fh).writerows(rows)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #


@app.command()
def check(
    username: str = typer.Argument(..., help="The handle to look up."),
    site: Optional[List[str]] = typer.Option(
        None, "--site", "-s", help="Site to check (repeatable). Default: the 31-site starter list."
    ),
    all_sites: bool = typer.Option(False, "--all", help="Check every site in the database (481)."),
    timeout: float = typer.Option(10.0, "--timeout", "-t", help="Seconds to wait per request."),
    show_missing: bool = typer.Option(False, "--show-missing", help="Also list sites where the handle was not found."),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of the report."),
    refresh: bool = typer.Option(False, "--refresh-db", help="Re-download the site database first."),
    browser: bool = typer.Option(False, "--browser", help="Check sites that block plain HTTP by rendering them in a real browser (local Camofox)."),
    user_agent: Optional[str] = typer.Option(None, "--user-agent", help="User-Agent header to send (default: adler/<version>)."),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="Send every request through this proxy URL (e.g. http://127.0.0.1:8080)."),
    csv_out: Optional[str] = typer.Option(None, "--csv", help="Write results as CSV to this file ('-' for stdout)."),
) -> None:
    """Look up a handle — with a made-up control name asked at every site."""
    if all_sites and site:
        console.print("[red]Use --site or --all, not both.[/red]")
        raise typer.Exit(2)

    db = _load_db(refresh)

    if site:
        names: list[str] = []
        for raw in site:
            name = resolve_site(db, raw)
            if name is None:
                close = difflib.get_close_matches(raw, list(db), n=3, cutoff=0.4)
                hint = f" Close matches: {', '.join(close)}" if close else ""
                console.print(f"[red]No site called {escape(raw)!r} in the database.[/red]{escape(hint)}")
                raise typer.Exit(2)
            if name not in names:
                names.append(name)
    elif all_sites:
        names = list(db)
    else:
        names = [n for n in STARTER if n in db]

    if not json_out:
        console.print()
        console.print(
            f"  [bold]adler[/bold] · checking [bold]@{escape(username)}[/bold] · "
            f"{len(names)} site{'s' if len(names) != 1 else ''} · [dim]random control name per site[/dim]"
        )
        console.print()
        with console.status("[dim]asking the sites…[/dim]", spinner="dots"):
            verdicts = asyncio.run(
                check_many(names, db, username, timeout, browser=browser, user_agent=user_agent, proxy=proxy)
            )
    else:
        verdicts = asyncio.run(
            check_many(names, db, username, timeout, browser=browser, user_agent=user_agent, proxy=proxy)
        )

    if csv_out:
        _write_csv(verdicts, csv_out)
        if csv_out == "-":
            return

    if json_out:
        payload = {
            "tool": "adler",
            "version": __version__,
            "username": username,
            "sites_checked": len(names),
            "results": [v.as_dict() for v in verdicts],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    _render_check(verdicts, show_missing)
    _render_tips(verdicts)


@app.command()
def explain(
    site: str = typer.Argument(..., help="Site name, e.g. GitHub or Reddit."),
    timeout: float = typer.Option(10.0, "--timeout", "-t", help="Seconds per live request."),
    refresh: bool = typer.Option(False, "--refresh-db", help="Re-download the site database first."),
    browser: bool = typer.Option(False, "--browser", help="Render the page in a real browser (local Camofox) for sites that block plain HTTP."),
    user_agent: Optional[str] = typer.Option(None, "--user-agent", help="User-Agent header to send (default: adler/<version>)."),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="Send every request through this proxy URL (e.g. http://127.0.0.1:8080)."),
) -> None:
    """Show how one site's rule works, in plain English, with a live test."""
    db = _load_db(refresh)
    name = resolve_site(db, site)
    if name is None:
        close = difflib.get_close_matches(site, list(db), n=5, cutoff=0.3)
        hint = f" Close matches: {', '.join(close)}." if close else ""
        console.print(f"[red]No site called {escape(site)!r} in the database.[/red]{escape(hint)}")
        raise typer.Exit(1)

    rule = db[name]

    console.print()
    console.print(f"  [bold]{escape(name)}[/bold] — how Adler checks it")
    console.print()

    info = Table.grid(padding=(0, 2))
    info.add_column(style="dim", no_wrap=True)
    info.add_column()
    info.add_row("profile URL", escape(str(rule.get("url", ""))))
    if rule.get("urlProbe"):
        info.add_row("probe URL", escape(str(rule.get("urlProbe"))))
    test_name, test_how = _describe_rule(rule)
    info.add_row("test", escape(test_name))
    info.add_row("", escape(test_how))
    if rule.get("errorMsg"):
        msgs = rule["errorMsg"] if isinstance(rule["errorMsg"], list) else [rule["errorMsg"]]
        for m in msgs[:3]:
            info.add_row("not-found text", escape(f"“{str(m)[:80]}”"))
    if rule.get("regexCheck"):
        info.add_row("username rule", escape(str(rule["regexCheck"])))
    if rule.get("username_claimed"):
        info.add_row("known account", escape(str(rule["username_claimed"])))
    if rule.get("browser"):
        info.add_row("browser mode", "this site blocks plain HTTP — run with --browser")
    if rule.get("adler_fix"):
        info.add_row("adler fix", escape(str(rule["adler_fix"])))
    console.print(info)
    console.print()

    with console.status("[dim]asking it live…[/dim]", spinner="dots"):
        control, claimed, ctrl_name = asyncio.run(
            explain_probes(name, rule, timeout, browser=browser, user_agent=user_agent, proxy=proxy)
        )

    console.print("  [bold]live check[/bold]")
    live = Table.grid(padding=(0, 2))
    live.add_column(style="dim", no_wrap=True)
    live.add_column(style="bold", no_wrap=True)
    live.add_column()
    live.add_row("made-up name", escape(ctrl_name), _probe_line(control))
    if claimed is not None:
        live.add_row("known account", escape(claimed.username), _probe_line(claimed))
    console.print(live)
    console.print()

    if control.state == "found":
        console.print("  [bold red]verdict: RULE BROKEN[/bold red]")
        console.print("  A name that cannot exist passed the same test as a real account.")
        console.print("  Either the site now answers 200 for missing users, or it serves a")
        console.print("  log-in / challenge page. Every username looks like a hit on this site.")
    elif control.state == "not_found":
        console.print("  [bold green]verdict: rule works[/bold green]")
        console.print("  The made-up name came back empty, so a “found” on this site is a real")
        console.print("  signal — the site still tells real accounts from missing ones.")
    elif control.state == "blocked":
        console.print("  [bold red]verdict: blocked[/bold red]")
        console.print(f"  The site refused the made-up name ({escape(control.reason)}).")
        console.print("  Adler can't prove this rule today, so nothing here counts as a hit.")
    elif control.state == "skipped":
        console.print("  [bold cyan]verdict: needs browser[/bold cyan]")
        console.print("  This site doesn't answer plain HTTP. Rerun with --browser to see the")
        console.print("  rule tested in a real browser (local Camofox).")
    else:
        console.print("  [bold red]verdict: no answer[/bold red]")
        console.print(f"  The control check failed: {escape(control.reason)}.")
    console.print()


@app.command()
def doctor(
    all_sites: bool = typer.Option(False, "--all", help="Check every site in the database (481)."),
    limit: int = typer.Option(0, "--limit", "-n", help="Cap the number of sites."),
    timeout: float = typer.Option(10.0, "--timeout", "-t", help="Seconds to wait per request."),
    json_out: bool = typer.Option(False, "--json", help="Print JSON instead of the report."),
    refresh: bool = typer.Option(False, "--refresh-db", help="Re-download the site database first."),
    browser: bool = typer.Option(False, "--browser", help="Use a real browser (local Camofox) for sites that block plain HTTP."),
    user_agent: Optional[str] = typer.Option(None, "--user-agent", help="User-Agent header to send (default: adler/<version>)."),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="Send every request through this proxy URL (e.g. http://127.0.0.1:8080)."),
) -> None:
    """Sweep the site database with a made-up name and list the broken rules."""
    db = _load_db(refresh)
    if all_sites:
        names = list(db)
    else:
        names = [n for n in STARTER if n in db]
    if limit > 0:
        names = names[:limit]

    if not json_out:
        console.print()
        console.print(
            f"  [bold]adler doctor[/bold] · [dim]random control name per site[/dim] · "
            f"{len(names)} site{'s' if len(names) != 1 else ''}"
        )
        console.print(
            "  [dim]Each site is asked about a name nobody has: not found = the rule works; "
            "found = broken (a soft 404).[/dim]"
        )
        console.print()
        with console.status("[dim]poking the sites…[/dim]", spinner="dots"):
            probes = asyncio.run(
                doctor_many(names, db, timeout, browser=browser, user_agent=user_agent, proxy=proxy)
            )
    else:
        probes = asyncio.run(
            doctor_many(names, db, timeout, browser=browser, user_agent=user_agent, proxy=proxy)
        )

    ok = [p for p in probes if p.state == "not_found"]
    broken = [p for p in probes if p.state == "found"]
    blocked = [p for p in probes if p.state == "blocked"]
    errored = [p for p in probes if p.state in ("error", "invalid")]
    needs_browser = [p for p in probes if p.state == "skipped"]

    if json_out:
        print(json.dumps(
            {
                "tool": "adler",
                "version": __version__,
                "sites_checked": len(names),
                "working": len(ok),
                "broken": len(broken),
                "blocked": len(blocked),
                "no_answer": len(errored),
                "needs_browser": len(needs_browser),
                "broken_sites": [p.site for p in broken],
                "blocked_sites": [p.site for p in blocked],
                "no_answer_sites": [{"site": p.site, "reason": p.reason} for p in errored],
                "needs_browser_sites": [p.site for p in needs_browser],
            },
            indent=2,
            ensure_ascii=False,
        ))
        return

    console.print()
    console.print(f"  [bold green]✓ working[/bold green]     {len(ok)}")
    console.print(
        f"  [bold yellow]! broken[/bold yellow]      {len(broken)}"
        + (f"    [dim]{_name_list(broken)}[/dim]" if broken else "")
    )
    console.print(
        f"  [bold red]⛔ blocked[/bold red]     {len(blocked)}"
        + (f"    [dim]{_name_list(blocked)}[/dim]" if blocked else "")
    )
    console.print(
        f"  [red]? no answer[/red]   {len(errored)}"
        + (f"    [dim]{_name_list(errored)}[/dim]" if errored else "")
    )
    if needs_browser:
        console.print(
            f"  [cyan]▶ needs browser[/cyan] {len(needs_browser)}"
            + f"    [dim]{_name_list(needs_browser)}[/dim]"
            + "   [dim]rerun with --browser[/dim]"
        )
    console.print()

    if broken:
        console.print("  [bold]Broken rules — they say “found” to a name nobody has:[/bold]")
        for p in broken:
            console.print(
                f"    [yellow]![/yellow] [bold]{escape(p.site)}[/bold]  "
                f"[dim]HTTP {p.http_status} — {escape(p.reason)}[/dim]"
            )
        console.print()
        console.print(f"  See one explained: [bold]adler explain {escape(broken[0].site)}[/bold]")
        console.print()


@app.command()
def tutor(
    lesson: Optional[int] = typer.Argument(
        None, help="Lesson number (1–5). Omit it to continue where you left off."
    ),
) -> None:
    """Five short lessons on how username OSINT works — with live demos."""
    from .tutor import run_tutor

    run_tutor(lesson, console)


main = app
