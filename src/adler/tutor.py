"""adler tutor — five short lessons on how username OSINT works."""
from __future__ import annotations

import asyncio
import json
import random
from dataclasses import dataclass

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from .rules import adler_home


@dataclass
class Lesson:
    number: int
    title: str
    minutes: int
    body: str
    question: str = ""
    options: tuple[str, ...] = ()
    answer: int = 0
    explain: str = ""
    demo: str = ""  # "github" | "reddit" | ""


LESSONS: tuple[Lesson, ...] = (
    Lesson(
        number=1,
        title="What a username checker really does",
        minutes=2,
        demo="github",
        body="""
Under the hood every username checker — Sherlock, Maigret, Adler — is two things:

  1. a database of site rules
  2. a loop that asks every site one question

A rule is a URL pattern plus a pass/fail test. GitHub's rule builds
https://github.com/{username} and says "exists" when the site answers HTTP 200.

That's the whole trick. Sherlock ships 481 such rules, Maigret 28,490.
The rules are the real product; the loop is an evening of code.
""",
        question="A site's rule builds https://example.com/u/{username} and treats HTTP 404 as 'no account'. What does it treat as 'account exists'?",
        options=("HTTP 200 (or any 2xx)", "HTTP 301 redirect", "A timeout", "HTTP 500 error"),
        answer=0,
        explain="status_code rules say yes to any 2xx and missing to everything else. Which is exactly why a site that starts answering 200 to everything breaks the rule — next lessons.",
    ),
    Lesson(
        number=2,
        title="The control probe",
        minutes=2,
        body="""
A rule can break. When it does, it usually fails open: the site starts saying
200 to everything and the tool calls every username "found".

So how do you know a "found" is real? Ask about a name that cannot exist.

Adler asks every site twice — once about your handle, once about a made-up
control name (a random string like k3f9xq2m7w). A hit is only "verified" when
the site finds you and stays empty for the made-up name. If the made-up name
is "found" too, the rule is broken and the hit means nothing.
""",
        question="You check alice on a site: found. The made-up name: not found. What have you proved?",
        options=(
            "The site can tell real accounts from missing ones, so the alice hit is real",
            "That the account belongs to alice the person",
            "Nothing at all",
        ),
        answer=0,
        explain="The rule works, so the account does exist. Whether it is the same human is a separate question — that needs cross-links, photos and other evidence.",
    ),
    Lesson(
        number=3,
        title="Soft 404s and rule rot",
        minutes=2,
        demo="reddit",
        body="""
Most rules are status_code rules: 200 means the account exists.

Now a site changes its missing-user page from 404 to 200 (a "soft 404"), or puts
a log-in wall in front of every profile. The rule still says 200 = found — and
now every name on earth is "found".

Reddit is a live example. Its rule searches the page for the sentence
"Sorry, nobody on Reddit goes by that name." Reddit changed its page, the
sentence is gone, so the rule matches everyone.

That is rule rot, and it is why checkers lie.
""",
        question="A site's message rule looks for 'No such user' in the page. The site redesigns and the text disappears. What happens?",
        options=(
            "Every username is reported as found",
            "Every username is reported as missing",
            "Nothing changes",
            "The tool crashes",
        ),
        answer=0,
        explain="The rule says 'missing' only when the text is present. No text means 'found' for everyone. That is a false-positive machine.",
    ),
    Lesson(
        number=4,
        title="Login walls and bot challenges",
        minutes=2,
        body="""
Half the web now answers the same way to everything: a log-in form or a
Cloudflare challenge ("Just a moment...").

The status code is still 200. The page does not say "no such user". A
status_code rule and a message rule both read that as "found".

So Adler refuses to answer for those sites. A challenge page, a 401/403 or a
429 means the verdict is BLOCKED — not found, not a hit.

A site that will not answer is not evidence.
""",
        question="Instagram returns HTTP 200 with a log-in page for a made-up handle. Your tool reports 'found'. What went wrong?",
        options=(
            "It trusted the status code without knowing what the page said",
            "Nothing — the account exists",
            "The site was too slow",
            "Its username regex was wrong",
        ),
        answer=0,
        explain="A 200 log-in page is a wall, not a profile. That is why Adler reads the page for challenge markers and reports blocked.",
    ),
    Lesson(
        number=5,
        title="Reading a rule",
        minutes=3,
        body="""
Every rule in the database uses one (or more) of three tests:

  status_code   HTTP 2xx = account exists; 3xx / 4xx / 5xx = missing
  message       download the page and look for the "not found" text
  response_url  a missing profile redirects away; 2xx in place = exists

Plus two helper fields:

  regexCheck    which usernames are valid on this site at all
  urlProbe      a different URL to ask when the profile page is not the best place

Run  adler explain <site>  to see any rule in plain English, live.
""",
        question="Which test would you pick for a site that shows a normal profile for real users and a 404 for missing ones?",
        options=("status_code", "message", "response_url", "regexCheck"),
        answer=0,
        explain="status_code is the cheapest and most common test — when the site still returns honest 404s.",
    ),
)


# --------------------------------------------------------------------------- #
# Live demos
# --------------------------------------------------------------------------- #


def _live_pair(site: str):
    """Ask one site about its own reference account and about the control name."""
    import httpx

    from .engine import control_name, probe
    from .rules import load_db

    rule = load_db()[site]
    claimed = str(rule.get("username_claimed") or "blue")
    ctrl = control_name(rule) or "qzx9notarealuser8472"

    async def go():
        async with httpx.AsyncClient() as client:
            return await asyncio.gather(
                probe(client, site, rule, claimed, 10.0),
                probe(client, site, rule, ctrl, 10.0),
            )

    claimed_probe, control_probe = asyncio.run(go())
    return claimed_probe, control_probe


def _fmt_probe(p) -> str:
    if phttp := p.http_status:
        mark = {
            "found": "[green]found[/green]",
            "not_found": "[green]not found[/green]",
            "blocked": "[red]blocked[/red]",
            "error": "[red]no answer[/red]",
        }.get(p.state, p.state)
        return f"{mark}  [dim](HTTP {phttp})[/dim]"
    return p.state


def _demo_table(console: Console, site: str, claimed, control) -> None:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="dim", no_wrap=True)
    table.add_column(style="bold", no_wrap=True)
    table.add_column()
    table.add_row("known account", claimed.username, _fmt_probe(claimed))
    table.add_row("made-up name", control.username, _fmt_probe(control))
    console.print(table)


def _demo_github(console: Console) -> None:
    console.print()
    console.print("  [bold]Live check · GitHub[/bold]")
    with console.status("  asking GitHub two questions…", spinner="dots"):
        claimed, control = _live_pair("GitHub")
    _demo_table(console, "GitHub", claimed, control)
    if claimed.state == "found" and control.state == "not_found":
        console.print(
            "  Same rule, two answers: the real account was found, the made-up name was not.\n"
            "  That is a rule you can trust."
        )
    else:
        console.print("  Today the site answered differently (network or blocking). The idea stands.")
    console.print()


def _demo_reddit(console: Console) -> None:
    console.print()
    console.print("  [bold]Live check · Reddit[/bold]")
    with console.status("  asking Reddit two questions…", spinner="dots"):
        claimed, control = _live_pair("Reddit")
    _demo_table(console, "Reddit", claimed, control)
    if control.state == "found":
        console.print(
            "  See it? A name nobody has came back [yellow]found[/yellow]. Reddit's rule can no longer\n"
            "  tell a real account from a missing one — every username looks like a hit."
        )
    elif control.state == "blocked":
        console.print(
            "  Today Reddit blocked the probe (a bot challenge). Same lesson either way:\n"
            "  a rule is only as good as the answer the site is willing to give."
        )
    else:
        console.print("  Today the control name came back empty — the rule is holding for now.")
    console.print()


DEMOS = {"github": _demo_github, "reddit": _demo_reddit}


# --------------------------------------------------------------------------- #
# Progress + runner
# --------------------------------------------------------------------------- #


def _progress_path():
    return adler_home() / "progress.json"


def _load_progress() -> dict:
    path = _progress_path()
    if path.exists():
        try:
            return json.loads(path.read_text())
        except Exception:
            pass
    return {"lessons": {}}


def _save_progress(data: dict) -> None:
    _progress_path().write_text(json.dumps(data, indent=1))


def _overview(console: Console, done: dict) -> None:
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column("#", justify="right", width=2, style="dim")
    table.add_column("lesson")
    table.add_column("status", justify="right")
    for lesson in LESSONS:
        status = "[green]done[/green]" if done.get(str(lesson.number)) else "[dim]—[/dim]"
        table.add_row(str(lesson.number), lesson.title, status)
    console.print()
    console.print("  [bold]adler tutor[/bold] · five short lessons on how username OSINT works")
    console.print()
    console.print(table)
    console.print()


def _reflow(body: str) -> str:
    """Re-wrap prose so Rich can handle the line breaks; keep indented blocks."""
    blocks = body.strip("\n").split("\n\n")
    out: list[str] = []
    for block in blocks:
        lines = block.split("\n")
        indented = [ln for ln in lines if ln.strip() and ln.startswith("  ")]
        if indented and len(indented) == len([ln for ln in lines if ln.strip()]):
            out.append("\n".join(lines))
        else:
            out.append(" ".join(ln.strip() for ln in lines if ln.strip()))
    return "\n\n".join(out)


def _run_lesson(console: Console, lesson: Lesson) -> None:
    console.print()
    console.print(
        f"  [bold]Lesson {lesson.number} of {len(LESSONS)} — {lesson.title}[/bold]"
        f"  [dim]· ~{lesson.minutes} min[/dim]"
    )
    console.print()
    console.print(Panel(Text(_reflow(lesson.body)), border_style="dim", padding=(1, 2)))
    if lesson.demo:
        DEMOS[lesson.demo](console)
    if lesson.question:
        console.print()
        console.print(f"  [bold]{lesson.question}[/bold]")
        correct = lesson.options[lesson.answer]
        options = list(lesson.options)
        random.shuffle(options)
        answer_idx = options.index(correct)
        letters = "ABCDEFGH"[: len(options)]
        for i, opt in enumerate(options):
            console.print(f"    [cyan]{letters[i]}[/cyan]  {opt}")
        answer = Prompt.ask("  answer", choices=list(letters.lower()), show_choices=False)
        idx = letters.lower().index(answer)
        console.print()
        if idx == answer_idx:
            console.print("  [green]✓ right.[/green] " + lesson.explain)
        else:
            console.print(f"  [red]✗ not quite — the answer is {letters[answer_idx]}.[/red] {lesson.explain}")
    console.print()


def run_tutor(lesson_no: int | None, console: Console) -> None:
    progress = _load_progress()
    done = progress.setdefault("lessons", {})
    _overview(console, done)

    lesson: Lesson | None
    if lesson_no is not None:
        lesson = next((les for les in LESSONS if les.number == lesson_no), None)
        if lesson is None:
            console.print(f"  [red]There is no lesson {lesson_no}. Pick 1–{len(LESSONS)}.[/red]\n")
            return
    else:
        lesson = next((les for les in LESSONS if not done.get(str(les.number))), None)
        if lesson is None:
            console.print("  You've finished all five lessons. Revisit any with [bold]adler tutor N[/bold].\n")
            return

    while lesson is not None:
        _run_lesson(console, lesson)
        done[str(lesson.number)] = True
        _save_progress(progress)
        if lesson_no is not None:
            break
        nxt = next((les for les in LESSONS if not done.get(str(les.number))), None)
        if nxt is None:
            console.print(
                "  [green]That's all five.[/green] You now know more than most people running these tools.\n"
                "  Next: try [bold]adler check <handle>[/bold] or [bold]adler doctor[/bold].\n"
            )
            break
        if not Confirm.ask(f"  Continue to lesson {nxt.number} — {nxt.title}?", default=True):
            console.print("  Progress saved. Run [bold]adler tutor[/bold] when you want to pick up here.\n")
            break
        lesson = nxt
