# adler

![adler — Username OSINT that proves its hits](assets/banner.png)

**Username OSINT that proves its hits.**

Every check is paired with a made-up *control* name, every verdict says why, and the tool teaches you the whole thing while you use it.

```text
$ adler check vercel --site GitHub --site Reddit --site Instagram --site Spotify \
                      --site Twitch --site HackerNews --site Bluesky

  adler · checking @vercel · 7 sites · random control name per site

  FOUND — verified  (4)
    ● GitHub      github.com/vercel               HTTP 200 · control came back empty
    ● Twitch      twitch.tv/vercel                HTTP 200 · control came back empty
    ● HackerNews  news.ycombinator.com/user?id=vercel   HTTP 200 · control came back empty
    ● Bluesky     bsky.app/profile/vercel.bsky.social   HTTP 200 · control came back empty

  UNPROVEN — the site's rule can't tell a real account from a made-up one  (1)
    ! Spotify   open.spotify.com/user/vercel  control name also “found” → rule stale

  NEEDS BROWSER — this site blocks plain HTTP, so it was not checked  (2)
    ▶ Reddit     reddit.com/user/vercel     rerun with --browser
    ▶ Instagram  instagram.com/vercel       rerun with --browser

  not found: 0   not a valid name there: 0
```

With `--browser` (local Camofox) the two browser sites get checked too:

```text
$ adler check vercel --site GitHub --site Reddit --site Instagram --site Spotify \
                      --site Twitch --site HackerNews --site Bluesky --browser

  FOUND — verified  (6)
    ● GitHub      github.com/vercel          HTTP 200 · control came back empty
    ● Reddit      reddit.com/user/vercel     browser render · control came back empty
    ● Instagram   instagram.com/vercel       browser render · control came back empty
    ● Twitch      twitch.tv/vercel           HTTP 200 · control came back empty
    ● HackerNews  news.ycombinator.com/user?id=vercel   HTTP 200 · control came back empty
    ● Bluesky     bsky.app/profile/vercel.bsky.social   HTTP 200 · control came back empty

  UNPROVEN — the site's rule can't tell a real account from a made-up one  (1)
    ! Spotify   open.spotify.com/user/vercel  control name also “found” → rule stale
```

## Why another username checker?

Sherlock and Maigret check a handle against a database of per-site rules. That works — until a rule goes stale. The classic failure is silent: a site starts answering `200` to everything (a "soft 404", a log-in wall, a bot challenge), the rule keeps saying *found*, and every username on earth becomes a "hit".

The fix is one extra question. Alongside your handle, Adler asks each site about a **made-up control name** that cannot exist:

| your handle | the made-up name | verdict |
|---|---|---|
| found | not found | **FOUND — verified** |
| any | found | **UNPROVEN** — the rule is broken, the hit means nothing |
| not found | not found | not found |
| — | blocked | **BLOCKED** — a site that won't answer is not evidence |

And it explains itself as it goes: every row carries the reason, `explain` walks through any site's rule in plain English with a live test, and `tutor` is a five-lesson course with live demos.

## Install

Adler runs on Python 3.10+. Not on PyPI yet — install it from the repo:

```bash
pipx install git+https://github.com/melxusgid/adler-osint
# or run it without installing:
uvx --from git+https://github.com/melxusgid/adler-osint adler check <handle>
```

From a checkout:

```bash
uv sync
uv run adler tutor
```

## Commands

| command | what it does |
|---|---|
| `adler check <handle>` | Check a handle across the 31-site starter list (or `--site GitHub --site Reddit`, or `--all` for 481). Every site is asked about your handle **and** a made-up name. |
| `adler explain <site>` | One site's rule in plain English, then a live test: the made-up name and the site's own reference account. Tells you whether the rule works. |
| `adler doctor` | Sweeps the database with a made-up name and lists the broken rules (soft 404s). `--all` covers all 481 sites. |
| `adler tutor` | Five short lessons — what a checker really does, the control probe, soft 404s and rule rot, login walls, reading a rule. With live demos and a question each. |

Useful flags: `--json` (machine-readable output on `check` and `doctor`), `--csv PATH` (or `--csv -` for stdout), `--show-missing`, `--timeout`, `--refresh-db`, `--user-agent UA`, `--proxy URL`, `--browser` (render sites that block plain HTTP in a real browser via a local Camofox service at `localhost:9377`, or `ADLER_BROWSER_URL`). Site names are case-insensitive.

## Pager payload

`pager/Verified_Username_Check/` is a WiFi Pineapple Pager payload of the same idea: `TEXT_PICKER` asks for a handle, 10 JSON-API sites are each asked twice (handle + made-up control name), verdicts go to the Pager log, and a markdown report lands in `/root/loot/username_check/` with a row in `/root/loot/index.md`. Pure bash + `curl` + `jq`. Layout matches a PR to `hak5/wifipineapplepager-payloads` at `library/user/reconnaissance/Verified_Username_Check/`.

## What the verdicts mean

- **FOUND — verified** — the site found the handle and stayed empty for a made-up name. The rule works, so the account exists. (Whether it is the same *person* is a separate question.)
- **UNPROVEN** — the site "found" the made-up name too. Its rule is stale and every username looks like a hit; nothing on that site is trustworthy today.
- **UNCONFIRMED** — found or not, but the control check couldn't run (for example the site blocked it). Not counted as a hit.
- **BLOCKED** — the site refused the check (bot challenge, login wall, 401/403/429).
- **NO ANSWER** — timeout, connection error, or a 5xx.
- **NEEDS BROWSER** — this site only answers a real browser; rerun with `--browser` (or leave it unproven).

## Bundled rule repairs (`fixes.json`)

Sherlock's database has stale rules; Adler ships verified patches in `src/adler/fixes.json`, merged over the database on load (checked 2026-12-18):

| site | what was wrong | the fix |
|---|---|---|
| Twitch | page is a JS shell; the rule's text check matched everything | POST to Twitch's public GraphQL endpoint, `"user":null` means missing — works with plain HTTP |
| Reddit | serves a captcha to plain HTTP | `browser: true` — the rendered page still says "Sorry, nobody on Reddit goes by that name." |
| Letterboxd | 403 to plain HTTP | `browser: true` — rendered page carries the rule's not-found text |
| Linktree | 403 to plain HTTP | `browser: true` + rendered-page not-found text "The page you're looking for doesn't exist." |
| Instagram | login wall / 403 to plain HTTP | `browser: true` + rendered logged-out page says "Profile isn't available" |
| Snapchat | 403 to plain HTTP | `browser: true` + rendered page says "This content was not found" |

Measured on the 31-site starter list: `adler doctor` went from 22 working / 3 broken / 4 blocked to **23 working + 5 needs-browser / 1 broken** without a browser, and **27 working / 1 broken (Spotify) / 1 blocked** with `adler doctor --browser` (10 s). Spotify is still unsolved: its page is a JS app with no server-side difference between an existing and a missing user, and its anonymous token endpoint is blocked.

## How it works

- Site rules come from [Sherlock](https://github.com/sherlock-project/sherlock)'s `data.json` (MIT), cached at `~/.adler/sherlock-data.json` and refreshed weekly. `fixes.json` patches known-broken rules on top (see above). Rule semantics mirror Sherlock's checker, with three additions that keep verdicts honest: a bot-challenge page is `blocked` (never found or not-found), an HTTP 4xx never counts as *found* even when a message rule misses its text, and every check is paired with a control probe.
- Browser-mode sites (`"browser": true` in a rule) are fetched through a Camofox-compatible REST browser (`POST /tabs` → snapshot → `DELETE /tabs/{id}`), and the rule's text check runs over the rendered accessibility snapshot.
- The control name is generated fresh for every site on every run — a random string that satisfies the site's own `regexCheck` (so it is a valid username there) — so it cannot be blacklisted or used as a signature.
- Requests carry an honest `adler/<version>` User-Agent by default. `--user-agent` changes it; `--proxy` sends every request through an HTTP(S) proxy.
- `adler tutor` keeps your progress in `~/.adler/progress.json`.

## Name

Irene Adler is the one person who outwitted Sherlock.

## Brand

Logo, mark, banner, favicon and social preview live in [`assets/`](assets/) (`mark.svg`, `logo.svg`, `banner.svg`, `social-preview.svg`, `favicon.svg`, plus rendered PNGs and a `preview.html` sheet).

- Palette: Ink `#15171A` · Vermilion `#E34A2B` · Paper `#F4F1EA`
- Concept: one solid dot (the handle — found) beside one hollow ring (the control name — empty). That pair is the verdict.

## Use it responsibly

Adler reads public profile pages only — no logins, no scraping at scale, no personal data stored. It still asks a site about a person, so only look up your own handle or targets you are authorized to assess.

## License

MIT — see [LICENSE](LICENSE). Copyright © adler contributors.
