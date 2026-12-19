# Verified Username Check

A WiFi Pineapple Pager payload that checks one username across 10 sites and only calls a hit **verified** when a made-up control name comes back empty at the same site. It is the Pager version of [adler](../../README.md)'s core idea — pure bash + `curl` + `jq`, no Python needed.

```
LOG blue  Checking @vercel across GitHub GitLab HackerNews Mastodon Bluesky Twitch Keybase Chess.com Lichess DockerHub
LOG green VERIFIED  GitHub  https://github.com/vercel
LOG green VERIFIED  GitLab  https://gitlab.com/vercel
LOG green VERIFIED  HackerNews  https://news.ycombinator.com/user?id=vercel
LOG Mastodon  not found
LOG green VERIFIED  Bluesky  https://bsky.app/profile/vercel.bsky.social
LOG green VERIFIED  Twitch  https://www.twitch.tv/vercel
LOG green VERIFIED  Chess.com  https://www.chess.com/member/vercel
LOG green VERIFIED  Lichess  https://lichess.org/@/vercel
LOG green VERIFIED  DockerHub  https://hub.docker.com/u/vercel
LOG green Done: 8 verified, 0 unproven, 2 not found.
LOG Report: /root/loot/username_check/vercel_20261218-193554.md
```

## How it works

1. `TEXT_PICKER` asks for a username (letters, digits, `.`, `_`, `-`, up to 39 chars).
2. Every site is asked twice — once for your handle, once for a made-up control name generated fresh each run (e.g. `qzx4819203`).
3. Each pair becomes one verdict:

| Verdict | Handle | Control name | Meaning |
|---|---|---|---|
| **VERIFIED** | found | missing | the site can still tell a real account from a missing one — this hit counts |
| **UNPROVEN** | any | found | the site said "found" to a name nobody has — its check is broken today, the hit means nothing |
| **UNCONFIRMED** | found/missing | blocked or error | the control check couldn't run — not counted as a hit |
| **not found** | missing | missing | no account |
| **BLOCKED** | blocked | — | the site refused the check (rate limit / 403 / 5xx) |
| **NO ANSWER** | error | — | timeout or connection error |

4. A markdown report lands in `/root/loot/username_check/<handle>_<stamp>.md` and one row is appended to `/root/loot/index.md`.

## Sites (JSON APIs only — no HTML scraping)

| Site | Check |
|---|---|
| GitHub | `api.github.com/users/<u>` |
| GitLab | `gitlab.com/api/v4/users?username=<u>` |
| Hacker News | `hacker-news.firebaseio.com/v0/user/<u>.json` |
| Mastodon | `mastodon.social/api/v1/accounts/lookup?acct=<u>` |
| Bluesky | `public.api.bsky.app` getProfile for `<u>.bsky.social` |
| Twitch | `gql.twitch.tv/gql` POST `user(login:)` — `"user":null` means missing (same fix as the adler Sherlock PR) |
| Keybase | `keybase.io/_/api/1.0/user/lookup.json` |
| Chess.com | `api.chess.com/pub/player/<u>` |
| Lichess | `lichess.org/api/user/<u>` |
| Docker Hub | `hub.docker.com/v2/users/<u>/` |

## Why not OSINT-U-Asked?

That payload (same `reconnaissance` category) dumps Sherlock's whole `data.json` at the sites with no control probe — a site that answers 200 to everything reads as "FOUND!", and `status_code` treats 403 as "not found". This one checks fewer sites but every hit is control-verified, and anything unprovable is reported as unproven, blocked or unconfirmed instead of a guess.

## Install (Pager)

```bash
scp -r Verified_Username_Check root@172.16.52.1:/root/payloads/user/reconnaissance/
ssh root@172.16.52.1 "chmod +x /root/payloads/user/reconnaissance/Verified_Username_Check/payload.sh"
```

For the official payload library, the path is `library/user/reconnaissance/Verified_Username_Check/`.

## Notes

- Read-only towards the sites: plain GETs plus the public Twitch GraphQL query. No login, no account, nothing written anywhere except `/root/loot`.
- No mutating state on the Pager → no confirmation dialog. `cleanup()` trap removes the temp row file on exit/signal.
- Unauthenticated GitHub API allows 60 requests/hour per IP; one run uses 2. If the limit is hit, GitHub shows as BLOCKED rather than guessed.
- Tested off the device with `LOG`/`TEXT_PICKER` stubs on `PATH` (`bash -n` clean; `vercel` → 8 verified, 2 not found; empty → Cancelled; invalid chars → rejected).
