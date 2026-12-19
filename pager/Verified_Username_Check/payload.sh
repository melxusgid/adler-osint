#!/bin/bash
# Title: Verified Username Check
# Description: Username OSINT with a control probe. Each site is asked twice — once for
#              your handle, once for a made-up name that cannot exist. A hit only counts
#              when the made-up name comes back empty. 10 sites, JSON APIs only.
# Author: melxusgid
# Version: 1.0
# Category: reconnaissance
#
# LED states:
#   BLUE  checking sites
#   GREEN verified hits found
#   RED   error or nothing found

LOOT_ROOT="${LOOT_ROOT:-/root/loot}"
LOOT_DIR="$LOOT_ROOT/username_check"
INDEX="$LOOT_ROOT/index.md"
# A fresh made-up name every run: it can't be blacklisted or used as a signature.
CONTROL="qzx${RANDOM}${RANDOM}"
UA="adler-pager/1.0"
SITES="GitHub GitLab HackerNews Mastodon Bluesky Twitch Keybase Chess.com Lichess DockerHub"
TMPF=""

cleanup() {
    rc=$?
    trap - EXIT INT TERM HUP
    [ -n "$TMPF" ] && rm -f "$TMPF"
    [ "$rc" -ge 128 ] && LOG "Stopped (signal $rc)."
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

http_code() {
    curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time "${2:-12}" -A "$UA" "$1" 2>/dev/null
}

profile_url() {
    case "$1" in
        GitHub)     echo "https://github.com/$2" ;;
        GitLab)     echo "https://gitlab.com/$2" ;;
        HackerNews) echo "https://news.ycombinator.com/user?id=$2" ;;
        Mastodon)   echo "https://mastodon.social/@$2" ;;
        Bluesky)    echo "https://bsky.app/profile/$2.bsky.social" ;;
        Twitch)     echo "https://www.twitch.tv/$2" ;;
        Keybase)    echo "https://keybase.io/$2" ;;
        Chess.com)  echo "https://www.chess.com/member/$2" ;;
        Lichess)    echo "https://lichess.org/@/$2" ;;
        DockerHub)  echo "https://hub.docker.com/u/$2" ;;
    esac
}

probe() {
    # $1 = site, $2 = username. Echoes one of: found | missing | blocked | error
    site="$1"; u="$2"; code=""; body=""
    case "$site" in
    GitHub)
        code=$(http_code "https://api.github.com/users/$u")
        case "$code" in 200) echo found ;; 404) echo missing ;; 403|429) echo blocked ;; *) echo error ;; esac
        ;;
    GitLab)
        body=$(curl -s --max-time 12 -A "$UA" "https://gitlab.com/api/v4/users?username=$u" 2>/dev/null)
        if [ -z "$body" ]; then echo error
        elif printf '%s' "$body" | jq -e 'type == "array" and length > 0' >/dev/null 2>&1; then echo found
        elif printf '%s' "$body" | jq -e 'type == "array"' >/dev/null 2>&1; then echo missing
        else echo error; fi
        ;;
    HackerNews)
        body=$(curl -s --max-time 12 -A "$UA" "https://hacker-news.firebaseio.com/v0/user/$u.json" 2>/dev/null)
        if [ -z "$body" ]; then echo error
        elif [ "$body" = "null" ]; then echo missing
        elif printf '%s' "$body" | jq -e '.id != null' >/dev/null 2>&1; then echo found
        else echo error; fi
        ;;
    Mastodon)
        code=$(http_code "https://mastodon.social/api/v1/accounts/lookup?acct=$u")
        case "$code" in 200) echo found ;; 404) echo missing ;; 429|503) echo blocked ;; *) echo error ;; esac
        ;;
    Bluesky)
        code=$(http_code "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=$u.bsky.social")
        case "$code" in 200) echo found ;; 400|404) echo missing ;; 429) echo blocked ;; *) echo error ;; esac
        ;;
    Twitch)
        body=$(curl -s --max-time 12 -X POST "https://gql.twitch.tv/gql" \
            -H "Client-Id: kimne78kx3ncx6brgo4mv6wki5h1ko" -H "Content-Type: application/json" \
            -d '{"query":"query($login: String!){user(login:$login){id login displayName}}","variables":{"login":"'"$u"'"}}' 2>/dev/null)
        if [ -z "$body" ]; then echo error
        elif printf '%s' "$body" | jq -e '.data.user != null' >/dev/null 2>&1; then echo found
        elif printf '%s' "$body" | jq -e '.data.user == null' >/dev/null 2>&1; then echo missing
        else echo error; fi
        ;;
    Keybase)
        body=$(curl -s --max-time 12 -A "$UA" "https://keybase.io/_/api/1.0/user/lookup.json?username=$u" 2>/dev/null)
        if [ -z "$body" ]; then echo error
        elif printf '%s' "$body" | jq -e '.them != null' >/dev/null 2>&1; then echo found
        elif printf '%s' "$body" | jq -e '.status.name == "NOT_FOUND"' >/dev/null 2>&1; then echo missing
        elif printf '%s' "$body" | jq -e '.status.name == "OK"' >/dev/null 2>&1; then echo missing
        else echo error; fi
        ;;
    Chess.com)
        code=$(http_code "https://api.chess.com/pub/player/$u")
        case "$code" in 200) echo found ;; 404) echo missing ;; 429) echo blocked ;; *) echo error ;; esac
        ;;
    Lichess)
        code=$(http_code "https://lichess.org/api/user/$u")
        case "$code" in 200) echo found ;; 404) echo missing ;; 429) echo blocked ;; *) echo error ;; esac
        ;;
    DockerHub)
        code=$(http_code "https://hub.docker.com/v2/users/$u/")
        case "$code" in 200) echo found ;; 404) echo missing ;; 429) echo blocked ;; *) echo error ;; esac
        ;;
    *) echo error ;;
    esac
}

verdict_for() {
    # $1 = handle state, $2 = control state
    if [ "$2" = "found" ]; then echo "UNPROVEN"
    elif [ "$1" = "found" ] && [ "$2" = "missing" ]; then echo "VERIFIED"
    elif [ "$1" = "found" ]; then echo "UNCONFIRMED"
    elif [ "$1" = "missing" ] && [ "$2" = "missing" ]; then echo "not found"
    elif [ "$1" = "missing" ]; then echo "UNCONFIRMED"
    elif [ "$1" = "blocked" ]; then echo "BLOCKED"
    else echo "NO ANSWER"
    fi
}

main() {
    LOG blue "Verified Username Check"
    LOG "Each site is asked twice: once for your handle, once for a made-up name ($CONTROL)."
    LOG "A hit only counts as VERIFIED when the made-up name comes back empty."

    for tool in curl jq; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            LOG red "Missing $tool. Install it first (opkg install $tool)."
            exit 1
        fi
    done

    if [ "$(http_code https://api.github.com 8)" = "000" ]; then
        LOG red "No internet access. Connect the Pager to Wi-Fi (or USB) first."
        exit 1
    fi

    resp=$(TEXT_PICKER "Enter username to check" "")
    rc=$?
    if [ "$rc" -ne 0 ] || [ -z "$resp" ]; then
        LOG "Cancelled."
        exit 0
    fi

    USERNAME=$(printf '%s' "$resp" | tr -d ' \t\r\n@')
    if ! printf '%s' "$USERNAME" | grep -Eq '^[A-Za-z0-9._-]{1,39}$'; then
        LOG red "Invalid username: use 1-39 letters, digits, dot, dash or underscore."
        exit 1
    fi

    LOG blue "Checking @$USERNAME across $SITES"
    mkdir -p "$LOOT_DIR"
    STAMP=$(date +%Y%m%d-%H%M%S)
    REPORT="$LOOT_DIR/${USERNAME}_${STAMP}.md"
    ROWS="$LOOT_DIR/.rows_${STAMP}.txt"
    TMPF="$ROWS"
    : > "$ROWS"

    VERIFIED_N=0; UNPROVEN_N=0; NOTFOUND_N=0; BLOCKED_N=0; OTHER_N=0

    for site in $SITES; do
        h=$(probe "$site" "$USERNAME")
        c=$(probe "$site" "$CONTROL")
        verdict=$(verdict_for "$h" "$c")
        url=$(profile_url "$site" "$USERNAME")
        printf '%s|%s|%s|%s|%s\n' "$site" "$verdict" "$h" "$c" "$url" >> "$ROWS"

        case "$verdict" in
            VERIFIED)   VERIFIED_N=$((VERIFIED_N + 1)); LOG green "VERIFIED  $site  $url" ;;
            UNPROVEN)   UNPROVEN_N=$((UNPROVEN_N + 1)); LOG red "UNPROVEN  $site  made-up name also found there" ;;
            "not found") NOTFOUND_N=$((NOTFOUND_N + 1)); LOG "$site  not found" ;;
            BLOCKED)    BLOCKED_N=$((BLOCKED_N + 1)); LOG red "BLOCKED  $site  site refused the check" ;;
            *)          OTHER_N=$((OTHER_N + 1)); LOG "UNCONFIRMED  $site  control check could not run ($c)" ;;
        esac
    done

    {
        echo "# Verified Username Check — @$USERNAME"
        echo
        echo "- Checked: $(date '+%Y-%m-%d %H:%M')"
        echo "- Control name: $CONTROL"
        echo
        echo "## In plain English"
        echo
        echo "A hit is only reported as VERIFIED when the same site answered \"not found\" for a made-up name ($CONTROL)."
        echo "UNPROVEN means the site said \"found\" for the made-up name too — its check is broken today and its hits mean nothing."
        echo
        echo "## Results"
        echo
        echo "| Site | Verdict | Handle | Control | Profile URL |"
        echo "|---|---|---|---|---|"
        while IFS='|' read -r rsite rverdict rh rc rurl; do
            echo "| $rsite | $rverdict | $rh | $rc | $rurl |"
        done < "$ROWS"
        echo
        echo "## Counts"
        echo
        echo "- verified: $VERIFIED_N"
        echo "- unproven: $UNPROVEN_N"
        echo "- not found: $NOTFOUND_N"
        echo "- blocked: $BLOCKED_N"
        echo "- unconfirmed / no answer: $OTHER_N"
    } > "$REPORT"

    if [ ! -f "$INDEX" ]; then
        printf '# Loot index — newest at the bottom\n\n| When | Payload | Target | Result | Report |\n|---|---|---|---|---|\n' > "$INDEX"
    fi
    printf '| %s | Verified Username Check | @%s | %s verified | %s |\n' \
        "$(date '+%Y-%m-%d %H:%M')" "$USERNAME" "$VERIFIED_N" "$REPORT" >> "$INDEX"

    if [ "$VERIFIED_N" -gt 0 ]; then
        LOG green "Done: $VERIFIED_N verified, $UNPROVEN_N unproven, $NOTFOUND_N not found."
    else
        LOG red "Done: no verified hits ($UNPROVEN_N unproven, $NOTFOUND_N not found)."
    fi
    LOG "Report: $REPORT"
}

main "$@" < /dev/null
