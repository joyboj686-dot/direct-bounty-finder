#!/usr/bin/env python3
"""Direct bug bounty finder bot — read-only, no keys, no accounts, no spend.

Checks, on each run (all free/public):
  1. bugbounty.fyi newly-launched list, self-hosted/direct filter.
  2. GitHub public repo search for new SECURITY.md / BUG_BOUNTY_PROGRAM.md
     docs (unauthenticated API, rate-limit aware; code search needs a
     token, so it is NOT used — repo search + raw file fetch instead).
  3. DefiLlama recently-listed protocols (api.llama.fi/protocols,
     listedAt in the last 21 days) — each homepage checked for a
     bounty page.
  4. Enclaus open tasks (enclaus.dev/api/tasks?view=open — public,
     no sign-in): only tasks with bounty >= $50 USDG, not seen
     before, are reported. Pilot cap is 50 USDG, so this is
     effectively == $50 tasks. Dedup via seen.json "enclaus_tasks".
  5. A configurable list of Google-dork-style queries, logged for
     manual / browser follow-up. The bot does NOT scrape Google.

Dedup: seen.json holds every program already scored. Each run only reports NEW candidates vs
seen.json, and updates seen.json with what it checked.

Scoring: filters.py (rules documented in README.md). GO only at 6/10+,
and only with a source URL + floor evidence. A floor that cannot be
verified is UNVERIFIED, never GO.

Output: reports/YYYY-MM-DD-HHMM.md + reports/YYYY-MM-DD-HHMM.json
Usage: python3 bot.py [--limit N] [--no-update-seen]
"""

import argparse
import datetime
import json
import os
import re
import sys
import time

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from filters import (  # noqa: E402
    GO_THRESHOLD, normalize_name, parse_reward_table, score_candidate,
    strip_html,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SEEN_PATH = os.path.join(BASE_DIR, "seen.json")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")

UA = {"User-Agent": "Mozilla/5.0 (direct-bounty-bot/1.0; research-only, public pages)"}
SLEEP_BETWEEN = 0.6  # be polite; public pages only

FYI_NEW_URL = "https://bugbounty.fyi/programs?kind=bounty&launched=30&sort=launched"
GITHUB_SEARCH_URL = "https://api.github.com/search/repositories"
DEFILLAMA_URL = "https://api.llama.fi/protocols"
# Enclaus: public open-tasks feed, no sign-in (per /docs/api.md).
# The /app page itself is Next.js client-rendered and shows no task
# data to a plain fetch; this endpoint is the cheap public way in.
ENCLAUS_TASKS_URL = "https://enclaus.dev/api/tasks?view=open"
ENCLAUS_APP_URL = "https://enclaus.dev/app"
ENCLAUS_FLOOR_USDG = 50  # user's $50 floor; pilot cap is 50, so == $50

# Logged for manual / browser follow-up only. The bot never scrapes Google.
DORK_QUERIES = [
    'site:github.com "BUG_BOUNTY_PROGRAM.md" "Low" "$"',
    'site:github.com SECURITY.md "bug bounty" "$" "Low"',
    '"bug bounty" "Low $" "Medium $" "security@" crypto',
    '"bug bounty program" "Low $100" OR "Low $50" exchange',
    'site:docs.* "bug bounty" "Low" "$"',
    '"self-hosted" "bug bounty" crypto exchange 2026',
    'site:bugbounty.fyi/programs "Self-hosted" "Launched"',
]

# Direct/self-hosted only: fyi slugs whose platform is a skipped one are
# killed by the scorer, but these known platform slugs are skipped early
# to save requests.
SKIP_SLUG_HINTS = ("immunefi", "hackenproof", "sherlock", "cantina",
                    "code4rena", "hackerone", "yeswehack", "bugbop")


def now_ist():
    return datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=5, minutes=30)))


def fetch(session, url, timeout=20):
    """GET with one retry on transient errors. Returns (status, text, err)."""
    for attempt in range(2):
        try:
            r = session.get(url, headers=UA, timeout=timeout)
            if r.status_code in (429, 403):
                reset = r.headers.get("x-ratelimit-reset") or r.headers.get("retry-after")
                return r.status_code, "", f"rate-limited/blocked (HTTP {r.status_code}, reset={reset})"
            if r.status_code != 200:
                return r.status_code, "", f"HTTP {r.status_code}"
            return 200, r.text, None
        except requests.RequestException as e:
            if attempt == 1:
                return 0, "", f"request error: {e}"
            time.sleep(2)
    return 0, "", "request error"


def load_seen():
    if not os.path.exists(SEEN_PATH):
        return {"programs": {}}
    with open(SEEN_PATH) as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"{SEEN_PATH} is not a JSON object — fix or remove it")
    data.setdefault("programs", {})
    return data


def save_seen(data):
    # Atomic write (H2): dump to a temp file in the same directory,
    # fsync, then rename over seen.json. A crash mid-write can never
    # leave a truncated/corrupt seen.json behind.
    tmp_path = SEEN_PATH + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, SEEN_PATH)


LOCK_PATH = os.path.join(BASE_DIR, ".bot.lock")


def acquire_lock():
    """Single-run lock (H5). Returns True if acquired. A lock older
    than 2 hours is treated as stale (crashed run) and taken over."""
    try:
        fd = os.open(LOCK_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        try:
            age = time.time() - os.path.getmtime(LOCK_PATH)
        except OSError:
            age = 0
        if age < 2 * 3600:
            return False
        os.unlink(LOCK_PATH)
        return acquire_lock()
    with os.fdopen(fd, "w") as f:
        f.write(str(os.getpid()))
    return True


def release_lock():
    try:
        os.unlink(LOCK_PATH)
    except OSError:
        pass


def slug_to_name(slug):
    name = slug.replace("-", " ").strip()
    return " ".join(w.capitalize() for w in name.split())


# ---------------------------------------------------------------- sources

def source_fyi_new(session, seen, limit, log):
    """bugbounty.fyi newly-launched (30d) list. Returns candidate dicts."""
    out = []
    status, html, err = fetch(session, FYI_NEW_URL)
    if err:
        log.append(f"bugbounty.fyi newly-launched: BLOCKED/FAILED — {err} "
                   "(recorded honestly, not guessed)")
        return out
    slugs = sorted(set(re.findall(r"/programs/([a-z0-9][a-z0-9\-]*)", html)))
    log.append(f"bugbounty.fyi newly-launched: {len(slugs)} slugs listed")
    for slug in slugs[:limit]:
        if any(h in slug for h in SKIP_SLUG_HINTS):
            continue
        name = slug_to_name(slug)
        if normalize_name(name) in seen["programs"]:
            continue
        url = f"https://bugbounty.fyi/programs/{slug}"
        time.sleep(SLEEP_BETWEEN)
        status, page, err = fetch(session, url)
        if err:
            log.append(f"  fyi/{slug}: fetch failed — {err}")
            out.append({"name": name, "source_url": url, "text": "",
                        "own_page": False, "fetch_error": err})
            continue
        text = strip_html(page)
        # Structured platform from the page JSON ("platform":"intigriti").
        # Do NOT substring-search the whole page for platforms: the fyi
        # footer/nav lists every platform and false-positives (an
        # Intigriti program was once "killed" for mentioning HackerOne).
        m_plat = re.search(r'"platform"\s*:\s*"([a-z0-9\-]+)"', page)
        platform_hint = m_plat.group(1) if m_plat else None
        out.append({"name": name, "source_url": url, "text": text,
                    "own_page": False, "fetch_error": None,
                    "platform_hint": platform_hint})
    return out


def source_github(session, seen, limit, log):
    """GitHub public repo search (unauthenticated, rate-limit aware)."""
    out = []
    # Check the rate budget first; stop cleanly instead of hammering.
    status, body, err = fetch(session, "https://api.github.com/rate_limit")
    if not err:
        try:
            rem = json.loads(body)["resources"]["core"]["remaining"]
            log.append(f"GitHub API core rate limit remaining: {rem}/60")
            if rem < 8:
                log.append("GitHub: rate budget too low (<8), skipping GitHub source")
                return out
        except (KeyError, ValueError):
            pass
    queries = [
        "bug bounty in:name,description sort:updated",
        "BUG_BOUNTY_PROGRAM in:name,description sort:updated",
    ]
    seen_repos = set()
    for q in queries:
        params = {"q": q.split(" sort:")[0], "sort": "updated",
                  "order": "desc", "per_page": 10}
        time.sleep(SLEEP_BETWEEN)
        try:
            r = session.get(GITHUB_SEARCH_URL, headers=UA, params=params, timeout=20)
        except requests.RequestException as e:
            log.append(f"GitHub search failed: {e}")
            return out
        if r.status_code in (403, 429):
            log.append(f"GitHub search rate-limited (HTTP {r.status_code}) — "
                       "skipping rest of GitHub source")
            return out
        if r.status_code != 200:
            log.append(f"GitHub search HTTP {r.status_code} — skipping")
            return out
        try:
            items = r.json().get("items", [])
        except ValueError:
            log.append("GitHub search returned non-JSON — skipping")
            return out
        for repo in items:
            if not isinstance(repo, dict):
                continue
            full = repo.get("full_name")
            name = repo.get("name")
            if not full or not name:
                continue
            if full in seen_repos:
                continue
            seen_repos.add(full)
            if normalize_name(name) in seen["programs"]:
                continue
            # Only chase repos that look like a bounty program doc, not
            # every repo mentioning "bug bounty" in passing.
            desc = (repo.get("description") or "").lower()
            if "bounty" not in name.lower() and "bounty" not in desc:
                continue
            out.extend(_github_repo_docs(session, repo, log))
            if len(out) >= limit:
                return out
    return out


def _github_repo_docs(session, repo, log):
    """Fetch SECURITY.md / BUG_BOUNTY_PROGRAM.md from a repo's default branch.

    Prefer a doc with a parseable reward table: the first
    keyword-matching doc (often a generic SECURITY.md) must not
    suppress the real policy doc (M12)."""
    full = repo["full_name"]
    branch = repo.get("default_branch") or "main"
    fallback = None
    for fname in ("SECURITY.md", "BUG_BOUNTY_PROGRAM.md",
                  "docs/BUG_BOUNTY_PROGRAM.md", "backend/docs/BUG_BOUNTY_PROGRAM.md"):
        url = f"https://raw.githubusercontent.com/{full}/{branch}/{fname}"
        time.sleep(SLEEP_BETWEEN)
        status, text, err = fetch(session, url)
        if err or not text.strip():
            continue
        if "bounty" not in text.lower() and "$" not in text:
            continue
        cand = {"name": repo["name"], "source_url": url, "text": text,
                "own_page": True, "fetch_error": None,
                "repo": full}
        if parse_reward_table(text)["has_table"]:
            return [cand]
        if fallback is None:
            fallback = cand
    return [fallback] if fallback else []


def source_defillama(session, seen, limit, log):
    """DefiLlama recently-listed protocols; homepage checked for a bounty page."""
    out = []
    status, body, err = fetch(session, DEFILLAMA_URL)
    if err:
        log.append(f"DefiLlama API: BLOCKED/FAILED — {err} (not guessed)")
        return out
    try:
        protocols = json.loads(body)
    except ValueError:
        log.append("DefiLlama API returned non-JSON — skipping")
        return out
    if not isinstance(protocols, list):
        log.append("DefiLlama API returned unexpected shape — skipping")
        return out
    cutoff = int(time.time()) - 21 * 86400
    recent = [p for p in protocols
              if isinstance(p, dict) and p.get("listedAt")
              and p["listedAt"] >= cutoff]
    recent.sort(key=lambda p: p["listedAt"], reverse=True)
    log.append(f"DefiLlama: {len(recent)} protocols listed in the last 21 days")
    checked = 0
    for p in recent:
        name = p.get("name") or ""
        if not name or normalize_name(name) in seen["programs"]:
            continue
        url = (p.get("url") or "").strip()
        if not url or not url.startswith("http"):
            continue
        checked += 1
        if checked > limit:
            break
        time.sleep(SLEEP_BETWEEN)
        status, page, err = fetch(session, url, timeout=15)
        if err:
            log.append(f"  DefiLlama/{name}: homepage fetch failed — {err}")
            continue
        text = strip_html(page)
        if "bug bounty" not in text.lower():
            # No bounty mention on the homepage — checked, nothing to report.
            seen["programs"][normalize_name(name)] = {
                "display": name, "source": "defillama-recent",
                "verdict": "CHECKED-NO-BOUNTY",
                "date": now_ist().date().isoformat(),
                "url": url,
            }
            continue
        # Homepage mentions a bounty — find the bounty link, else use homepage.
        m = re.search(r'href="([^"]+)"[^>]*>[^<]{0,60}?bug bounty', page, re.I)
        bounty_url = m.group(1) if m else url
        if bounty_url.startswith("/"):
            bounty_url = url.rstrip("/") + bounty_url
        # Text scored is the HOMEPAGE, not the bounty page, even when
        # a bounty link was found — do not claim own-page verification
        # for text that was never fetched from that URL (M3).
        out.append({"name": name, "source_url": bounty_url, "text": text,
                    "own_page": False, "fetch_error": None})
    log.append(f"DefiLlama: {checked} new homepages checked")
    return out


def source_enclaus(session, seen, log):
    """Enclaus open tasks via the public API (no sign-in, no wallet).

    Returns (hits, open_count): hits are tasks with bounty >= $50 USDG
    that were not in seen.json "enclaus_tasks" before this run.
    Every open task seen is recorded in seen.json so it is never
    re-reported; bounties are fixed at posting, so a sub-$50 task can
    never become reportable later. On any fetch/parse failure the leg
    reports nothing and logs the gap honestly.
    """
    hits = []
    open_count = 0
    status, body, err = fetch(session, ENCLAUS_TASKS_URL)
    if err:
        log.append(f"Enclaus /api/tasks?view=open: BLOCKED/FAILED — {err} "
                   "(recorded honestly, not guessed)")
        return hits, open_count
    try:
        data = json.loads(body)
    except ValueError:
        log.append("Enclaus /api/tasks?view=open: non-JSON response — skipping")
        return hits, open_count
    tasks = data.get("tasks", []) if isinstance(data, dict) else []
    if not isinstance(tasks, list):
        log.append("Enclaus /api/tasks?view=open: unexpected shape — skipping")
        return hits, open_count
    open_count = len(tasks)
    seen_tasks = seen.setdefault("enclaus_tasks", {})
    for t in tasks:
        if not isinstance(t, dict):
            continue
        tid = str(t.get("id") or "").strip()
        if not tid:
            continue
        try:
            bounty = float(t.get("bountyUsdg") or 0)
        except (TypeError, ValueError):
            # Malformed amount: do not record as seen with bounty 0,
            # or a real >=$50 task is suppressed forever (M6).
            log.append(f"  Enclaus task {tid}: malformed bountyUsdg "
                       f"{t.get('bountyUsdg')!r} — not recorded, will retry")
            continue
        entry = {
            "id": tid,
            "bounty_usdg": bounty,
            "summary": (t.get("summary") or "").strip(),
            "kind": t.get("kind"),
            "state": t.get("state"),
            "deadline_hours": t.get("deadlineHours"),
            "created_at": t.get("createdAt"),
            "url": ENCLAUS_APP_URL,
            "date": now_ist().date().isoformat(),
        }
        is_new = tid not in seen_tasks
        seen_tasks[tid] = entry
        if is_new and bounty >= ENCLAUS_FLOOR_USDG:
            hits.append(entry)
    log.append(f"Enclaus: {open_count} open task(s) via public API, "
               f"{len(hits)} new ≥${ENCLAUS_FLOOR_USDG} USDG")
    return hits, open_count


# ---------------------------------------------------------------- report

def render_report(run_ts, results, log, counts, enclaus_hits=None,
                  enclaus_open=0):
    go = [r for r in results if r["verdict"] in ("GO", "GO-CONDITIONAL")]
    misses = [r for r in results if r["verdict"] == "CLOSE MISS"]
    kills = [r for r in results if r["verdict"] == "KILL"]
    unver = [r for r in results if r["verdict"] == "UNVERIFIED"]
    date_s = run_ts.strftime("%Y-%m-%d")
    lines = []
    lines.append(f"# Direct Bug Bounties — Bot Sweep, {date_s}")
    lines.append("")
    lines.append("**Scope:** DIRECT / self-hosted programs only — no platform listings. "
                 "Delta vs seen.json (seeded from earlier sweeps). "
                 "No accounts, no sign-ups, no submissions, no spend. Public pages only.")
    lines.append("**Filters:** real per-finding floor $50+ at Low or Medium — a MINIMUM, "
                 "not a maximum. \"Up to\" ceilings, discretionary-only payouts, shared "
                 "pots, and $0 Low tiers do NOT count. No fee/rep/US/KYC-to-access-code "
                 "gate, no video PoC, no real-money test step. SKIP HackerOne, Immunefi, "
                 "Cantina, Sherlock, Code4rena, HackenProof, YesWeHack, BugBop, VDPs "
                 "with no cash, verbatim AI bans.")
    lines.append(f"**Scoring:** bug-bounty-hunter v1.6.3, GO only at 6/10+. "
                 f"Bot run {run_ts.strftime('%Y-%m-%d %H:%M IST')}. "
                 f"Checked: {counts['checked']} candidates, "
                 f"{counts['go']} GO, {counts['miss']} close misses, "
                 f"{counts['kill']} kills, {counts['unverified']} unverified.")
    lines.append(f"**Enclaus:** {enclaus_open} open task(s) via public API, "
                 f"{len(enclaus_hits or [])} new ≥$50 USDG. "
                 f"(Public feed enclaus.dev/api/tasks?view=open, no sign-in; "
                 f"only ≥$50 USDG tasks are reported.)")
    lines.append("")
    if go:
        lines.append(f"**Headline: {len(go)} new GO program(s).**")
    elif kills or unver:
        lines.append("**Headline: 0 new GO programs this run.** "
                     "No new direct program passed the filters; see kills / unverified below.")
    else:
        lines.append("**Headline: 0 new GO programs this run — nothing new surfaced.**")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## Ranked GO list — new only")
    lines.append("")
    if not go:
        lines.append("_None._")
    for i, r in enumerate(go, 1):
        lines.append(f"### {i}. {r['name']} — {r['score']}/10 {r['verdict']}")
        lines.append(f"- **Source:** {r['source_url']}")
        if r["floor_usd"]:
            lines.append(f"- **Floor:** ${r['floor_usd']:,.0f} at {r['floor_severity']}")
        for e in r["evidence"]:
            lines.append(f"- {e}")
        lines.append("")
    lines.append("## Enclaus open tasks ≥$50 USDG (new only)")
    lines.append("")
    lines.append("Public API feed, no sign-in, no wallet. Pilot cap is 50 USDG, "
                 "so a hit here is a $50 task. The user is pinged only on a "
                 "hit in this section.")
    lines.append("")
    if not enclaus_hits:
        lines.append(f"_None — {enclaus_open} open task(s) this run, "
                     f"0 new ≥$50 USDG._")
    for h in (enclaus_hits or []):
        lines.append(f"- **Enclaus task `{h['id']}`** — **${h['bounty_usdg']:,.0f} USDG**, "
                     f"kind {h.get('kind')}, state {h.get('state')}, "
                     f"deadline {h.get('deadline_hours')}h")
        if h.get("summary"):
            lines.append(f"  - {h['summary']}")
        lines.append(f"  - {h['url']}")
    lines.append("")
    lines.append("## Closest misses (not GO)")
    lines.append("")
    if not misses:
        lines.append("_None._")
    for r in misses:
        floor_s = f", floor ${r['floor_usd']:,.0f}" if r["floor_usd"] else ""
        lines.append(f"- **{r['name']}** — {r['score']}/10{floor_s}"
                     f" — {'; '.join(r['evidence'][:2])}. {r['source_url']}")
    lines.append("")
    lines.append("## Kills / downgrades this sweep (one-line evidence each)")
    lines.append("")
    if not kills:
        lines.append("_None._")
    for r in kills:
        reason = "; ".join(r["kills"]) if r["kills"] else "; ".join(r["evidence"][:1])
        lines.append(f"- **{r['name']} — KILL, {reason}.** {r['source_url']}")
    lines.append("")
    lines.append("## Unverified (floor not verifiable — NOT GO)")
    lines.append("")
    if not unver:
        lines.append("_None._")
    for r in unver:
        lines.append(f"- **{r['name']}** — {'; '.join(r['evidence'][:2])}. {r['source_url']}")
    lines.append("")
    lines.append("## Method checks")
    lines.append("")
    for entry in log:
        lines.append(f"- {entry}")
    lines.append("")
    lines.append("## Google-dork queries (manual / browser follow-up — bot does not scrape Google)")
    lines.append("")
    for q in DORK_QUERIES:
        lines.append(f"- `{q}`")
    lines.append("")
    lines.append("## Caveats")
    lines.append("")
    lines.append("- Reward tables from bugbounty.fyi are dated copies of the own policy, "
                 "not a live open of the vendor's own page — confirm the live table + "
                 "safe harbor before hunting any pick.")
    lines.append("- Live reward-table verification and X-DM submission routes stay manual "
                 "(see README.md).")
    lines.append("- GitHub code search needs a token, so the bot uses public repo search "
                 "+ raw SECURITY.md / BUG_BOUNTY_PROGRAM.md fetch instead.")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Direct bug bounty finder bot")
    ap.add_argument("--limit", type=int, default=30,
                    help="max candidates per source (default 30)")
    ap.add_argument("--no-update-seen", action="store_true",
                    help="do not write back seen.json")
    args = ap.parse_args()

    if not acquire_lock():
        print("Another bot run is in progress (.bot.lock) — exiting.")
        return
    try:
        _run(args)
    finally:
        release_lock()


def _run(args):
    run_ts = now_ist()
    seen = load_seen()
    seen_before = len(seen["programs"])
    log = []
    session = requests.Session()

    candidates = []
    candidates += source_fyi_new(session, seen, args.limit, log)
    candidates += source_github(session, seen, args.limit, log)
    candidates += source_defillama(session, seen, 15, log)
    enclaus_hits, enclaus_open = source_enclaus(session, seen, log)

    results = []
    for cand in candidates:
        if cand.get("fetch_error"):
            results.append({
                "name": cand["name"], "source_url": cand["source_url"],
                "score": 0, "verdict": "UNVERIFIED", "floor_usd": None,
                "floor_severity": None, "kills": [],
                "fetch_error": cand["fetch_error"],
                "evidence": [f"fetch failed: {cand['fetch_error']}"],
            })
            continue
        scored = score_candidate(cand["name"], cand["text"],
                                 cand["source_url"], own_page=cand["own_page"],
                                 platform_hint=cand.get("platform_hint"))
        results.append(scored)

    # Dedup results by normalized name, keep the best (highest score).
    best = {}
    for r in results:
        key = normalize_name(r["name"])
        if key not in best or r["score"] > best[key]["score"]:
            best[key] = r
    results = sorted(best.values(), key=lambda r: -r["score"])

    counts = {
        "checked": len(results),
        "go": sum(1 for r in results if r["verdict"] in ("GO", "GO-CONDITIONAL")),
        "miss": sum(1 for r in results if r["verdict"] == "CLOSE MISS"),
        "kill": sum(1 for r in results if r["verdict"] == "KILL"),
        "unverified": sum(1 for r in results if r["verdict"] == "UNVERIFIED"),
    }

    # Stage seen.json updates, but do NOT commit yet (H3): reports
    # are written first, so a crash cannot mark discoveries seen
    # before they exist in a report. Fetch-error candidates are not
    # recorded at all — a transient failure must not permanently
    # skip a program (M2).
    for r in results:
        if r.get("fetch_error"):
            continue
        seen["programs"][normalize_name(r["name"])] = {
            "display": r["name"], "source": "bot-run",
            "verdict": r["verdict"], "score": r["score"],
            "date": run_ts.date().isoformat(), "url": r["source_url"],
        }
    seen["last_run"] = run_ts.strftime("%Y-%m-%d %H:%M IST")

    report_md = render_report(run_ts, results, log, counts,
                              enclaus_hits=enclaus_hits,
                              enclaus_open=enclaus_open)
    # Second precision: same-minute runs must not overwrite (H4).
    stamp = run_ts.strftime("%Y-%m-%d-%H%M%S")
    os.makedirs(REPORTS_DIR, exist_ok=True)
    md_path = os.path.join(REPORTS_DIR, f"{stamp}.md")
    json_path = os.path.join(REPORTS_DIR, f"{stamp}.json")
    with open(md_path, "w") as f:
        f.write(report_md)
    summary = {
        "run": run_ts.strftime("%Y-%m-%d %H:%M IST"),
        "checked": counts["checked"],
        "go": counts["go"], "close_misses": counts["miss"],
        "kills": counts["kill"], "unverified": counts["unverified"],
        "enclaus_open": enclaus_open,
        "enclaus_new_ge50": len(enclaus_hits),
        "enclaus_hits": enclaus_hits,
        "seen_total": len(seen["programs"]),
        "seen_before": seen_before,
        "log": log,
        "results": results,
    }
    with open(json_path, "w") as f:
        json.dump(summary, f, indent=2)

    # Reports exist on disk — now it is safe to commit seen.json (H3).
    if not args.no_update_seen:
        save_seen(seen)

    print(f"Direct bounty bot — {run_ts.strftime('%Y-%m-%d %H:%M IST')}")
    print(f"Checked {counts['checked']} new candidates "
          f"(seen.json: {seen_before} -> {len(seen['programs'])})")
    print(f"GO: {counts['go']} | Close misses: {counts['miss']} | "
          f"Kills: {counts['kill']} | Unverified: {counts['unverified']}")
    print(f"Enclaus: {enclaus_open} open task(s), "
          f"{len(enclaus_hits)} new ≥$50 USDG")
    for h in enclaus_hits:
        print(f"  ENCLAUS ${h['bounty_usdg']:,.0f} USDG {h['id']} — "
              f"{h.get('summary', '')} — {h['url']}")
    for r in results:
        if r["verdict"] in ("GO", "GO-CONDITIONAL", "CLOSE MISS"):
            print(f"  {r['verdict']} {r['score']}/10 {r['name']} — {r['source_url']}")
    for entry in log:
        print(f"  [log] {entry}")
    print(f"Report: {md_path}")
    print(f"Summary: {json_path}")


if __name__ == "__main__":
    main()
