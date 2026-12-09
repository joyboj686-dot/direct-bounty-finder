# Direct Bounty Finder

A read-only bot that finds **new direct / self-hosted bug bounty programs** — the ones that live on a project's own site, not on a platform — scores them against a strict floor-first ruleset, and writes a dated report. It never signs up, submits, or spends anything.

It runs on a schedule (every 3 hours) and only reports candidates it hasn't seen before, so each run is a small delta, not a full re-scan.

## Run

```bash
pip install -r requirements.txt   # only `requests`; stdlib + requests, no paid APIs, no keys, no accounts
python3 bot.py                    # full run, updates seen.json
python3 bot.py --limit 10         # fewer candidates per source (faster / gentler)
python3 bot.py --no-update-seen   # dry run: report only, seen.json untouched
```

## What it checks each run

1. **bugbounty.fyi newly-launched (30d)** — fetches each new program's page and scores it. Skipped-platform slugs (Immunefi / HackenProof / Sherlock / Cantina / HackerOne / …) are dropped before fetching.
2. **GitHub public repo search** — unauthenticated `api.github.com/search/repositories`, then raw fetch of `SECURITY.md` / `BUG_BOUNTY_PROGRAM.md` from matching repos. Rate-limit aware: it reads `/rate_limit` first and stops cleanly if the budget is under 8 core requests. GitHub **code search needs a token**, so it is not used.
3. **DefiLlama recently-listed protocols** — `api.llama.fi/protocols`, `listedAt` in the last 21 days. Each new project's homepage is fetched and checked for a "bug bounty" mention; projects with no mention are recorded in `seen.json` as `CHECKED-NO-BOUNTY`.
4. **Enclaus open tasks** — public feed `enclaus.dev/api/tasks?view=open`, no sign-in. Only tasks with a bounty of **$50 USDG or more** that haven't been seen before are reported.
5. **Google-dork queries** — listed in `bot.py` (`DORK_QUERIES`) and in every report, for manual / browser follow-up only. The bot does **not** scrape Google.

## Scoring (`filters.py`)

A program passes only if **all** of these hold:

- **Real per-finding floor of $50+ at Low or Medium.** "Up to" ceilings, discretionary-only payouts, shared pots, and $0 Low tiers do **not** count as a floor.
- **No fee to enter/submit**, no reputation gate, no US residency / US ID / SSN / US phone gate, no KYC gate to access code.
- **No video PoC / video submission required.**
- **No real-money step to test** (no deposits, stakes, paid accounts).
- **Scope readable from the program's own page** (not an aggregator summary alone).
- **No verbatim AI ban.** AI-assisted hunting with human verification and a runnable PoC is fine.
- **Platform skip list:** HackerOne, Immunefi, Cantina, Sherlock, Code4rena, HackenProof, YesWeHack, BugBop.

**GO only at 6/10+.** A floor is never invented: if no reward table can be parsed from the program's own page, the candidate is `UNVERIFIED`, never GO. A score based on an aggregator (bugbounty.fyi) copy only is `GO-CONDITIONAL` — the live table still needs confirming.

## Dedup (`seen.json`)

Ships seeded with ~390 programs already scored, each with verdict, score, date, and source URL. Each run reports only candidates **not** in `seen.json`, then adds everything it checked.

## Output

- `reports/YYYY-MM-DD-HHMM.md` — dated Markdown report: headline, ranked GO list, Enclaus hits, closest misses, kills, unverified, method checks, dork queries.
- `reports/YYYY-MM-DD-HHMM.json` — short JSON summary with the same data.

## Schedule (example)

```cron
0 */3 * * * cd /path/to/direct-bounty-finder && /usr/bin/python3 bot.py >> bot.log 2>&1
```

## What it cannot check (stays manual)

- **Live reward-table verification** — a bugbounty.fyi copy is not the live own page; confirm the table + safe harbor in the browser before hunting any pick.
- **JS-gated program pages** (Bugcrowd / Intigriti tables, pages that fail a text fetch) — the bot records the fetch failure honestly instead of guessing.
- **Whether a program is actually paying** — payout history is not verifiable from a reward table alone.
- **X-DM submission routes** — verify the channel answers before hunting.

## License

MIT — see [LICENSE](LICENSE).
