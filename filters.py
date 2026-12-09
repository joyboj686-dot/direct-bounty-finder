"""Scoring / filtering for the direct bounty bot.

Implements the scoring rules documented in README.md,
verbatim in spirit:

  Rule 3  - no fee / deposit / stake to submit or access code.
  Rule 4  - real per-finding floor $50+ at Low or Medium. "Up to"
            ceilings, discretionary-only payouts, shared pots and
            $0 Low tiers do NOT count.
  Rule 5  - no gate the hunter can't clear (rep, KYC-to-access-code,
            Gitcoin Passport 25, ...).
  Rule 6  - verbatim AI bans kill a program; AI-assisted + human
            verification + runnable PoC is fine.
  Rule 7  - no video PoC.
  Platforms - SKIP HackerOne, Immunefi, Cantina, Sherlock, Code4rena,
            HackenProof, YesWeHack, BugBop. Viable: Bugcrowd,
            Intigriti, BugRap, Remedy, Mantis, DIRECT/self-hosted.
  GO only at 6/10+.

The scorer NEVER invents a floor: if no reward table can be parsed
from the program's own page, the candidate is UNVERIFIED, never GO.
"""

import re

FLOOR_MIN_USD = 50
GO_THRESHOLD = 6

SKIP_PLATFORMS = [
    "hackerone", "immunefi", "cantina", "sherlock", "code4rena",
    "hackenproof", "yeswehack", "bugbop", "vigil", "inspectiv",
]

# Words that, in a reward table, mean "ceiling, not a floor".
UP_TO_PATTERNS = [
    r"up to\s*\$?[\d,]+",
    r"max(?:imum)?\s*(?:of\s*)?\$?[\d,]+",
    r"less than\s*\$?[\d,]+",
]

DISCRETIONARY_PATTERNS = [
    r"sole discretion",
    r"rewards are discretionary",
    r"at (?:our|the team'?s|their) discretion",
    r"reserve the right to (?:increase or )?decrease",
    r"do not guarantee (?:a )?payment",
    r"not guaranteed",
    r"may decline to award",
]

FEE_PATTERNS = [
    r"submission fee",
    r"\$\d+(?:\.\d+)?\s*(?:usdc|usd|eth)?\s*(?:submission|entry|processing) fee",
    r"non-refundable.*fee",
    r"deposit(?:ed)?\s*(?:of\s*)?[\d,]+\s*(?:w|usdc|usd|eth|tokens?)",
    r"stake(?:d)?\s*(?:of\s*)?\$?[\d,]+",
    r"\$250\s*(?:usdc\s*)?stake",
    r"entry fee",
]

GATE_PATTERNS = {
    "rep_gate": [r"(\d+)\s*(?:hackenproof\s*)?reputation (?:points? )?required",
                 r"reputation\s*(?:of\s*)?\d+\s*(?:points? )?required",
                 r"50\s*/\s*150\s*rep"],
    "kyc_gate": [r"kyc (?:required )?(?:to|before|for) (?:access|submit|get paid|payout)",
                 r"gitcoin passport",
                 r"passport\s*25",
                 r"human passport"],
    "video_poc": [r"video (?:poc|proof of concept|proof-of-concept)",
                  r"video.*required.*(?:exploit|report|poc)"],
    "ai_ban": [r"ai[-\s]?generated reports are not permitted",
               r"prohibit (?:any )?ai agents",
               r"ai agents.*not (?:permitted|allowed)",
               r"automated, scripted, or ai-generated",
               r"ai[-\s]?generated.*banned"],
}

TOKEN_ONLY_PATTERNS = [
    r"paid in (?:own |its )?[a-z]{2,10} token",
    r"paid in \$[a-z]{2,10}\b",
    r"rewards? (?:are )?in [a-z]{2,10} only",
]

SEVERITY_WORDS = ("low", "medium", "high", "critical")


def normalize_name(name):
    """Canonical key for dedup: lowercase, strip platform suffixes/punct."""
    n = name.lower().strip()
    n = re.sub(r"\s*\((?:bugcrowd|intigriti|bugrap|remedy|mantis|hackerone|direct|hackenproof)[^)]*\)", "", n)
    n = re.sub(r"[^a-z0-9]+", " ", n)
    n = re.sub(r"\s+", " ", n).strip()
    # "1Password Bug Bounty Program" and "1Password" are the same program.
    for suffix in (" bug bounty program", " bug bounty", " bounty program"):
        if n.endswith(suffix):
            n = n[: -len(suffix)].strip()
    return n


def strip_html(text):
    text = re.sub(r"<script.*?</script>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"&nbsp;|&amp;", " ", text)
    return re.sub(r"\s+", " ", text)


def _find(patterns, text):
    for pat in patterns:
        m = re.search(pat, text, re.I)
        if m:
            return m.group(0).strip()
    return None


def parse_reward_table(text):
    """Parse $ amounts per severity from program text.

    Returns dict: {severity: (low, high, is_up_to_only)} plus
    'amounts' (all $ figures found) and 'has_table' bool.
    A tier counts as a floor only if its range has a real minimum
    AND the surrounding text is not "up to" / ceiling-only.
    """
    low_text = text.lower()
    result = {"amounts": [], "tiers": {}, "has_table": False}
    for m in re.finditer(r"\$\s*([\d,]+(?:\.\d+)?)", low_text):
        try:
            result["amounts"].append(float(m.group(1).replace(",", "")))
        except ValueError:
            pass
    # Look for "Low $100–$500" style ranges, per severity, in order.
    for sev in SEVERITY_WORDS:
        pat = (
            r"\b" + sev + r"\b[^$]{0,40}?"
            r"\$\s*([\d,]+)(?:\s*(?:-|–|—|to)\s*\$?\s*([\d,]+))?"
        )
        m = re.search(pat, low_text)
        if not m:
            continue
        lo = float(m.group(1).replace(",", ""))
        hi = float(m.group(2).replace(",", "")) if m.group(2) else lo
        # Is THIS tier introduced as "up to $X"? Only the words between
        # the severity word and its own $ sign count — an "up to $30k"
        # in the page intro ("pays up to $30,000") must not poison a
        # real "Low $50–$300" range further down the page.
        segment = m.group(0)
        dollar_at = segment.find("$")
        up_to = bool(re.search(r"up to", segment[:dollar_at])) if dollar_at >= 0 else False
        result["tiers"][sev] = {"min": lo, "max": hi, "up_to_only": up_to}
    result["has_table"] = bool(result["tiers"])
    return result


def detect_platform(text, hint=None):
    """Return the program's platform, or None.

    `hint` is a structured platform value (e.g. bugbounty.fyi's
    `"platform":"intigriti"` JSON field) and wins when present.
    The fallback only reads the first 3000 chars: aggregator pages
    carry a footer/nav listing EVERY platform, so a whole-page
    substring search false-positives (e.g. an Intigriti program
    "killed" because the footer links HackerOne).
    """
    # Only a SKIPPED platform is a kill. A viable platform (Intigriti,
    # Bugcrowd, ...) returns None here — it is not a kill.
    if hint:
        return hint.lower() if hint.lower() in SKIP_PLATFORMS else None
    low = text.lower()[:3000]
    for plat in SKIP_PLATFORMS:
        if plat in low:
            return plat
    return None


def score_candidate(name, text, source_url, own_page=False, platform_hint=None):
    """Score one candidate. Returns a dict with score/verdict/evidence.

    text: plain text of the program's own page (or aggregator copy).
    own_page: True if text came from the program's own page/docs,
              False if it is an aggregator (bugbounty.fyi) copy.
    platform_hint: structured platform value when the source provides
              one (bugbounty.fyi JSON `"platform":"..."`).
    """
    low = text.lower()
    table = parse_reward_table(text)
    evidence = []
    kills = []
    score = 0

    # --- Platform filter (hard) ---
    platform = detect_platform(low, hint=platform_hint)
    if platform:
        kills.append(f"platform {platform} is skipped per rules")
        evidence.append(f"platform mentioned: {platform}")

    # --- Rule 3: fee / deposit / stake ---
    fee = _find(FEE_PATTERNS, low)
    if fee:
        kills.append(f"fee/deposit/stake gate: '{fee}' (Rule 3)")
        evidence.append(f"fee/deposit: {fee}")

    # --- Rule 4: floor ---
    floor = None
    floor_sev = None
    for sev in ("low", "medium"):
        tier = table["tiers"].get(sev)
        if tier and not tier["up_to_only"] and tier["min"] >= FLOOR_MIN_USD:
            floor, floor_sev = tier["min"], sev
            break
    discretionary = _find(DISCRETIONARY_PATTERNS, low)
    if discretionary:
        kills.append(f"discretionary payouts void the floor: '{discretionary}' (Rule 4)")
        evidence.append(f"discretionary: {discretionary}")
        floor = None
    if table["tiers"] and all(t["up_to_only"] for t in table["tiers"].values()):
        kills.append("all tiers are 'up to' ceilings only, no floor (Rule 4)")
        evidence.append("reward table is ceilings-only")
    if not table["has_table"]:
        evidence.append("no reward table parseable from page text")

    # --- Rule 5: gates ---
    for gate, patterns in GATE_PATTERNS.items():
        if gate in ("video_poc", "ai_ban"):
            continue  # handled below as their own rules
        hit = _find(patterns, low)
        if hit:
            kills.append(f"gate: {gate} — '{hit}' (Rule 5)")
            evidence.append(f"{gate}: {hit}")

    # --- Rule 7: video PoC ---
    video = _find(GATE_PATTERNS["video_poc"], low)
    if video:
        kills.append(f"video PoC required: '{video}' (Rule 7)")
        evidence.append(f"video PoC: {video}")

    # --- Rule 6: verbatim AI ban ---
    ai_ban = _find(GATE_PATTERNS["ai_ban"], low)
    if ai_ban:
        kills.append(f"verbatim AI ban: '{ai_ban}' (Rule 6)")
        evidence.append(f"AI ban: {ai_ban}")

    # --- Shared pot / token-only flags (not auto-kills, docked) ---
    shared_pot = bool(re.search(r"shared (?:pot|pool)|contest pot|pool of", low))
    token_only = _find(TOKEN_ONLY_PATTERNS, low)

    # --- Scoring (only meaningful if a floor exists) ---
    if floor is not None:
        score += 2  # real floor at Low/Medium
        if floor_sev == "low":
            score += 1
        crit = table["tiers"].get("critical")
        if crit and crit["max"] >= 5000:
            score += 1
    if "safe harbor" in low:
        score += 1
        evidence.append("safe harbor stated")
    if own_page:
        score += 1  # own page verified, not aggregator-only
    if token_only:
        score -= 1
        evidence.append(f"token-only payout flag: {token_only}")
    if shared_pot:
        score -= 1
        evidence.append("shared-pot wording found")
    if kills:
        score = min(score, 4)  # a hard kill can never be GO
    score = max(0, min(10, score))

    # --- Verdict ---
    if kills:
        verdict = "KILL"
    elif not table["has_table"]:
        verdict = "UNVERIFIED"
    elif floor is None:
        verdict = "KILL"  # no $50+ floor, Rule 4
        kills.append("no real $50+ floor at Low/Medium (Rule 4)")
    elif score >= GO_THRESHOLD and own_page:
        verdict = "GO"
    elif score >= GO_THRESHOLD:
        verdict = "GO-CONDITIONAL"  # aggregator copy only — live table unconfirmed
    elif score == 5:
        verdict = "CLOSE MISS"
    else:
        verdict = "KILL"

    if table["tiers"]:
        tiers_str = ", ".join(
            f"{s} ${t['min']:,.0f}–${t['max']:,.0f}"
            for s, t in table["tiers"].items()
        )
        evidence.append(f"reward table: {tiers_str}")

    return {
        "name": name,
        "source_url": source_url,
        "own_page": own_page,
        "score": score,
        "verdict": verdict,
        "floor_usd": floor,
        "floor_severity": floor_sev,
        "reward_tiers": table["tiers"],
        "platform": platform,
        "kills": kills,
        "evidence": evidence,
    }
