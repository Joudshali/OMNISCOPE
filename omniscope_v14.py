"""OMNISCOPE v14 additions: investigation quality, backup/restore, i18n.

Standalone: Python standard library only, plus ``cryptography`` *only* when a
backup password is used (same approach as v13: PBKDF2-HMAC-SHA256, 200,000
iterations, 32-byte key, AES-GCM, 16-byte salt, 12-byte nonce; v13 used AAD
``OMNISCOPE-CASE-v13`` for encrypted cases, backups use AAD
``OMNISCOPE-BACKUP-v14`` so the two blob kinds are not interchangeable).
Everything else (quality score, plain backup, validate, restore, i18n) works
with no third-party packages. If ``cryptography`` is missing and a password
is supplied, a clear ``RuntimeError`` is raised -- encryption is never
silently skipped or downgraded.

Public API
----------
investigation_quality(groups, notes, engines, clues, started_at=None)
create_backup(db_path, case_ids=None, password=None, include_encrypted=False)
validate_backup(data, password=None, db_path=None)
restore_backup(db_path, data, password=None, mode="new", choices=None)
LANGUAGES, load_translations(directory), translate(...), is_rtl(code)
"""
import base64
import hashlib
import io
import json
import math
import os
import re
import secrets
import sqlite3
import time
import zipfile
from datetime import datetime, timezone

__all__ = [
    "investigation_quality", "create_backup", "validate_backup",
    "restore_backup", "LANGUAGES", "DEFAULT_LANGUAGE", "load_translations",
    "translate", "is_rtl", "language_info", "SOURCE_FAMILIES",
    "BACKUP_FORMAT", "BACKUP_VERSION", "QUALITY_ALGORITHM_VERSION",
]

QUALITY_ALGORITHM_VERSION = "quality-v1"
BACKUP_FORMAT = "omniscope-backup"
BACKUP_VERSION = 1
_BACKUP_AAD = b"OMNISCOPE-BACKUP-v14"
_PBKDF2_ITERATIONS = 200_000          # same as v13 encrypt_blob
_MAX_BACKUP_BYTES = 256 * 1024 * 1024  # zip-bomb guard (uncompressed)
_MAX_MANIFEST_BYTES = 1024 * 1024

# ======================================================================
# 1. Investigation quality
# ======================================================================

# Independent *source families*, not tools. Maigret / Sherlock /
# WhatsMyName all probe "is this username claimed on site X" with overlapping
# site lists and the same failure modes (soft-404s, same-name strangers), so
# together they are ONE family with a small corroboration bonus, not four
# independent sources. The same applies to the passive-DNS/CT domain tools.
# Order matters: first substring match wins.
_TOOL_FAMILY_PATTERNS = [
    ("whatsmyname", "username_site"), ("wmn", "username_site"),
    ("maigret", "username_site"), ("sherlock", "username_site"),
    ("socid", "profile_reader"), ("profile reader", "profile_reader"),
    ("gravatar", "profile_reader"),
    ("holehe", "email_registration"),
    ("ignorant", "phone_registration"), ("phone check", "phone_registration"),
    ("libphonenumber", "phone_metadata"),
    ("messaging links", "phone_messaging"),
    ("phone dorks", "phone_search"),
    ("pwned password", "password_exposure"),
    ("xposedornot", "breach"), ("breach", "breach"),
    ("have i been pwned", "breach"), ("hibp", "breach"),
    ("hudson", "stealer_logs"),
    ("wayback", "archive"),
    ("crt.sh", "domain_infra"), ("crt", "domain_infra"),
    ("subfinder", "domain_infra"), ("harvester", "domain_infra"),
    ("dnstwist", "domain_infra"), ("spiderfoot", "domain_infra"),
    ("rdap", "domain_infra"), ("whois", "domain_infra"),
    ("company/org", "domain_infra"), ("website check", "domain_infra"),
    ("fake-domain", "domain_infra"), ("dns", "domain_infra"),
    ("ip-api", "ip_geo"), ("ip check", "ip_geo"),
    ("exif", "photo_metadata"),
    ("name search", "name_search"), ("dork", "name_search"),
    # Derived / summary layers: they repackage other tools' output and are
    # never an independent source.
    ("smart", "derived"), ("omniscope", "derived"),
    ("deep scan", "derived"), ("ollama", "derived"),
    ("local ai", "derived"), ("ai assistant", "derived"),
]

# Typical reliability of each family (0..1): direct reads of a public profile
# or an archive snapshot beat username-claim probing, which beats a search
# link nobody has opened yet. WhatsMyName's dataset is archived (Nov 2026),
# which is part of why username_site is not higher.
_FAMILY_RELIABILITY = {
    "profile_reader": 0.95, "archive": 0.90, "breach": 0.90,
    "domain_infra": 0.85, "stealer_logs": 0.85, "email_registration": 0.80,
    "phone_registration": 0.70, "phone_metadata": 0.85,
    "phone_messaging": 0.40, "phone_search": 0.40, "username_site": 0.65,
    "photo_metadata": 0.85, "password_exposure": 0.90,
    "ip_geo": 0.60, "name_search": 0.40,
}
SOURCE_FAMILIES = dict(_FAMILY_RELIABILITY)  # public copy for UI/docs

_DERIVED_GROUPS = {"person", "smart", "risk", "clues"}
_MISSING_PATTERNS = (
    "rate limit", "rate-limit", "ratelimit", "429", "blocked", "403",
    "timeout", "timed out", "took too long", "could not connect",
    "couldn't connect", "connection failed", "did not start",
    "didn't start", "busy", "unavailable", "not available", "failed",
    "problem", "error", "skipped", "captcha", "login wall", "bot wall",
    "could not download", "broken", "not responding",
)
_DATE_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")


def _norm_tool(tool):
    if isinstance(tool, dict):
        tool = tool.get("name") or tool.get("tool") or ""
    return re.sub(r"\s+", " ", str(tool or "")).strip()


def _family_of(tool):
    low = _norm_tool(tool).lower()
    if not low:
        return None
    for needle, family in _TOOL_FAMILY_PATTERNS:
        if needle in low:
            return family
    return "other:" + re.sub(r"[^a-z0-9]+", "-", low).strip("-")


def _tools_of(item):
    tools = [_norm_tool(t) for t in (item.get("tools") or [])]
    tools = [t for t in tools if t]
    if not tools and item.get("foundby"):
        # foundby looks like "Username bob · Maigret, Sherlock"
        blob = str(item["foundby"]).lower()
        for needle, _fam in _TOOL_FAMILY_PATTERNS:
            if needle in blob and needle not in ("smart", "omniscope"):
                tools.append(needle)
    return list(dict.fromkeys(tools))


def _clue_labels(clues):
    out = []
    for c in clues or []:
        if isinstance(c, dict):
            kind, target = c.get("kind", ""), c.get("target", "")
        elif isinstance(c, (list, tuple)) and len(c) >= 2:
            kind, target = c[0], c[1]
        else:
            continue
        if str(kind).strip():
            out.append((str(kind).strip().lower(), str(target or "").strip()))
    return out


def _note_texts(notes):
    out = []
    for n in notes or []:
        if isinstance(n, dict):
            n = n.get("text") or n.get("note") or ""
        if str(n or "").strip():
            out.append(str(n).strip())
    return out


def _parse_date(value):
    """Best-effort date from 'YYYY-MM-DD[ HH:MM:SS]', ISO, or epoch seconds."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and value > 0:
        try:
            return datetime.fromtimestamp(value)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M",
                "%Y-%m-%d"):
        try:
            return datetime.strptime(text[:len(fmt) + 2].strip(), fmt)
        except ValueError:
            pass
    m = _DATE_RE.search(text)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return None
    return None


def _ref(group, item):
    return {"group": group, "text": str(item.get("text", ""))[:160],
            "link": item.get("link") or None}


def investigation_quality(groups, notes, engines, clues, started_at=None,
                          now=None):
    """Score how trustworthy / complete one investigation is, 0-100.

    Weights (algorithm_version ``quality-v1``, total 100):
      independent_sources 20  distinct source *families* (see
                              _TOOL_FAMILY_PATTERNS), sqrt curve to 5
                              effective families; extra tools inside one
                              family add only +0.25 each (cap +1.0 total),
                              so Maigret+Sherlock+WhatsMyName
                              ~= 1.75 effective sources, never 4.
      reliability         15  mean family reliability of families that
                              produced findings (profile/archive/breach
                              high, username-claim probing mid, unopened
                              search links low).
      confirmed           20  share of evidence findings confirmed by
                              WhatsMyName, 2+ clues, 2+ independent
                              families, a directly read profile, or a
                              verified/extra-sure badge.
      unverified          10  inverse share of single-tool / assumption
                              findings.
      contradictions      10  inverse share of contradicted/conflicting
                              findings (item ``wmn == "contradicted"``,
                              conflict text, or counts in WMN notes).
      missing             10  coverage completeness: rate-limit / timeout /
                              blocked / failed notes reduce it. This is a
                              *coverage* deduction only -- a missing result
                              is never treated as negative evidence that an
                              account does not exist.
      freshness            8  scan age (full <=7d, then 30/90/180/365d
                              steps); profile joined dates, when present,
                              are reported as account-age context and give
                              partial credit if the scan date is unknown.
      provenance           7  findings carrying tools/foundby (50%),
                              a link (30%), recorded clues+engines (20%).

    Caps: no evidence findings -> score capped at 35 (a clean but empty
    scan is not a strong investigation); fewer than 2 effective source
    families -> capped at 64, fewer than 3 -> capped at 79 ("Strong"
    requires at least 3 independent families).

    Returns {score, label, algorithm_version, breakdown, categories,
    strengths, weaknesses, next_steps, counts, families, tools,
    effective_independent_sources}. ``breakdown`` and ``categories`` are
    the same mapping: category -> {points, max, explanation, finding_refs}
    where finding_refs are {group, text, link} dicts (max 10 each).
    ``now`` is injectable for tests; normally leave it None.
    """
    groups = groups or {}
    note_texts = _note_texts(notes)
    engine_names = [e for e in (_norm_tool(e) for e in engines or []) if e]
    clue_pairs = _clue_labels(clues)
    now_dt = now if isinstance(now, datetime) else (_parse_date(now)
                                                    or datetime.now())

    # ---- collect evidence findings (derived summary groups excluded) ----
    evidence = []  # (group, item)
    for gname, items in groups.items():
        if str(gname).strip().lower() in _DERIVED_GROUPS:
            continue
        for it in items or []:
            if isinstance(it, dict) and str(it.get("text", "")).strip():
                evidence.append((str(gname), it))
    total = len(evidence)

    # ---- families / tools -------------------------------------------------
    family_tools = {}   # family -> set(tool names), from findings
    all_tools = set()
    for _g, it in evidence:
        for tool in _tools_of(it):
            fam = _family_of(tool)
            if fam and fam != "derived":
                family_tools.setdefault(fam, set()).add(tool)
                all_tools.add(tool)
    families_from = "findings"
    if not family_tools and engine_names:
        families_from = "engines (findings carry no tool provenance)"
        for tool in engine_names:
            fam = _family_of(tool)
            if fam and fam != "derived":
                family_tools.setdefault(fam, set()).add(tool)
                all_tools.add(tool)
    n_families = len(family_tools)
    bonus = min(1.0, sum(0.25 * min(len(t) - 1, 3)
                         for t in family_tools.values()))
    effective = n_families + bonus

    # ---- classify findings ------------------------------------------------
    confirmed, unverified, contradicted, probable = [], [], [], []
    joined_dates = []
    with_tools = with_link = 0
    for gname, it in evidence:
        tools = _tools_of(it)
        fams = {_family_of(t) for t in tools} - {None, "derived"}
        real_clues = [c for c in (it.get("clues") or [])
                      if str(c).strip().lower() != "deep"]
        badge = str(it.get("badge") or "")
        confidence = str(it.get("confidence") or "").lower()
        text_low = str(it.get("text", "")).lower()
        if tools or it.get("foundby"):
            with_tools += 1
        if it.get("link"):
            with_link += 1
        profile = it.get("profile") if isinstance(it.get("profile"), dict) else {}
        for key in ("created_at", "joined", "created", "join_date",
                    "date_joined"):
            d = _parse_date(profile.get(key))
            if d:
                joined_dates.append(d)
                break
        else:
            m = re.search(r"joined[: ]+(\d{4}-\d{2}-\d{2})", text_low)
            if m:
                d = _parse_date(m.group(1))
                if d:
                    joined_dates.append(d)
        if (it.get("wmn") == "contradicted" or "contradicted" in confidence
                or text_low.startswith(("⚠️ conflict", "conflict:"))
                or "whatsmyname contradicted" in text_low):
            contradicted.append((gname, it))
        elif (it.get("wmn") == "verified" or badge in ("🟢🟢", "🔴")
              or confidence.startswith("verified")
              or len(real_clues) >= 2 or len(fams) >= 2
              or (gname.lower() == "profiles" and profile)):
            confirmed.append((gname, it))
        elif badge == "🟢" or len(tools) >= 2 or "probably" in confidence:
            probable.append((gname, it))
        else:
            unverified.append((gname, it))

    # Contradictions also live in notes: "WhatsMyName verify (x): 3
    # confirmed, 2 contradicted, 1 unclear" and Smart conflict lines that
    # were passed as notes. Only add note counts beyond item-level ones,
    # so the same contradiction is never counted twice.
    note_contra = 0
    contra_note_refs = []
    for note in note_texts:
        low = note.lower()
        m = re.search(r"(\d+)\s+contradicted", low)
        if m:
            note_contra = max(note_contra, int(m.group(1)))
            contra_note_refs.append(note)
        elif "conflict" in low and "no conflict" not in low:
            note_contra += 1
            contra_note_refs.append(note)
    contra_count = max(len(contradicted), note_contra)

    # ---- missing coverage ---------------------------------------------------
    missing_notes, affected_families = [], set()
    for note in note_texts:
        low = note.lower()
        if any(p in low for p in _MISSING_PATTERNS):
            # A clean WMN summary ("0 contradicted, 2 unclear") is not a gap.
            missing_notes.append(note)
            hit = False
            for needle, fam in _TOOL_FAMILY_PATTERNS:
                if needle in low and fam != "derived":
                    affected_families.add(fam)
                    hit = True
            if not hit:
                affected_families.add("unknown:" + note[:40])
    attempted_families = {_family_of(e) for e in engine_names} - {None, "derived"}
    if not attempted_families:
        attempted_families = set(family_tools)

    # ---- category scores ----------------------------------------------------
    def cat(points, maximum, explanation, refs=()):
        return {"points": round(max(0.0, min(float(maximum), points)), 1),
                "max": maximum, "explanation": explanation,
                "finding_refs": list(refs)[:10]}

    breakdown = {}

    ind_points = 20 * math.sqrt(min(effective, 5.0) / 5.0) if effective else 0
    breakdown["independent_sources"] = cat(
        ind_points, 20,
        (f"{n_families} independent source famil"
         f"{'y' if n_families == 1 else 'ies'}"
         f" ({', '.join(sorted(family_tools)) or 'none'}) from {families_from}; "
         f"{len(all_tools)} tool(s) = {effective:.2f} effective sources. "
         "Maigret/Sherlock/WhatsMyName share the username-site "
         "family, so they corroborate a little (+0.25 each) but do not "
         "count as independent sources.")
        if n_families else
        "No source family recorded: findings carry no tools and no engines "
        "were recorded, so independence cannot be judged.",
        [_ref(g, it) for g, it in evidence if _tools_of(it)])

    if family_tools:
        rel = sum(_FAMILY_RELIABILITY.get(f, 0.50) for f in family_tools)
        rel /= n_families
        rel_expl = (f"Mean reliability {rel:.2f} across families "
                    f"({', '.join(f'{f} {_FAMILY_RELIABILITY.get(f, 0.50):.2f}' for f in sorted(family_tools))}). "
                    "Direct profile/archive/breach data weighs most; "
                    "username-claim probing can hit same-name strangers.")
    else:
        rel, rel_expl = 0.0, "No identified source family, so reliability is unknown."
    breakdown["reliability"] = cat(15 * rel, 15, rel_expl,
                                   [_ref(g, it) for g, it in confirmed])

    breakdown["confirmed"] = cat(
        20 * len(confirmed) / total if total else 0, 20,
        f"{len(confirmed)} of {total} evidence finding(s) confirmed "
        "(WhatsMyName-verified, 2+ clues, 2+ independent families, "
        "directly read profile, extra-sure or verified-warning badge)."
        if total else "No evidence findings to confirm.",
        [_ref(g, it) for g, it in confirmed])

    breakdown["unverified"] = cat(
        10 * (1 - len(unverified) / total) if total else 0, 10,
        f"{len(unverified)} of {total} finding(s) rest on a single tool / "
        "assumption badge; same username alone is not proof of same person. "
        f"({len(probable)} more are probable: 2+ tools, one family.)"
        if total else "No evidence findings; nothing is verified.",
        [_ref(g, it) for g, it in unverified])

    if total == 0 and contra_count == 0:
        contra_points, contra_expl = 0, ("No evidence findings, so there is "
                                         "nothing to contradict yet.")
    else:
        denom = max(total, contra_count, 1)
        contra_points = 10 * max(0.0, 1 - contra_count / denom)
        contra_expl = (f"{contra_count} contradicted/conflicting result(s) "
                       f"against {total} evidence finding(s)"
                       + (" (from notes; item-level flags absent)."
                          if note_contra > len(contradicted) else ".")
                       + " Contradicted accounts should be treated as "
                         "likely false until checked by hand.")
    breakdown["contradictions"] = cat(
        contra_points, 10, contra_expl,
        [_ref(g, it) for g, it in contradicted]
        or [{"group": "Notes", "text": n[:160], "link": None}
            for n in contra_note_refs])

    if not attempted_families and not missing_notes:
        miss_points = 0
        miss_expl = ("No engines recorded, so coverage is unknown; absence "
                     "of results here is not negative evidence.")
    elif missing_notes:
        affected = len(affected_families)
        denom = max(len(attempted_families), affected, 1)
        miss_points = 10 * max(0.0, 1 - affected / denom)
        miss_expl = (f"{len(missing_notes)} note(s) report rate limits / "
                     f"timeouts / blocks affecting ~{affected} source "
                     f"famil{'y' if affected == 1 else 'ies'} of "
                     f"{len(attempted_families)} attempted. Coverage is "
                     "incomplete: a missing result is NOT proof the account "
                     "does not exist.")
    else:
        miss_points = 10
        miss_expl = ("No rate-limit/timeout/block notes; every attempted "
                     "source reported back. Absence of a finding is still "
                     "not absolute proof, but coverage looks complete.")
    breakdown["missing"] = cat(
        miss_points, 10, miss_expl,
        [{"group": "Notes", "text": n[:160], "link": None}
         for n in missing_notes])

    scan_dt = _parse_date(started_at)
    joined_note = ""
    if joined_dates:
        oldest = min(joined_dates)
        joined_note = (f" {len(joined_dates)} profile joined date(s) found; "
                       f"oldest {oldest.date().isoformat()} -- long-lived "
                       "accounts are harder to fake, but a joined date says "
                       "nothing about how recent this scan is.")
    if scan_dt:
        age_days = max(0.0, (now_dt - scan_dt).total_seconds() / 86400)
        fresh_points = (8 if age_days <= 7 else 7 if age_days <= 30 else
                        5 if age_days <= 90 else 3 if age_days <= 180 else
                        1.5 if age_days <= 365 else 0.5)
        fresh_expl = (f"Scan started {scan_dt.date().isoformat()} "
                      f"({age_days:.0f} day(s) ago)." + joined_note)
    elif joined_dates:
        fresh_points = 3
        fresh_expl = ("Scan date not recorded, so recency cannot be judged."
                      + joined_note)
    else:
        fresh_points = 0
        fresh_expl = "No scan date and no profile joined dates recorded."
    breakdown["freshness"] = cat(fresh_points, 8, fresh_expl,
                                 [_ref(g, it) for g, it in evidence
                                  if g.lower() == "profiles"])

    if total:
        prov = (0.5 * with_tools / total + 0.3 * with_link / total
                + 0.1 * bool(clue_pairs) + 0.1 * bool(engine_names))
        prov_expl = (f"{with_tools}/{total} findings name their tool(s), "
                     f"{with_link}/{total} carry a link; "
                     f"{len(clue_pairs)} clue(s) and {len(engine_names)} "
                     "engine(s) recorded.")
    else:
        prov = 0.1 * bool(clue_pairs) + 0.1 * bool(engine_names)
        prov_expl = ("No findings; only "
                     f"{len(clue_pairs)} clue(s) / {len(engine_names)} "
                     "engine(s) recorded.")
    breakdown["provenance"] = cat(
        7 * prov, 7, prov_expl,
        [_ref(g, it) for g, it in evidence
         if not (_tools_of(it) or it.get("foundby"))])

    raw = sum(c["points"] for c in breakdown.values())
    score = int(round(max(0.0, min(100.0, raw))))
    caps = []
    if total == 0 and score > 35:
        score, caps = 35, caps + ["capped at 35: no evidence findings"]
    if effective < 2 and score > 64:
        score, caps = 64, caps + ["capped at 64: fewer than 2 independent "
                                  "source families"]
    elif effective < 3 and score > 79:
        score, caps = 79, caps + ["capped at 79: 'Strong' needs 3+ "
                                  "independent source families"]
    label = ("Very Strong Evidence" if score >= 90 else "Strong Evidence" if score >= 75 else
             "Moderate Evidence" if score >= 50 else "Limited Evidence" if score >= 25 else "Very Weak Evidence")

    # ---- strengths / weaknesses / next steps --------------------------------
    strengths, weaknesses, next_steps = [], [], []
    if n_families >= 3:
        strengths.append(f"{n_families} independent source families agree "
                         f"({', '.join(sorted(family_tools))}).")
    elif n_families == 2:
        strengths.append("Two independent source families, not just two "
                         "username tools.")
    if confirmed:
        strengths.append(f"{len(confirmed)} confirmed finding(s) "
                         "(verified / 2+ clues / 2+ families / read profile).")
    if total and not missing_notes and attempted_families:
        strengths.append("Complete coverage: no rate-limit or timeout gaps.")
    if scan_dt and (now_dt - scan_dt).days <= 30:
        strengths.append("Recent scan (within 30 days).")
    if total and with_tools == total:
        strengths.append("Every finding names the tool that produced it.")

    if total == 0:
        weaknesses.append("No evidence findings at all.")
        next_steps.append("Add another clue kind (email, username, website) "
                          "and re-scan; an empty result is not proof of "
                          "absence.")
    if n_families <= 1 and total:
        weaknesses.append("Only one independent source family"
                          + (" (username-site probing)" if
                             set(family_tools) == {"username_site"} else "")
                          + " -- tools in one family share the same blind "
                            "spots.")
        kinds = {k for k, _t in clue_pairs}
        if "email" not in kinds:
            next_steps.append("Add an email clue: Holehe/breach/profile "
                              "families would independently confirm accounts.")
        if "website" not in kinds and "username" in kinds:
            next_steps.append("Read the top profiles directly (profile "
                              "reader) to confirm name/photo/links.")
    if unverified:
        weaknesses.append(f"{len(unverified)} unverified single-tool "
                          "finding(s) may be same-name strangers.")
        next_steps.append("Open the unverified profile links and compare "
                          "name, photo and bio before trusting them.")
    if contra_count:
        weaknesses.append(f"{contra_count} contradicted/conflicting "
                          "result(s) need resolving.")
        next_steps.append("Manually check each contradicted/conflicting "
                          "account; treat it as likely false until then.")
    if missing_notes:
        weaknesses.append("Coverage gaps from rate limits/timeouts: some "
                          "sources never answered.")
        next_steps.append("Re-run later (rate limits reset) to fill the "
                          "coverage gaps; do not read gaps as 'no account'.")
    if not scan_dt:
        weaknesses.append("Scan date not recorded; freshness unknown.")
    elif (now_dt - scan_dt).days > 90:
        weaknesses.append("Scan is over 90 days old; accounts may have "
                          "changed.")
        next_steps.append("Re-scan to refresh stale results.")
    if total and with_tools < total:
        weaknesses.append(f"{total - with_tools} finding(s) lack tool "
                          "provenance.")
    if not next_steps and score >= 65:
        next_steps.append("Export the report; re-scan in a month to compare.")

    return {
        "score": score, "label": label,
        "algorithm_version": QUALITY_ALGORITHM_VERSION,
        "breakdown": breakdown, "categories": breakdown,
        "strengths": strengths, "weaknesses": weaknesses,
        "next_steps": list(dict.fromkeys(next_steps)),
        "counts": {"findings": total, "confirmed": len(confirmed),
                   "probable": len(probable),
                   "unverified": len(unverified),
                   "contradictions": contra_count,
                   "missing_notes": len(missing_notes),
                   "clues": len(clue_pairs), "engines": len(engine_names)},
        "families": sorted(family_tools),
        "tools": sorted(all_tools),
        "effective_independent_sources": round(effective, 2),
        "caps_applied": caps,
    }


# ======================================================================
# 2. Backup / validate / restore
# ======================================================================
# Zip layout (format "omniscope-backup", version 1):
#   manifest.json  {format, version, created_at, encrypted,
#                   include_encrypted, counts, excluded,
#                   files: {name: {sha256, size}}}
#   data.json      plain payload (no password), or
#   data.enc       salt(16) + nonce(12) + AES-GCM ciphertext of the same
#                  JSON payload (password given; PBKDF2-HMAC-SHA256 200k,
#                  exactly v13's parameters, AAD OMNISCOPE-BACKUP-v14).
# The manifest never contains case names, so an encrypted backup leaks only
# counts. SHA-256 in the manifest detects corruption; for plain backups it
# is not a signature (anyone can rewrite both), for encrypted backups the
# AES-GCM tag authenticates the payload. Payload:
#   {cases, scans, findings, settings, encrypted_cases?}
# Photo groups, /api/download links, password/photo clues and any
# password/token/secret keys are stripped on export and on restore.
# encrypted_cases blobs are excluded unless include_encrypted=True (they
# stay encrypted under their own case password either way).

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cases_name ON cases(name COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
  duration_s REAL NOT NULL DEFAULT 0, clues_json TEXT NOT NULL DEFAULT '[]',
  deep INTEGER NOT NULL DEFAULT 0, engines_json TEXT NOT NULL DEFAULT '[]',
  notes_json TEXT NOT NULL DEFAULT '[]', groups_json TEXT NOT NULL DEFAULT '{}',
  counts_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'FINISHED');
CREATE INDEX IF NOT EXISTS idx_scans_case ON scans(case_id, id);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  group_name TEXT NOT NULL, item_key TEXT NOT NULL, text TEXT NOT NULL,
  link TEXT, badge TEXT, tools_json TEXT NOT NULL DEFAULT '[]',
  clues_json TEXT NOT NULL DEFAULT '[]', foundby TEXT, type TEXT,
  UNIQUE(scan_id, group_name, item_key));
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, group_name);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS encrypted_cases(
  case_id INTEGER PRIMARY KEY REFERENCES cases(id) ON DELETE CASCADE,
  blob TEXT NOT NULL, encrypted_at TEXT NOT NULL);
"""

_SENSITIVE_KEYS = {"password", "passwd", "pwd", "token", "secret",
                   "api_key", "apikey", "access_token", "refresh_token",
                   "photo", "photo_path", "photo_original"}


def _is_sensitive_key(key):
    low = str(key).lower()
    return low in _SENSITIVE_KEYS or any(
        w in low for w in ("password", "secret", "token", "api_key"))


def _scrub(obj):
    """Drop password/token/secret/photo keys and embedded image data."""
    if isinstance(obj, dict):
        return {k: _scrub(v) for k, v in obj.items()
                if not _is_sensitive_key(k)}
    if isinstance(obj, list):
        return [_scrub(v) for v in obj]
    if isinstance(obj, str) and obj.startswith("data:image"):
        return None
    return obj


def _scrub_groups(groups):
    clean = {}
    for gname, items in (groups or {}).items():
        if str(gname).strip().lower() == "photo":
            continue
        kept = []
        for it in items or []:
            if not isinstance(it, dict):
                continue
            if "/api/download" in str(it.get("link") or ""):
                continue
            kept.append(_scrub(it))
        clean[gname] = kept
    return clean


def _json_or(raw, default):
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
        return value if value is not None else default
    except (ValueError, TypeError):
        return default


def _aesgcm(password, salt):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise RuntimeError(
            "Encrypted backup needs the 'cryptography' package "
            "(pip install cryptography). Plain backup works without it; "
            "encryption was NOT skipped.") from exc
    key = hashlib.pbkdf2_hmac("sha256", str(password).encode(), salt,
                              _PBKDF2_ITERATIONS, dklen=32)
    return AESGCM(key)


def _encrypt_bytes(password, plaintext):
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    ct = _aesgcm(password, salt).encrypt(nonce, plaintext, _BACKUP_AAD)
    return salt + nonce + ct


def _decrypt_bytes(password, raw):
    if len(raw) < 16 + 12 + 16:
        raise ValueError("Encrypted backup payload is too short / corrupt.")
    salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
    try:
        return _aesgcm(password, salt).decrypt(nonce, ct, _BACKUP_AAD)
    except RuntimeError:
        raise
    except Exception as exc:
        raise ValueError("Wrong password, or the encrypted backup is "
                         "corrupt. Nothing was restored.") from exc


def _table_exists(conn, name):
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,)).fetchone() is not None


def _rows(conn, table, where="", params=()):
    if not _table_exists(conn, table):
        return []
    conn.row_factory = sqlite3.Row
    return [dict(r) for r in conn.execute(
        f"SELECT * FROM {table} {where}", params)]  # table: internal only


def create_backup(db_path, case_ids=None, password=None,
                  include_encrypted=False):
    """Export cases/scans/findings/settings from a v13/v14 SQLite DB.

    ``case_ids=None`` exports every case; a list exports only those cases
    (settings are always included, minus sensitive keys). Encrypted-case
    blobs are excluded unless ``include_encrypted=True`` -- excluded cases
    are still listed by name with no scans, and the manifest counts them,
    so nothing vanishes silently. With ``password`` (>= 4 chars, as v13)
    the payload is AES-GCM encrypted; without one it is plain JSON in the
    zip. Returns the zip as bytes; the caller decides where to save it.
    The database is opened read-only and never modified.
    """
    if password is not None and len(str(password)) < 4:
        raise ValueError("Backup password: at least 4 characters, or None "
                         "for a plain backup. Forgotten password = backup "
                         "cannot be opened.")
    if not os.path.isfile(db_path):
        raise FileNotFoundError(f"No database at {db_path}")
    uri = "file:" + os.path.abspath(db_path).replace("?", "%3f") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=30)
    try:
        cases = _rows(conn, "cases", "ORDER BY id")
        if case_ids is not None:
            wanted = {int(c) for c in case_ids}
            cases = [c for c in cases if c["id"] in wanted]
        keep = {c["id"] for c in cases}
        scans = [s for s in _rows(conn, "scans", "ORDER BY id")
                 if s["case_id"] in keep]
        scan_ids = {s["id"] for s in scans}
        findings = [f for f in _rows(conn, "findings", "ORDER BY id")
                    if f["scan_id"] in scan_ids]
        settings = {r["key"]: r["value"] for r in _rows(conn, "settings")
                    if not _is_sensitive_key(r["key"])}
        encrypted = [e for e in _rows(conn, "encrypted_cases")
                     if e["case_id"] in keep]
    finally:
        conn.close()

    excluded = {"password_photo_scans": 0, "photo_findings": 0,
                "encrypted_cases": 0 if include_encrypted else len(encrypted)}
    clean_scans, dropped_scan_ids = [], set()
    for s in scans:
        clues = _json_or(s.get("clues_json"), [])
        if any(str(c.get("kind", "")).lower() in ("password", "photo")
               for c in clues if isinstance(c, dict)):
            excluded["password_photo_scans"] += 1
            dropped_scan_ids.add(s["id"])
            continue
        s = dict(s)
        s["clues_json"] = json.dumps(_scrub(clues))
        s["engines_json"] = json.dumps(_scrub(_json_or(s.get("engines_json"), [])))
        s["notes_json"] = json.dumps(_scrub(_json_or(s.get("notes_json"), [])))
        s["groups_json"] = json.dumps(
            _scrub_groups(_json_or(s.get("groups_json"), {})))
        s["counts_json"] = json.dumps(_scrub(_json_or(s.get("counts_json"), {})))
        clean_scans.append(s)
    clean_findings = []
    for f in findings:
        if f["scan_id"] in dropped_scan_ids:
            continue
        if str(f.get("group_name", "")).strip().lower() == "photo" or \
                "/api/download" in str(f.get("link") or ""):
            excluded["photo_findings"] += 1
            continue
        f = dict(f)
        f["tools_json"] = json.dumps(_scrub(_json_or(f.get("tools_json"), [])))
        f["clues_json"] = json.dumps(_scrub(_json_or(f.get("clues_json"), [])))
        clean_findings.append(f)

    payload = {"cases": cases, "scans": clean_scans,
               "findings": clean_findings, "settings": settings,
               "encrypted_cases": encrypted if include_encrypted else []}
    payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    data_name = "data.enc" if password else "data.json"
    data_bytes = (_encrypt_bytes(password, payload_bytes)
                  if password else payload_bytes)
    manifest = {
        "format": BACKUP_FORMAT, "version": BACKUP_VERSION,
        "app": "OMNISCOPE", "created_at": datetime.now(timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "encrypted": bool(password),
        "include_encrypted": bool(include_encrypted),
        "counts": {"cases": len(cases), "scans": len(clean_scans),
                   "findings": len(clean_findings),
                   "settings": len(settings),
                   "encrypted_cases": len(payload["encrypted_cases"])},
        "excluded": excluded,
        "files": {data_name: {
            "sha256": hashlib.sha256(data_bytes).hexdigest(),
            "size": len(data_bytes)}},
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json",
                    json.dumps(manifest, indent=2, ensure_ascii=False))
        zf.writestr(data_name, data_bytes)
    return buf.getvalue()


def _read_backup(data, password):
    """Parse + integrity-check a backup. Returns (manifest, payload|None).

    payload is None only for an encrypted backup opened without a password
    (caller turns that into a needs_password preview). Raises ValueError
    for anything corrupt, unsupported, or a wrong password.
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes) or not data:
        raise ValueError("Backup is empty or not bytes.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except zipfile.BadZipFile as exc:
        raise ValueError("Not a valid OMNISCOPE backup (not a zip file, "
                         "or corrupt).") from exc
    names = [i.filename for i in infos]
    if len(names) != len(set(names)):
        raise ValueError("Corrupt backup: duplicate entries in zip.")
    if sum(i.file_size for i in infos) > _MAX_BACKUP_BYTES:
        raise ValueError("Backup is unreasonably large; refusing to open.")
    unexpected = set(names) - {"manifest.json", "data.json", "data.enc"}
    if unexpected or "manifest.json" not in names:
        raise ValueError("Not an OMNISCOPE backup: expected manifest.json "
                         f"+ data file, found {sorted(names)}.")
    try:
        manifest_raw = zf.read("manifest.json")
    except (KeyError, zipfile.BadZipFile, RuntimeError) as exc:
        raise ValueError("Corrupt backup: cannot read manifest.json.") from exc
    if len(manifest_raw) > _MAX_MANIFEST_BYTES:
        raise ValueError("Corrupt backup: manifest too large.")
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Corrupt backup: manifest is not valid JSON.") from exc
    if not isinstance(manifest, dict) or \
            manifest.get("format") != BACKUP_FORMAT:
        raise ValueError("Not an OMNISCOPE backup (bad manifest format).")
    if manifest.get("version") != BACKUP_VERSION:
        raise ValueError(f"Unsupported backup version "
                         f"{manifest.get('version')!r}; this OMNISCOPE "
                         f"reads version {BACKUP_VERSION}.")
    data_name = "data.enc" if manifest.get("encrypted") else "data.json"
    if data_name not in names:
        raise ValueError(f"Corrupt backup: {data_name} is missing.")
    if set(names) != {"manifest.json", data_name}:
        raise ValueError("Corrupt backup: unexpected extra entries "
                         f"{sorted(set(names) - {'manifest.json', data_name})}.")
    try:
        data_bytes = zf.read(data_name)
    except (KeyError, zipfile.BadZipFile, RuntimeError) as exc:
        raise ValueError(f"Corrupt backup: cannot read {data_name} "
                         "(CRC or zip damage).") from exc
    meta = (manifest.get("files") or {}).get(data_name) or {}
    if meta.get("size") != len(data_bytes) or \
            meta.get("sha256") != hashlib.sha256(data_bytes).hexdigest():
        raise ValueError("Backup integrity check failed (SHA-256 "
                         "mismatch): the file is corrupt or was modified.")
    if manifest.get("encrypted"):
        if not password:
            return manifest, None
        payload_bytes = _decrypt_bytes(password, data_bytes)
    else:
        payload_bytes = data_bytes
    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Corrupt backup: payload is not valid JSON.") from exc
    _validate_payload(payload)
    return manifest, payload


def _validate_payload(payload):
    if not isinstance(payload, dict):
        raise ValueError("Corrupt backup: payload is not an object.")
    for key in ("cases", "scans", "findings", "encrypted_cases"):
        if not isinstance(payload.get(key, []), list):
            raise ValueError(f"Corrupt backup: {key} is not a list.")
    if not isinstance(payload.get("settings", {}), dict):
        raise ValueError("Corrupt backup: settings is not an object.")
    case_ids = set()
    for c in payload.get("cases", []):
        if not isinstance(c, dict) or not isinstance(c.get("id"), int) \
                or not str(c.get("name") or "").strip():
            raise ValueError("Corrupt backup: a case lacks id/name.")
        if c["id"] in case_ids:
            raise ValueError("Corrupt backup: duplicate case id.")
        case_ids.add(c["id"])
    scan_ids = set()
    for s in payload.get("scans", []):
        if not isinstance(s, dict) or not isinstance(s.get("id"), int) \
                or s.get("case_id") not in case_ids:
            raise ValueError("Corrupt backup: a scan points at a case "
                             "that is not in the backup.")
        scan_ids.add(s["id"])
    for f in payload.get("findings", []):
        if not isinstance(f, dict) or f.get("scan_id") not in scan_ids:
            raise ValueError("Corrupt backup: a finding points at a scan "
                             "that is not in the backup.")
    for e in payload.get("encrypted_cases", []):
        if not isinstance(e, dict) or e.get("case_id") not in case_ids \
                or not e.get("blob"):
            raise ValueError("Corrupt backup: bad encrypted-case entry.")


def validate_backup(data, password=None, db_path=None):
    """Preview a backup without restoring anything.

    Returns {valid, format, version, created_at, encrypted,
    needs_password, counts, cases:[{id,name,created_at,updated_at,
    scan_count,finding_count,has_encrypted_blob,conflict}],
    settings_keys, excluded, integrity:{sha256_verified, files},
    warnings}. ``conflict`` is True/False when ``db_path`` is given (a
    case with that name already exists, case-insensitive), else None.
    An encrypted backup opened without a password returns
    ``needs_password: True, valid: False`` with manifest counts only;
    a wrong password or any corruption raises ValueError.
    """
    manifest, payload = _read_backup(data, password)
    preview = {
        "valid": payload is not None, "format": manifest["format"],
        "version": manifest["version"],
        "created_at": manifest.get("created_at"),
        "encrypted": bool(manifest.get("encrypted")),
        "needs_password": payload is None,
        "include_encrypted": bool(manifest.get("include_encrypted")),
        "counts": manifest.get("counts") or {},
        "excluded": manifest.get("excluded") or {},
        "cases": [], "settings_keys": [], "warnings": [],
        "integrity": {"sha256_verified": True,
                      "files": sorted((manifest.get("files") or {}).keys())},
    }
    if payload is not None:
        # Recompute counts from the payload itself; manifest counts are
        # only trusted for the no-password encrypted preview.
        preview["counts"] = {
            "cases": len(payload.get("cases", [])),
            "scans": len(payload.get("scans", [])),
            "findings": len(payload.get("findings", [])),
            "settings": len([k for k in (payload.get("settings") or {})
                             if not _is_sensitive_key(k)]),
            "encrypted_cases": len(payload.get("encrypted_cases", []))}
    if payload is None:
        preview["warnings"].append(
            "Encrypted backup: enter the password to preview its cases.")
        return preview
    existing = {}
    if db_path and os.path.isfile(db_path):
        uri = "file:" + os.path.abspath(db_path).replace("?", "%3f") + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=30)
        try:
            for r in _rows(conn, "cases"):
                existing[str(r["name"]).lower()] = r["id"]
        finally:
            conn.close()
    scans_by_case, findings_by_scan = {}, {}
    for s in payload.get("scans", []):
        scans_by_case[s["case_id"]] = scans_by_case.get(s["case_id"], 0) + 1
    for f in payload.get("findings", []):
        findings_by_scan[f["scan_id"]] = \
            findings_by_scan.get(f["scan_id"], 0) + 1
    encrypted_ids = {e["case_id"] for e in payload.get("encrypted_cases", [])}
    scan_case = {s["id"]: s["case_id"] for s in payload.get("scans", [])}
    findings_by_case = {}
    for f in payload.get("findings", []):
        cid = scan_case[f["scan_id"]]
        findings_by_case[cid] = findings_by_case.get(cid, 0) + 1
    for c in payload.get("cases", []):
        preview["cases"].append({
            "id": c["id"], "name": c["name"],
            "created_at": c.get("created_at"),
            "updated_at": c.get("updated_at"),
            "scan_count": scans_by_case.get(c["id"], 0),
            "finding_count": findings_by_case.get(c["id"], 0),
            "has_encrypted_blob": c["id"] in encrypted_ids,
            "conflict": (str(c["name"]).lower() in existing)
                        if db_path else None,
            "existing_id": existing.get(str(c["name"]).lower()),
        })
    preview["settings_keys"] = sorted(
        k for k in (payload.get("settings") or {})
        if not _is_sensitive_key(k))
    if manifest.get("excluded", {}).get("encrypted_cases"):
        preview["warnings"].append(
            f"{manifest['excluded']['encrypted_cases']} encrypted case(s) "
            "were excluded from this backup (their blobs were not "
            "exported); those cases restore with no scans.")
    return preview


def _unique_name(name, taken_lower):
    base = re.sub(r"\s+", " ", str(name)).strip()[:100] or "Restored case"
    candidate = base
    if candidate.lower() in taken_lower:
        candidate = f"{base} (restored)"
    n = 2
    while candidate.lower() in taken_lower:
        candidate = f"{base} (restored {n})"
        n += 1
    return candidate[:120]


def restore_backup(db_path, data, password=None, mode="new", choices=None,
                   restore_settings=True):
    """Restore a backup into ``db_path`` (created with v13 schema if new).

    Modes (conflicts detected by case name, case-insensitive):
      ``"new"``        always create new cases; a clashing name becomes
                       "Name (restored)", "Name (restored 2)", ...
      ``"skip"``       skip cases whose name already exists.
      ``"individual"`` per-case ``choices``: {old_case_id or name:
                       "new"|"skip"|"merge" or {"action": ..., "name":
                       new_name, "target_id": existing_case_id}}.
                       Unspecified cases: skip on conflict, else new.
                       "merge" adds the backup's scans to the existing
                       same-name case (or target_id).
    Ids are always remapped; original ids are never reused. Everything
    runs in one transaction: any failure rolls the whole restore back
    (schema creation on a brand-new DB is the only thing that may remain).
    Encrypted-case blobs restore only onto a newly created case with no
    plaintext scans in the backup; otherwise they are skipped with a
    warning rather than mixed with plaintext. Settings are upserted
    (sensitive keys refused) unless ``restore_settings=False``.

    Returns {mode, restored_cases, merged_cases, skipped_cases,
    restored_scans, restored_findings, encrypted_restored,
    settings_restored, case_id_map, scan_id_map, conflicts, warnings}
    with map keys as strings (JSON-safe).
    """
    if mode not in ("new", "skip", "individual"):
        raise ValueError("mode must be 'new', 'skip', or 'individual'.")
    manifest, payload = _read_backup(data, password)
    if payload is None:
        raise ValueError("This backup is encrypted: a password is required "
                         "to restore it.")
    parent = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.isolation_level = None  # manual transaction control
    result = {"mode": mode, "restored_cases": 0, "merged_cases": 0,
              "skipped_cases": 0, "restored_scans": 0,
              "restored_findings": 0, "encrypted_restored": 0,
              "settings_restored": 0, "case_id_map": {},
              "scan_id_map": {}, "conflicts": [], "warnings": []}
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript(_SCHEMA)
        conn.execute("BEGIN IMMEDIATE")
        try:
            existing = {str(r["name"]).lower(): r["id"] for r in
                        conn.execute("SELECT id, name FROM cases")}
            taken = set(existing)
            now = time.strftime("%Y-%m-%d %H:%M:%S")
            scans_by_case = {}
            for s in payload.get("scans", []):
                scans_by_case.setdefault(s["case_id"], []).append(s)
            findings_by_scan = {}
            for f in payload.get("findings", []):
                findings_by_scan.setdefault(f["scan_id"], []).append(f)
            encrypted_by_case = {e["case_id"]: e for e in
                                 payload.get("encrypted_cases", [])}
            choices = choices or {}

            for case in payload.get("cases", []):
                old_id, name = case["id"], str(case["name"])
                conflict_id = existing.get(name.lower())
                choice = choices.get(old_id, choices.get(str(old_id),
                                     choices.get(name)))
                action, new_name, target_id = None, None, None
                if isinstance(choice, dict):
                    action = choice.get("action")
                    new_name = choice.get("name")
                    target_id = choice.get("target_id")
                elif isinstance(choice, str):
                    action = choice
                if mode == "new":
                    action = "new"
                elif mode == "skip":
                    action = "skip" if conflict_id else "new"
                elif action is None:  # individual, unspecified
                    action = "skip" if conflict_id else "new"
                if action not in ("new", "skip", "merge"):
                    raise ValueError(f"Bad restore choice {action!r} for "
                                     f"case {name!r}: use new/skip/merge.")
                if conflict_id:
                    result["conflicts"].append(
                        {"name": name, "existing_id": conflict_id,
                         "action": action})
                if action == "skip":
                    result["skipped_cases"] += 1
                    continue
                if action == "merge":
                    dest_id = target_id or conflict_id
                    if not dest_id or not conn.execute(
                            "SELECT 1 FROM cases WHERE id=?",
                            (int(dest_id),)).fetchone():
                        raise ValueError(
                            f"Cannot merge case {name!r}: no existing case "
                            "with that name/target_id.")
                    dest_id = int(dest_id)
                    result["merged_cases"] += 1
                else:  # new
                    dest_name = _unique_name(new_name or name, taken) \
                        if (new_name or name.lower() in taken) else name
                    dest_name = dest_name[:120]
                    cur = conn.execute(
                        "INSERT INTO cases(name,created_at,updated_at) "
                        "VALUES(?,?,?)",
                        (dest_name, case.get("created_at") or now,
                         case.get("updated_at") or now))
                    dest_id = cur.lastrowid
                    taken.add(dest_name.lower())
                    existing[dest_name.lower()] = dest_id
                    result["restored_cases"] += 1
                    if conflict_id and dest_name != name:
                        result["conflicts"][-1]["restored_as"] = dest_name
                result["case_id_map"][str(old_id)] = dest_id

                for s in scans_by_case.get(old_id, []):
                    clues = _json_or(s.get("clues_json"), [])
                    if any(str(c.get("kind", "")).lower()
                           in ("password", "photo") for c in clues
                           if isinstance(c, dict)):
                        result["warnings"].append(
                            f"Skipped a password/photo scan of case "
                            f"{name!r} (never stored).")
                        continue
                    cur = conn.execute(
                        "INSERT INTO scans(case_id,started_at,finished_at,"
                        "duration_s,clues_json,deep,engines_json,notes_json,"
                        "groups_json,counts_json,status) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                        (dest_id, s.get("started_at") or now,
                         s.get("finished_at") or now,
                         float(s.get("duration_s") or 0),
                         json.dumps(_scrub(clues)),
                         1 if s.get("deep") else 0,
                         json.dumps(_scrub(_json_or(
                             s.get("engines_json"), []))),
                         json.dumps(_scrub(_json_or(
                             s.get("notes_json"), []))),
                         json.dumps(_scrub_groups(_json_or(
                             s.get("groups_json"), {}))),
                         json.dumps(_scrub(_json_or(
                             s.get("counts_json"), {}))),
                         str(s.get("status") or "FINISHED")[:40]))
                    new_scan_id = cur.lastrowid
                    result["scan_id_map"][str(s["id"])] = new_scan_id
                    result["restored_scans"] += 1
                    for f in findings_by_scan.get(s["id"], []):
                        if str(f.get("group_name", "")).strip().lower() \
                                == "photo" or "/api/download" in \
                                str(f.get("link") or ""):
                            continue
                        cur = conn.execute(
                            "INSERT OR IGNORE INTO findings(scan_id,"
                            "group_name,item_key,text,link,badge,tools_json,"
                            "clues_json,foundby,type) VALUES(?,?,?,?,?,"
                            "?,?,?,?,?)",
                            (new_scan_id, str(f.get("group_name") or "Other"),
                             str(f.get("item_key") or f.get("text") or ""),
                             str(f.get("text") or "")[:500],
                             f.get("link"), f.get("badge"),
                             json.dumps(_scrub(_json_or(
                                 f.get("tools_json"), []))),
                             json.dumps(_scrub(_json_or(
                                 f.get("clues_json"), []))),
                             f.get("foundby"), f.get("type")))
                        result["restored_findings"] += cur.rowcount
                conn.execute("UPDATE cases SET updated_at=? WHERE id=?",
                             (now, dest_id))

                blob_entry = encrypted_by_case.get(old_id)
                if blob_entry:
                    if action == "new" and not scans_by_case.get(old_id):
                        cur = conn.execute(
                            "INSERT OR IGNORE INTO encrypted_cases"
                            "(case_id,blob,encrypted_at) VALUES(?,?,?)",
                            (dest_id, blob_entry["blob"],
                             blob_entry.get("encrypted_at") or now))
                        result["encrypted_restored"] += cur.rowcount
                    else:
                        result["warnings"].append(
                            f"Encrypted blob for case {name!r} not "
                            "restored: it would mix with plaintext scans "
                            "or a merged case. Restore it as a new case "
                            "from a backup that includes encrypted cases.")

            if restore_settings:
                for key, value in (payload.get("settings") or {}).items():
                    if _is_sensitive_key(key):
                        continue
                    conn.execute(
                        "INSERT INTO settings(key,value) VALUES(?,?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (str(key)[:120], str(value)[:2000]))
                    result["settings_restored"] += 1
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    return result


# ======================================================================
# 3. i18n helpers
# ======================================================================

DEFAULT_LANGUAGE = "en"
LANGUAGES = [
    {"code": "en", "name": "English", "native": "English", "rtl": False},
    {"code": "ar", "name": "Arabic", "native": "العربية", "rtl": True},
    {"code": "he", "name": "Hebrew", "native": "עברית", "rtl": True},
    {"code": "es", "name": "Spanish", "native": "Español", "rtl": False},
    {"code": "fr", "name": "French", "native": "Français", "rtl": False},
    {"code": "de", "name": "German", "native": "Deutsch", "rtl": False},
    {"code": "pt", "name": "Portuguese", "native": "Português", "rtl": False},
    {"code": "it", "name": "Italian", "native": "Italiano", "rtl": False},
    {"code": "tr", "name": "Turkish", "native": "Türkçe", "rtl": False},
    {"code": "ru", "name": "Russian", "native": "Русский", "rtl": False},
    {"code": "uk", "name": "Ukrainian", "native": "Українська", "rtl": False},
    {"code": "hi", "name": "Hindi", "native": "हिन्दी", "rtl": False},
    {"code": "ur", "name": "Urdu", "native": "اردو", "rtl": True},
    {"code": "fa", "name": "Persian", "native": "فارسی", "rtl": True},
]
_LANGUAGES_BY_CODE = {lang["code"]: lang for lang in LANGUAGES}


def language_info(code):
    """LANGUAGES entry for a code ('ar-EG' -> Arabic), or English default."""
    base = str(code or DEFAULT_LANGUAGE).lower().replace("_", "-").split("-")[0]
    return dict(_LANGUAGES_BY_CODE.get(base, _LANGUAGES_BY_CODE[DEFAULT_LANGUAGE]))


def is_rtl(code):
    return language_info(code)["rtl"]


def load_translations(directory):
    """Load ``<code>.json`` files from a directory (or its translations/
    subfolder if present). Each file is a flat {key: "text"} object, or
    {"strings": {...}} / {"translations": {...}}. Returns
    {code: {key: text}} with non-string values dropped. A missing
    directory returns {} (the app must still start in English); a
    malformed JSON file raises ValueError naming the file, so a broken
    translation is fixed rather than silently half-applied.
    """
    if not directory or not os.path.isdir(directory):
        return {}
    sub = os.path.join(directory, "translations")
    folder = sub if os.path.isdir(sub) else directory
    out = {}
    for filename in sorted(os.listdir(folder)):
        if not filename.lower().endswith(".json"):
            continue
        code = filename[:-5].lower().replace("_", "-").split("-")[0]
        path = os.path.join(folder, filename)
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (ValueError, UnicodeDecodeError, OSError) as exc:
            raise ValueError(f"Bad translation file {path}: {exc}") from exc
        if isinstance(data, dict) and isinstance(
                data.get("strings") or data.get("translations"), dict):
            data = data.get("strings") or data.get("translations")
        if not isinstance(data, dict):
            raise ValueError(f"Bad translation file {path}: expected a "
                             "JSON object of key -> text.")
        strings = {str(k): v for k, v in data.items() if isinstance(v, str)}
        out.setdefault(code, {}).update(strings)
    return out


def translate(translations, code, key, default=None, **fmt):
    """Look up ``key`` for ``code``, falling back to English, then to
    ``default`` (or the key itself). ``fmt`` values fill {placeholders};
    a missing placeholder leaves the text untouched instead of crashing.
    """
    base = str(code or DEFAULT_LANGUAGE).lower().replace("_", "-").split("-")[0]
    text = ((translations or {}).get(base) or {}).get(key)
    if text is None:
        text = ((translations or {}).get(DEFAULT_LANGUAGE) or {}).get(key)
    if text is None:
        text = default if default is not None else key
    if fmt:
        try:
            text = text.format(**fmt)
        except (KeyError, IndexError, ValueError):
            pass
    return text
