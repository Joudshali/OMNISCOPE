"""OMNISCOPE v13: profile reader, WhatsMyName verify, Hudson Rock,
risk score, company/org, sources, smart discovery, graph, local AI,
privacy center. Free, localhost, public/authorized info only.
Raw results always stay visible; smart/AI never upgrades a weak match."""
import base64, hashlib, json, os, re, secrets, subprocess, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

BASE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(BASE, ".venv-tools", "Scripts")
UA = {"User-Agent": "Mozilla/5.0 OMNISCOPE/13"}

SOURCES = [
    {"name": "Maigret", "kind": "Username", "free": "Free, open source", "maintained": "Maintained (soxoj)",
     "checks": "Username claimed on up to all supported sites; profile fields when available.",
     "limits": "Same username can be another person. Sites block/rate-limit. Top-500 unless Deep all-sites on.",
     "url": "https://github.com/soxoj/maigret"},
    {"name": "Sherlock", "kind": "Username", "free": "Free, open source", "maintained": "Maintained (sherlock-project)",
     "checks": "Username on 400+ sites.", "limits": "False positives on sites that answer 200 for any name.",
     "url": "https://github.com/sherlock-project/sherlock"},
    {"name": "WhatsMyName verify", "kind": "Username verification", "free": "Free dataset (691 sites)",
     "maintained": "ARCHIVED 9 Nov 2026 — final dataset, will decay",
     "checks": "Re-checks found accounts with exact exists/not-exists rules (status + body string).",
     "limits": "Only verifies sites in dataset; archived data gets less accurate over time.",
     "url": "https://github.com/WebBreacher/WhatsMyName"},
    {"name": "Socid-extractor profile reader", "kind": "Public profiles", "free": "Free, MIT open source",
     "maintained": "Maintained (soxoj, powers Maigret)",
     "checks": "Public profile page -> name, bio, avatar, links, IDs, joined date, followers.",
     "limits": "Only public pages; login/bot walls return nothing. Parsers break when sites change.",
     "url": "https://github.com/soxoj/socid-extractor"},
    {"name": "Holehe", "kind": "Email", "free": "Free, open source", "maintained": "Maintained",
     "checks": "Email registered on 121 sites (password-reset signals).",
     "limits": "~74/121 sites rate-limit per run; missing is not proof of no account.",
     "url": "https://github.com/megadose/holehe"},
    {"name": "XposedOrNot breaches", "kind": "Email", "free": "Free public API, no key", "maintained": "Active service",
     "checks": "Email appears in known data breaches.", "limits": "Only breaches in its database; rate limits.",
     "url": "https://xposedornot.com/"},
    {"name": "Hudson Rock Cavalier", "kind": "Email/Domain/Username stealer logs", "free": "Free OSINT API, no key",
     "maintained": "Active commercial intel, free tier",
     "checks": "Email/domain/username in infostealer-malware logs: infected machines, dates, services.",
     "limits": "Free tier summary only, no passwords shown/stored. Domain endpoint returned 403 in 28 Dec test; email/username worked. Absence is not proof of safety.",
     "url": "https://www.hudsonrock.com/"},
    {"name": "Ignorant", "kind": "Phone", "free": "Free, open source", "maintained": "Maintained",
     "checks": "Phone on Snapchat/Instagram/Amazon only.", "limits": "Only 3 sites; rate limits.",
     "url": "https://github.com/megadose/ignorant"},
    {"name": "libphonenumber", "kind": "Phone metadata", "free": "Free, Apache-2.0 (Google)", "maintained": "Maintained (Google)",
     "checks": "Valid/possible, country, original carrier, timezone, line type, formats. Offline, nothing leaves the PC.",
     "limits": "Carrier is the original range carrier; ported numbers may differ. Valid format is not proof the number is in use.",
     "url": "https://github.com/google/libphonenumber"},
    {"name": "Messaging links + Phone dorks", "kind": "Phone links", "free": "Free links, no login", "maintained": "OMNISCOPE built-in",
     "checks": "WhatsApp/Telegram/Signal contact links, spam/scam report searches, exact-number searches in every format.",
     "limits": "A contact link is NOT proof an account exists. Search results need manual reading.",
     "url": "https://wa.me/"},
    {"name": "SpiderFoot", "kind": "Username/Email/Website", "free": "Free, open source 4.0.0", "maintained": "Maintained upstream; sfp_accounts broken",
     "checks": "Passive no-key modules: social, gravatar, DNS, whois, company, hosting.",
     "limits": "Account finder module broken upstream (WhatsMyName list 404).",
     "url": "https://github.com/smicallef/spiderfoot"},
    {"name": "Subfinder + crt.sh + theHarvester", "kind": "Website", "free": "Free, open source / public CT logs",
     "maintained": "Maintained; crt.sh flaky",
     "checks": "Passive subdomains, domain emails/hosts.", "limits": "No API keys = lower yield; huge domains partial.",
     "url": "https://github.com/projectdiscovery/subfinder"},
    {"name": "Wayback CDX", "kind": "Website history", "free": "Free public API", "maintained": "Internet Archive",
     "checks": "Old snapshots count/first/last.", "limits": "Only archived pages.",
     "url": "https://web.archive.org/"},
    {"name": "dnstwist", "kind": "Website", "free": "Free, open source", "maintained": "Maintained",
     "checks": "Registered look-alike phishing domains.", "limits": "Common tricks only.",
     "url": "https://github.com/elceef/dnstwist"},
    {"name": "Company/org (RDAP + site)", "kind": "Website organization", "free": "Free public RDAP + public website",
     "maintained": "Registries / site owner",
     "checks": "Domain owner org, registrar, dates, nameservers, site title, security.txt contact.",
     "limits": "Privacy-protected domains hide owner. Title/security.txt only if public.",
     "url": "https://rdap.org/"},
    {"name": "IP (ip-api + RDAP)", "kind": "IP", "free": "Free tier", "maintained": "Active",
     "checks": "Approx city/country, ISP/company, ASN, VPN/hosting flags, owner.",
     "limits": "Approximate only, never exact home. VPN = VPN location. ip-api free is HTTP.",
     "url": "https://ip-api.com/"},
    {"name": "ExifTool photo", "kind": "Photo metadata", "free": "Free, open source", "maintained": "Maintained",
     "checks": "GPS/camera/date/software inside photo; clean copy strips metadata.",
     "limits": "Many apps already strip metadata. Reverse search is manual upload by you.",
     "url": "https://exiftool.org/"},
    {"name": "Pwned Passwords", "kind": "Password", "free": "Free public API", "maintained": "Have I Been Pwned",
     "checks": "Password seen in leaks, k-anonymity: only 5 hash chars leave PC.",
     "limits": "Not found does not mean strong. Full password never sent or stored.",
     "url": "https://haveibeenpwned.com/Passwords"},
    {"name": "Name search links", "kind": "Name", "free": "Free search engines", "maintained": "Google/DuckDuckGo/Bing",
     "checks": "Exact-name dork links you click yourself.", "limits": "Not auto-read. Same name is not same person.",
     "url": "https://osintframework.com/"},
    {"name": "Local AI (Ollama qwen)", "kind": "Case assistant", "free": "Free, runs on your PC", "maintained": "Ollama + Qwen model on this PC",
     "checks": "Answers only from saved case evidence, with citations.",
     "limits": "Small model can err; evidence citations shown. Says unknown when absent. Never upgrades weak matches.",
     "url": "https://ollama.com/"},
]

def _get_json(url, timeout=20):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))

def _host(link):
    h = re.sub(r"^https?://(www\.)?", "", (link or "").lower()).split("/")[0].split(":")[0]
    h = re.sub(r"^(api|auth|en|m|mobile|www)\.", "", h)
    return {"x.com": "twitter.com", "twitchtracker.com": "twitch.tv"}.get(h, h)

# ---------- Hudson Rock free stealer check ----------
def run_hudson(kind, target):
    ep = {"email": "search-by-email?email=", "website": "search-by-domain?domain=",
          "username": "search-by-username?username="}.get(kind)
    if not ep:
        return [], None
    url = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/" + ep + urllib.parse.quote(target)
    try:
        d = _get_json(url, 25)
    except Exception:
        return [{"text": "Hudson Rock stealer check could not connect — check free manually",
                 "link": "https://www.hudsonrock.com/", "type": "HUDSON"}], "Hudson Rock could not connect."
    if not isinstance(d, dict):
        return [], "Hudson Rock returned unexpected data."
    stealers = d.get("stealers") or []
    total = d.get("total") or d.get("total_stealers") or (len(stealers) if isinstance(stealers, list) else 0)
    msg = str(d.get("message") or "")
    if not total and not stealers:
        return [{"text": f"✅ Hudson Rock: no infostealer logs found for this {kind} (free check)",
                 "link": "https://www.hudsonrock.com/", "type": "HUDSON"}], None
    items = [{"text": f"🔴 Hudson Rock: found in infostealer logs ({total} record(s)) — a computer with this {kind} was infected. Change passwords + enable 2FA.",
              "link": "https://www.hudsonrock.com/", "type": "HUDSON", "badge": "🔴"}]
    if isinstance(stealers, list):
        for s in stealers[:10]:
            if not isinstance(s, dict):
                continue
            bits = []
            for k, label in (("date_compromised", "date"), ("computer_name", "computer"),
                             ("operating_system", "OS"), ("malware_path", "malware"),
                             ("antiviruses", "antivirus"), ("ip", "IP")):
                if s.get(k):
                    bits.append(f"{label}: {s[k]}")
            top = s.get("top_passwords") or s.get("top_logins") or []
            # never surface password values; only count of services if present
            svc = s.get("total_corporate_services") or s.get("total_user_services")
            if svc:
                bits.append(f"services: {svc}")
            if bits:
                items.append({"text": "🦠 Infected machine — " + " · ".join(str(b)[:120] for b in bits),
                              "link": "https://www.hudsonrock.com/", "type": "HUDSON"})
    if msg and "not" not in msg.lower():
        items.append({"text": "Hudson Rock note: " + msg[:200], "link": None, "type": "HUDSON"})
    return items, None

# ---------- Company / org ----------
def run_company(domain):
    items, notes = [], []
    try:
        d = _get_json("https://rdap.org/domain/" + urllib.parse.quote(domain), 20)
        if d.get("ldhName"):
            items.append({"text": f"🏢 Domain: {d['ldhName']} status: {', '.join(d.get('status') or []) or 'unknown'}",
                          "link": "https://lookup.icann.org/rdap/domain/" + domain, "type": "COMPANY"})
        for ev in d.get("events") or []:
            if ev.get("eventAction") in ("registration", "expiration", "last changed"):
                items.append({"text": f"📅 Domain {ev['eventAction']}: {str(ev.get('eventDate',''))[:10]}",
                              "link": None, "type": "COMPANY"})
        ns = [str(n.get("ldhName")) for n in d.get("nameservers") or [] if n.get("ldhName")]
        if ns:
            items.append({"text": "🌐 Nameservers: " + ", ".join(ns[:6]), "link": None, "type": "COMPANY"})
        for ent in d.get("entities") or []:
            roles = ent.get("roles") or []
            vcard = (ent.get("vcardArray") or [None, []])[1]
            fn = org = email = None
            for f in vcard:
                if f and f[0] == "fn": fn = f[3]
                if f and f[0] == "org": org = f[3] if isinstance(f[3], str) else " ".join(map(str, f[3]))
                if f and f[0] == "email": email = f[3]
            label = org or fn
            if label and "redacted" not in str(label).lower() and "privacy" not in str(label).lower():
                items.append({"text": f"🏢 {', '.join(roles) or 'owner'}: {label}" + (f" · {email}" if email else ""),
                              "link": None, "type": "COMPANY"})
            elif roles:
                items.append({"text": f"🕶️ {', '.join(roles)} hidden by domain privacy", "link": None, "type": "COMPANY"})
    except Exception:
        notes.append("Company RDAP check could not connect.")
    # public website title + security.txt (authorized/public only)
    for scheme in ("https://", "http://"):
        try:
            req = urllib.request.Request(scheme + domain + "/", headers=UA)
            with urllib.request.urlopen(req, timeout=12) as r:
                body = r.read(120000).decode("utf-8", "replace")
            m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            if m:
                title = re.sub(r"\s+", " ", m.group(1)).strip()[:160]
                if title:
                    items.append({"text": "🏷️ Website title: " + title, "link": scheme + domain, "type": "COMPANY"})
            break
        except Exception:
            continue
    try:
        req = urllib.request.Request("https://" + domain + "/.well-known/security.txt", headers=UA)
        with urllib.request.urlopen(req, timeout=10) as r:
            txt = r.read(20000).decode("utf-8", "replace")
        contacts = re.findall(r"^Contact:\s*(\S+)", txt, re.M)
        if contacts:
            items.append({"text": "🛡️ Security contact: " + ", ".join(contacts[:3]),
                          "link": "https://" + domain + "/.well-known/security.txt", "type": "COMPANY"})
    except Exception:
        pass
    seen, out = set(), []
    for it in items:
        if it["text"].lower() not in seen:
            seen.add(it["text"].lower()); out.append(it)
    return out, (" ".join(notes) if notes else None)

# ---------- WhatsMyName verification ----------
WMN_PATH = os.path.join(BASE, "wmn-data.json")
def _wmn_sites():
    try:
        if os.path.exists(WMN_PATH) and time.time() - os.path.getmtime(WMN_PATH) < 30 * 86400:
            return json.load(open(WMN_PATH, encoding="utf-8")).get("sites") or []
    except Exception:
        pass
    try:
        req = urllib.request.Request(
            "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json", headers=UA)
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
        open(WMN_PATH, "wb").write(raw)
        return json.loads(raw.decode("utf-8", "replace")).get("sites") or []
    except Exception:
        try:
            return json.load(open(WMN_PATH, encoding="utf-8")).get("sites") or []
        except Exception:
            return []

def _wmn_check(site, username):
    acct = username
    for ch in str(site.get("strip_bad_char") or ""):
        acct = acct.replace(ch, "")
    uri = str(site.get("uri_check") or "").replace("{account}", urllib.parse.quote(acct, safe=""))
    if not uri.startswith("http"):
        return None
    headers = dict(UA)
    for k, v in (site.get("headers") or {}).items():
        headers[str(k)] = str(v)
    data = None
    if site.get("post_body"):
        data = str(site["post_body"]).replace("{account}", acct).encode()
    req = urllib.request.Request(uri, data=data, headers=headers,
                                 method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            code, body = r.status, r.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(200000).decode("utf-8", "replace")
        except Exception:
            body = ""
        code = e.code
    except Exception:
        return None
    if code == site.get("e_code") and str(site.get("e_string") or "") in body:
        return True
    if code == site.get("m_code") and str(site.get("m_string") or "") in body:
        return False
    return None

def whatsmyname_verify(username, account_items):
    """Verify already-found accounts for this username. Returns (verified_hosts, contradicted_hosts, note)."""
    sites = _wmn_sites()
    if not sites:
        return set(), set(), "WhatsMyName dataset could not download (archived Nov 2026)."
    by_host = {}
    for s in sites:
        if s.get("valid") is False:
            continue
        for key in ("uri_pretty", "uri_check"):
            h = _host(str(s.get(key) or "").replace("{account}", "x"))
            if h:
                by_host.setdefault(h, []).append(s)
    targets = []
    for it in account_items or []:
        h = _host(it.get("link"))
        if h in by_host and h not in [t[0] for t in targets]:
            targets.append((h, by_host[h][0]))
    verified, contradicted = set(), set()
    if targets:
        with ThreadPoolExecutor(max_workers=20) as ex:
            results = list(ex.map(lambda t: (t[0], _wmn_check(t[1], username)), targets))
        for h, res in results:
            if res is True:
                verified.add(h)
            elif res is False:
                contradicted.add(h)
    note = (f"WhatsMyName verify ({username}): {len(verified)} confirmed, "
            f"{len(contradicted)} contradicted, {len(targets)-len(verified)-len(contradicted)} unclear "
            f"of {len(targets)} checkable (dataset archived Nov 2026).")
    return verified, contradicted, note

# ---------- Socid profile reader ----------
def profile_reader(account_items, limit=40):
    """Fetch top public profiles via socid_runner.py (tools venv).
    Returns (profile_items, extracted_clues, fields_by_host, note)."""
    py = os.path.join(TOOLS, "python.exe")
    runner = os.path.join(BASE, "socid_runner.py")
    if not (os.path.exists(py) and os.path.exists(runner)):
        return [], [], {}, "Profile reader not installed."
    ranked = sorted([a for a in account_items or [] if a.get("link")],
                    key=lambda a: (-len([c for c in a.get("clues", []) if c != "Deep"]),
                                   -len(a.get("tools", [])), a.get("text", "")))
    urls, seen = [], set()
    for a in ranked:
        h = _host(a.get("link"))
        if h and h not in seen:
            seen.add(h); urls.append(a["link"])
        if len(urls) >= limit:
            break
    if not urls:
        return [], [], {}, None
    try:
        r = subprocess.run([py, runner], input=json.dumps(urls), capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=180, cwd=BASE,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        rows = json.loads((r.stdout or "[]").strip().splitlines()[-1])
    except Exception as e:
        return [], [], {}, "Profile reader problem: " + str(e)[:80]
    items, clues, fields = [], [], {}
    for row in rows:
        if not isinstance(row, dict) or not row.get("fields"):
            continue
        f = row["fields"]; url = row.get("url") or ""
        fields[_host(url)] = f
        bits = []
        for k, label in (("fullname", "name"), ("name", "name"), ("display_name", "name"),
                         ("username", "username"), ("bio", "bio"), ("description", "bio"),
                         ("location", "location"), ("company", "company"), ("website", "website"),
                         ("created_at", "joined"), ("joined", "joined"),
                         ("registration_date", "joined"), ("followers", "followers"),
                         ("followers_count", "followers"), ("following", "following"),
                         ("following_count", "following"), ("posts", "posts"),
                         ("statuses_count", "posts"), ("public_repos", "repos"),
                         ("verified", "verified"), ("uid", "ID"), ("id", "ID")):
            if f.get(k) and not any(b.startswith(label + ":") for b in bits):
                bits.append(f"{label}: {str(f[k])[:140]}")
        links = f.get("links") or []
        if isinstance(links, str):
            links = re.findall(r"https?://[^\s'\"]+", links)
        if links:
            bits.append("links: " + ", ".join(str(x)[:80] for x in links[:4]))
        if f.get("avatar") or f.get("image"):
            bits.append("photo: " + str(f.get("avatar") or f.get("image"))[:120])
        if bits:
            items.append({"text": f"🪪 {_host(url)} profile — " + " · ".join(bits),
                          "link": url, "type": "PROFILE", "tools": ["Socid-extractor"],
                          "profile": {k: (v if isinstance(v, bool) else str(v)[:400]) for k, v in f.items() if not isinstance(v, (dict, list))}})
        blob = json.dumps(f)
        for e in re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", blob):
            clues.append(("email", e.lower()))
        for u in links if isinstance(links, list) else []:
            m = re.search(r"https?://[^/]+/(?:@|user/|users/)?([A-Za-z0-9_.\-]{3,40})/?$", str(u))
            if m and m.group(1).lower() not in ("login", "signup", "home", "watch"):
                clues.append(("username", m.group(1).lower()))
        if f.get("username") and re.fullmatch(r"[A-Za-z0-9_.\-]{3,40}", str(f["username"])):
            clues.append(("username", str(f["username"]).lower()))
        for wk in ("website", "url", "blog"):
            wv = str(f.get(wk) or "")
            m = re.search(r"https?://([^/\s]+)", wv)
            if m and "." in m.group(1) and _host(url) not in m.group(1):
                clues.append(("website", m.group(1).lower().removeprefix("www.")))
    clues = list(dict.fromkeys(clues))
    note = f"Profile reader: read {len(items)} public profile(s) of {len(urls)} checked; {len(clues)} clue(s) extracted."
    return items, clues, fields, note

# ---------- Smart discovery + risk ----------
def _label_item(it):
    clues = [c for c in it.get("clues", []) if c != "Deep"]
    tools = it.get("tools", [])
    if it.get("badge") == "🔴":
        it["confidence"] = "verified warning"
    elif len(clues) >= 2:
        it["confidence"] = "verified (2+ clues)"
    elif len(tools) >= 2:
        it["confidence"] = "probably real (2+ tools)"
    else:
        it["confidence"] = "assumption (1 tool — verify manually)"
    return it

def smart_analyze(groups, clues, notes):
    """Add Smart + Risk groups, confidence labels, clusters, conflicts,
    suggested checks. Raw groups untouched and always visible."""
    for items in groups.values():
        for it in items or []:
            _label_item(it)
    smart = []
    acc = groups.get("Accounts", [])
    verified = [a for a in acc if a.get("confidence", "").startswith("verified")]
    probable = [a for a in acc if a.get("confidence", "").startswith("probably")]
    assume = [a for a in acc if a.get("confidence", "").startswith("assumption")]
    smart.append({"text": f"🧠 Verified: {len(verified)} · Probably real: {len(probable)} · Assumption (verify manually): {len(assume)} accounts",
                  "link": None, "type": "SMART", "tools": ["Smart discovery"]})
    # identity clusters from profile fields: shared fullname / links / avatar
    profiles = groups.get("Profiles", [])
    clusters = {}
    for p in profiles:
        f = p.get("profile") or {}
        keys = []
        for k in ("fullname", "name"):
            if f.get(k):
                keys.append("name:" + str(f[k]).lower().strip())
        for k in ("avatar", "image"):
            if f.get(k):
                keys.append("photo:" + hashlib.sha1(str(f[k]).encode()).hexdigest()[:10])
        for key in keys:
            clusters.setdefault(key, []).append(_host(p.get("link")))
    shown = 0
    for key, hosts in sorted(clusters.items()):
        hosts = sorted(set(h for h in hosts if h))
        if len(hosts) >= 2 and shown < 10:
            shown += 1
            smart.append({"text": f"🧩 Likely same person cluster ({key.split(':',1)[0]} match): " + ", ".join(hosts),
                          "link": None, "type": "SMART", "tools": ["Smart discovery"]})
    if profiles and not shown:
        smart.append({"text": "🧩 No shared name/photo across read profiles — same-username accounts may be different people. Not merged.",
                      "link": None, "type": "SMART", "tools": ["Smart discovery"]})
    # conflicts: profile username != typed username; multiple fullnames
    typed_users = {t.lower() for k, t in clues if k == "username"}
    names = set()
    for p in profiles:
        f = p.get("profile") or {}
        pu = str(f.get("username") or "").lower()
        if pu and typed_users and pu not in typed_users:
            smart.append({"text": f"⚠️ Conflict: {_host(p.get('link'))} profile username is '{pu}', not your typed username — may be another person.",
                          "link": p.get("link"), "type": "SMART", "tools": ["Smart discovery"]})
        for k in ("fullname", "name"):
            if f.get(k):
                names.add(str(f[k]).strip())
    if len(names) > 3:
        smart.append({"text": "⚠️ Conflict: profiles show " + str(len(names)) + " different names (" +
                      ", ".join(sorted(names)[:5]) + "…) — likely includes strangers with same username.",
                      "link": None, "type": "SMART", "tools": ["Smart discovery"]})
    contra = [a for a in acc if a.get("wmn") == "contradicted"]
    if contra:
        smart.append({"text": f"⚠️ WhatsMyName contradicted {len(contra)} account(s): " +
                      ", ".join(a["text"] for a in contra[:8]) + " — treat as likely false.",
                      "link": None, "type": "SMART", "tools": ["WhatsMyName verify"]})
    # suggested checks
    kinds = {k for k, _ in clues}
    sugg = []
    if "email" in kinds and "username" not in kinds:
        sugg.append("add the username from the email prefix")
    if "username" in kinds and "email" not in kinds:
        sugg.append("add your email to cross-confirm accounts (🟢🟢)")
    if "phone" not in kinds:
        sugg.append("add phone to check Snapchat/Instagram/Amazon")
    if assume:
        sugg.append(f"manually open {len(assume)} 🟡 assumption account(s) to verify")
    if any("Hudson Rock: found" in b.get("text", "") for b in groups.get("Breaches", [])):
        sugg.append("URGENT: stealer log hit — change passwords, enable 2FA, scan computer")
    if sugg:
        smart.append({"text": "💡 Suggested next checks: " + "; ".join(sugg),
                      "link": None, "type": "SMART", "tools": ["Smart discovery"]})
    groups["Smart"] = smart
    # ---- risk score ----
    score, reasons, fixes = 0, [], []
    breaches = [b for b in groups.get("Breaches", [])
                if "No breaches" not in b.get("text", "") and "no infostealer" not in b.get("text", "")
                and "could not" not in b.get("text", "")]
    stealer = [b for b in breaches if "infostealer logs" in b.get("text", "")]
    if stealer:
        score += 40; reasons.append("infostealer log hit +40")
        fixes.append("Change passwords from a clean device, enable 2FA everywhere, full antivirus scan")
    other_b = [b for b in breaches if b not in stealer and "Infected machine" not in b.get("text", "")]
    if other_b:
        add = min(25, 8 * len(other_b)); score += add
        reasons.append(f"{len(other_b)} breach(es) +{add}")
        fixes.append("Change breached passwords; never reuse passwords")
    if len(acc) >= 20:
        score += 15; reasons.append(f"{len(acc)} public accounts +15")
    elif len(acc) >= 8:
        score += 8; reasons.append(f"{len(acc)} public accounts +8")
    emails_pub = [e for e in groups.get("Emails", []) if "@" in e.get("text", "")]
    if emails_pub:
        score += 8; reasons.append("public email(s) +8")
        fixes.append("Use a separate email for public signups")
    fake = [i for i in groups.get("Info", []) if "Fake look-alike" in i.get("text", "")]
    if fake:
        add = min(15, 3 * len(fake)); score += add
        reasons.append(f"{len(fake)} fake look-alike domain(s) +{add}")
        fixes.append("Warn users about look-alike domains; register key variants if it is your brand")
    gps = [i for i in groups.get("Photo", []) if "GPS location inside" in i.get("text", "")]
    if gps:
        score += 20; reasons.append("photo GPS +20")
        fixes.append("Strip photo metadata before sharing (clean copy in app)")
    if any(k == "phone" for k, _ in clues) and acc:
        score += 5; reasons.append("phone linked to accounts +5")
    score = max(0, min(100, score))
    level = "LOW" if score < 25 else "MEDIUM" if score < 50 else "HIGH" if score < 75 else "CRITICAL"
    risk = [{"text": f"🎯 Risk score: {score}/100 — {level}" + (" (" + ", ".join(reasons) + ")" if reasons else " (no major exposure found)"),
             "link": None, "type": "RISK", "badge": "🔴" if score >= 50 else None,
             "tools": ["Risk score"]}]
    for f in dict.fromkeys(fixes):
        risk.append({"text": "🛠️ Fix: " + f, "link": None, "type": "RISK", "tools": ["Risk score"]})
    if not fixes:
        risk.append({"text": "🛠️ Fix: keep unique passwords + 2FA; re-scan monthly (Watch via Cases compare).",
                     "link": None, "type": "RISK", "tools": ["Risk score"]})
    groups["Risk"] = risk
    return score

# ---------- Intelligence graph ----------
def graph_data(groups, clues, discovered_at=""):
    nodes, edges, seen = [], [], set()
    def node(nid, label, ntype, badge="", link="", evidence=""):
        if nid in seen:
            return
        seen.add(nid)
        nodes.append({"id": nid, "label": label[:80], "type": ntype, "badge": badge or "",
                      "link": link or "", "evidence": evidence[:400],
                      "discovered_at": discovered_at})
    for kind, target in clues:
        node(f"clue:{kind}:{target}", f"{kind}: {target}", "clue", "🧩")
    for gname in ("Accounts", "Emails", "Websites", "Breaches", "Profiles", "Clues", "Info", "Links"):
        for it in (groups.get(gname) or [])[:200]:
            nid = f"{gname}:{_host(it.get('link')) or it.get('text','')[:60]}"
            ev = (f"Group {gname}. Found by {it.get('foundby') or ', '.join(it.get('tools') or [])}. "
                  f"Confidence: {it.get('confidence') or it.get('badge') or 'unknown'}.")
            node(nid, it.get("text", ""), gname.lower(), it.get("badge") or "", it.get("link") or "", ev)
            for c in it.get("clues") or []:
                # clue label like "Username alexsmith" / "Deep"
                m = re.match(r"(\w+) (.+)", c)
                if m:
                    cid = f"clue:{m.group(1).lower()}:{m.group(2)}"
                    if cid in seen:
                        edges.append({"from": cid, "to": nid,
                                      "confidence": it.get("confidence") or it.get("badge") or ""})
            if not it.get("clues") and clues:
                edges.append({"from": f"clue:{clues[0][0]}:{clues[0][1]}", "to": nid,
                              "confidence": it.get("confidence") or ""})
    return {"nodes": nodes[:400], "edges": edges[:800]}

# ---------- Local AI assistant (evidence only) ----------
def evidence_lines(groups, clues, notes, limit=70):
    lines = []
    for kind, target in clues:
        lines.append(f"Clue typed: {kind} = {target}")
    for gname in ("Risk", "Smart", "Person", "Accounts", "Profiles", "Breaches",
                  "Emails", "Websites", "Clues", "Info", "Links", "Other"):
        for it in groups.get(gname) or []:
            if len(lines) >= limit:
                break
            lines.append(f"[{gname}] {it.get('badge') or ''} {it.get('text','')} "
                         f"(found by {it.get('foundby') or ', '.join(it.get('tools') or [])}; "
                         f"confidence {it.get('confidence') or 'unknown'})")
    for n in notes or []:
        lines.append(f"[Warning] {n}")
    return lines

def ai_answer(groups, clues, notes, question, model="qwen3.5:4b"):
    lines = evidence_lines(groups, clues, notes)
    numbered = "\n".join(f"F{i+1}: {l}" for i, l in enumerate(lines))
    prompt = (
        "You are OMNISCOPE AI assistant. Answer ONLY from the evidence below. "
        "Cite evidence like [F3] for every claim. If evidence does not contain the answer, "
        "say exactly: Unknown — not in this case evidence. Never invent connections. "
        "Never turn a weak/assumption match into a confirmed identity. "
        "Same username is not proof of same person. Be short and clear.\n\n"
        f"EVIDENCE:\n{numbered}\n\nQUESTION: {question}\nANSWER:")
    try:
        body = json.dumps({"model": model, "prompt": prompt, "stream": False,
                           "options": {"temperature": 0.1, "num_ctx": 8192, "num_predict": 450}}).encode()
        req = urllib.request.Request("http://127.0.0.1:11434/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        ans = str(d.get("response") or "").strip()
        if ans:
            return {"answer": ans, "model": model, "evidence_count": len(lines),
                    "evidence": lines}
    except Exception as e:
        pass
    # deterministic fallback: never invent
    q = question.lower()
    sensitive = ("address", "phone", "password", "home", "location", "where does", "real name")
    if any(w in q for w in sensitive) and not any(w in " ".join(lines).lower() for w in sensitive):
        ans = "Unknown — not in this case evidence."
    elif "verif" in q:
        sel = [f"[F{i+1}] {l}" for i, l in enumerate(lines) if "verified" in l.lower()]
        ans = "Independently verified findings:\n" + ("\n".join(sel[:20]) if sel else
              "Unknown — not in this case evidence.")
    elif "conflict" in q:
        sel = [f"[F{i+1}] {l}" for i, l in enumerate(lines) if "conflict" in l.lower() or "contradict" in l.lower()]
        ans = ("Conflicting results:\n" + "\n".join(sel[:20])) if sel else \
              "No conflicts recorded in this case evidence."
    elif "manual" in q or "assumption" in q:
        sel = [f"[F{i+1}] {l}" for i, l in enumerate(lines) if "assumption" in l.lower()]
        ans = ("Needs manual verification:\n" + "\n".join(sel[:20])) if sel else \
              "Unknown — not in this case evidence."
    else:
        ans = ("Summary from evidence (AI model offline, deterministic summary):\n" +
               "\n".join(f"[F{i+1}] {l}" for i, l in enumerate(lines[:25])))
    return {"answer": ans, "model": "offline-fallback (Ollama unreachable)",
            "evidence_count": len(lines), "evidence": lines}

# ---------- Privacy center ----------
def secure_delete(path):
    try:
        if os.path.isfile(path):
            size = os.path.getsize(path)
            with open(path, "r+b") as f:
                f.write(secrets.token_bytes(max(1, size)))
                f.flush(); os.fsync(f.fileno())
            os.remove(path)
            return True
    except Exception:
        pass
    return False

def cleanup_photos(keep_clean=False):
    folder = os.path.join(BASE, "easy-results", "photo")
    removed = 0
    if os.path.isdir(folder):
        for name in os.listdir(folder):
            if keep_clean and name.startswith("clean-"):
                continue
            if secure_delete(os.path.join(folder, name)):
                removed += 1
    return removed

def _key(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, dklen=32)

def encrypt_blob(password, plaintext_bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    ct = AESGCM(_key(password, salt)).encrypt(nonce, plaintext_bytes, b"OMNISCOPE-CASE-v13")
    return base64.b64encode(salt + nonce + ct).decode()

def decrypt_blob(password, blob_b64):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    raw = base64.b64decode(blob_b64)
    salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
    return AESGCM(_key(password, salt)).decrypt(nonce, ct, b"OMNISCOPE-CASE-v13")
