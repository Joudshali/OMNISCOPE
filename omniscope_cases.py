"""OMNISCOPE v14 Case Manager: local SQLite cases, scan history,
comparison, Markdown + PDF report export. Free, localhost-only.
Never stores passwords, tokens, or photo originals (callers must not
pass password/photo scans here; save_scan also refuses them)."""
import io, json, os, re, sqlite3, threading, time

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "omniscope.db")
_LOCK = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cases_name ON cases(name COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  duration_s REAL NOT NULL DEFAULT 0,
  clues_json TEXT NOT NULL DEFAULT '[]',
  deep INTEGER NOT NULL DEFAULT 0,
  engines_json TEXT NOT NULL DEFAULT '[]',
  notes_json TEXT NOT NULL DEFAULT '[]',
  groups_json TEXT NOT NULL DEFAULT '{}',
  counts_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'FINISHED',
  quality_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_scans_case ON scans(case_id, id);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  group_name TEXT NOT NULL,
  item_key TEXT NOT NULL,
  text TEXT NOT NULL,
  link TEXT,
  badge TEXT,
  tools_json TEXT NOT NULL DEFAULT '[]',
  clues_json TEXT NOT NULL DEFAULT '[]',
  foundby TEXT,
  type TEXT,
  UNIQUE(scan_id, group_name, item_key)
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, group_name);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS encrypted_cases(
  case_id INTEGER PRIMARY KEY REFERENCES cases(id) ON DELETE CASCADE,
  blob TEXT NOT NULL,
  encrypted_at TEXT NOT NULL
);
"""

def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")

def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def init_db():
    with _LOCK, db() as c:
        c.executescript(SCHEMA)
        cols=[r[1] for r in c.execute("PRAGMA table_info(scans)")]
        if "quality_json" not in cols:
            c.execute("ALTER TABLE scans ADD COLUMN quality_json TEXT NOT NULL DEFAULT '{}'")

def valid_name(name):
    name = re.sub(r"\s+", " ", str(name or "")).strip()
    if not (1 <= len(name) <= 120):
        return None
    if any(ord(ch) < 32 for ch in name):
        return None
    return name

def create_case(name):
    name = valid_name(name)
    if not name:
        raise ValueError("Case name: 1-120 characters.")
    init_db()
    with _LOCK, db() as c:
        row = c.execute("SELECT id FROM cases WHERE name=? COLLATE NOCASE", (name,)).fetchone()
        if row:
            return row["id"], False
        cur = c.execute("INSERT INTO cases(name,created_at,updated_at) VALUES(?,?,?)",
                        (name, _now(), _now()))
        return cur.lastrowid, True

def list_cases(search="", sort="newest"):
    init_db()
    order = {"newest": "c.updated_at DESC, c.id DESC",
             "oldest": "c.created_at ASC, c.id ASC",
             "name": "c.name COLLATE NOCASE ASC"}.get(sort, "c.updated_at DESC, c.id DESC")
    q = "%" + str(search or "").strip() + "%"
    with db() as c:
        rows = c.execute(f"""
            SELECT c.id, c.name, c.created_at, c.updated_at,
              (SELECT COUNT(*) FROM scans s WHERE s.case_id=c.id) AS scan_count,
              (SELECT COUNT(*) FROM findings f JOIN scans s ON f.scan_id=s.id
                 WHERE s.case_id=c.id) AS findings,
              (SELECT COUNT(*) FROM findings f JOIN scans s ON f.scan_id=s.id
                 WHERE s.case_id=c.id AND f.group_name='Accounts') AS accounts,
              (SELECT COUNT(*) FROM findings f JOIN scans s ON f.scan_id=s.id
                 WHERE s.case_id=c.id AND f.group_name='Websites') AS websites,
              (SELECT s.clues_json FROM scans s WHERE s.case_id=c.id
                 ORDER BY s.id DESC LIMIT 1) AS last_clues,
              (SELECT s.quality_json FROM scans s WHERE s.case_id=c.id
                 ORDER BY s.id DESC LIMIT 1) AS last_quality
            FROM cases c WHERE c.name LIKE ? ORDER BY {order}""", (q,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["clues"] = len(json.loads(d.pop("last_clues") or "[]"))
        except Exception:
            d["clues"] = 0
        try:
            d["quality"] = json.loads(d.pop("last_quality") or "{}")
        except Exception:
            d["quality"] = {}
        out.append(d)
    return out

def get_case(case_id):
    init_db()
    with db() as c:
        case = c.execute("SELECT * FROM cases WHERE id=?", (int(case_id),)).fetchone()
        if not case:
            return None
        scans = c.execute("""SELECT id,case_id,started_at,finished_at,duration_s,
            clues_json,deep,engines_json,notes_json,counts_json,status,quality_json
            FROM scans WHERE case_id=? ORDER BY id DESC""", (int(case_id),)).fetchall()
    return {"case": dict(case), "scans": [_scan_meta(s) for s in scans]}

def _scan_meta(r):
    d = dict(r)
    for k in ("clues_json", "engines_json", "notes_json", "counts_json", "quality_json"):
        try:
            d[k[:-5]] = json.loads(d.pop(k) or "[]")
        except Exception:
            d[k[:-5]] = []
    return d

def list_scans():
    init_db()
    with db() as c:
        rows = c.execute("""SELECT s.id,s.case_id,c.name AS case_name,s.started_at,
            s.finished_at,s.duration_s,s.clues_json,s.deep,s.engines_json,
            s.notes_json,s.counts_json,s.status,s.quality_json
            FROM scans s JOIN cases c ON c.id=s.case_id ORDER BY s.id DESC""").fetchall()
    return [_scan_meta(r) for r in rows]

def get_scan(scan_id):
    init_db()
    with db() as c:
        r = c.execute("""SELECT s.*, c.name AS case_name FROM scans s
            JOIN cases c ON c.id=s.case_id WHERE s.id=?""", (int(scan_id),)).fetchone()
    if not r:
        return None
    d = _scan_meta(r)
    try:
        d["groups"] = json.loads(d.pop("groups_json") or "{}")
    except Exception:
        d["groups"] = {}
    return d

def rename_case(case_id, name):
    name = valid_name(name)
    if not name:
        raise ValueError("Case name: 1-120 characters.")
    init_db()
    with _LOCK, db() as c:
        clash = c.execute("SELECT id FROM cases WHERE name=? COLLATE NOCASE AND id<>?",
                          (name, int(case_id))).fetchone()
        if clash:
            raise ValueError("Another case already has that name.")
        cur = c.execute("UPDATE cases SET name=?, updated_at=? WHERE id=?",
                        (name, _now(), int(case_id)))
        return cur.rowcount > 0

def delete_case(case_id):
    init_db()
    with _LOCK, db() as c:
        cur = c.execute("DELETE FROM cases WHERE id=?", (int(case_id),))
        return cur.rowcount > 0

def _item_key(group, it, host_key_fn=None):
    if group in ("Accounts", "Websites"):
        if host_key_fn:
            k = host_key_fn(it)
            if k:
                return k
        link = (it.get("link") or "").lower()
        host = re.sub(r"^https?://(www\.)?", "", link).split("/")[0].split(":")[0]
        host = re.sub(r"^(api|auth|en|m|mobile|www)\.", "", host)
        if host:
            return {"x.com": "twitter.com"}.get(host, host)
    return re.sub(r"\s+", " ", str(it.get("text", "")).lower()).strip()

def save_scan(case_id, case_name, clues, deep, engines, notes, groups,
              started_at, duration_s, host_key_fn=None, quality=None):
    """clues: list of {kind,target}. Refuses password/photo scans."""
    kinds = [str(c.get("kind", "")) for c in clues or []]
    if any(k in ("password", "photo") for k in kinds):
        return None, None
    init_db()
    # Strip anything that must never be stored/exported.
    clean = {}
    for gname, items in (groups or {}).items():
        if gname == "Photo":
            continue
        clean[gname] = [dict(it) for it in (items or [])
                        if "/api/download" not in str(it.get("link") or "")]
    counts = {g: len(v) for g, v in clean.items()}
    counts["findings"] = sum(v for g, v in counts.items() if g != "Person")
    counts["clues"] = len(clues or [])
    with _LOCK, db() as c:
        if case_id:
            row = c.execute("SELECT id,name FROM cases WHERE id=?", (int(case_id),)).fetchone()
            if not row:
                case_id = None
            else:
                case_name = row["name"]
        if not case_id:
            name = valid_name(case_name) or (
                "Case " + time.strftime("%Y-%m-%d %H:%M") + " " +
                " + ".join(str(c.get("target", "")) for c in clues or [])[:60])
            row = c.execute("SELECT id FROM cases WHERE name=? COLLATE NOCASE", (name,)).fetchone()
            if row:
                case_id = row["id"]
            else:
                case_id = c.execute(
                    "INSERT INTO cases(name,created_at,updated_at) VALUES(?,?,?)",
                    (name, _now(), _now())).lastrowid
            case_name = name
        cur = c.execute("""INSERT INTO scans(case_id,started_at,finished_at,duration_s,
            clues_json,deep,engines_json,notes_json,groups_json,counts_json,status,quality_json)
            VALUES(?,?,?,?,?,?,?,?,?,?,'FINISHED',?)""",
            (case_id, started_at, _now(), round(float(duration_s or 0), 1),
             json.dumps(clues or []), 1 if deep else 0, json.dumps(engines or []),
             json.dumps(notes or []), json.dumps(clean), json.dumps(counts),
             json.dumps(quality or {})))
        scan_id = cur.lastrowid
        for gname, items in clean.items():
            if gname == "Person":
                continue
            for it in items:
                c.execute("""INSERT OR IGNORE INTO findings
                    (scan_id,group_name,item_key,text,link,badge,tools_json,clues_json,foundby,type)
                    VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (scan_id, gname, _item_key(gname, it, host_key_fn),
                     str(it.get("text", ""))[:500], it.get("link"), it.get("badge"),
                     json.dumps(it.get("tools") or []), json.dumps(it.get("clues") or []),
                     it.get("foundby"), it.get("type")))
        c.execute("UPDATE cases SET updated_at=? WHERE id=?", (_now(), case_id))
    return scan_id, case_id

_UNAVAILABLE = [
    ("holehe", ("holehe",)), ("maigret", ("maigret",)), ("sherlock", ("sherlock",)),
("crt", ("crt.sh",)), ("subfinder", ("subfinder",)),
    ("harvester", ("theharvester",)), ("ignorant", ("phone check", "ignorant")),
    ("breach", ("breach check",)), ("spiderfoot", ("one check", "omniscope finishing")),
    ("wayback", ("wayback",)), ("dnstwist", ("fake-domain",)),
]

def _unavailable_tools(notes):
    blob = " ".join(str(n).lower() for n in notes or [])
    bad_words = ("rate limit", "blocked", "took too long", "could not connect",
                 "problem", "did not start", "busy")
    out = set()
    for tool, keys in _UNAVAILABLE:
        for k in keys:
            i = blob.find(k)
            if i >= 0 and any(w in blob[max(0, i-40):i+160] for w in bad_words):
                out.add(tool)
    return out

def _findings_map(scan_id):
    with db() as c:
        rows = c.execute("SELECT * FROM findings WHERE scan_id=?", (int(scan_id),)).fetchall()
    out = {}
    for r in rows:
        d = dict(r)
        d["tools"] = json.loads(d.pop("tools_json") or "[]")
        d["clues"] = json.loads(d.pop("clues_json") or "[]")
        out[(d["group_name"], d["item_key"])] = d
    return out

def compare_scans(a_id, b_id):
    a, b = get_scan(a_id), get_scan(b_id)
    if not a or not b:
        return None
    fa, fb = _findings_map(a_id), _findings_map(b_id)
    un_a = _unavailable_tools(a.get("notes"))
    un_b = _unavailable_tools(b.get("notes"))
    def maybe_unavailable(item, unavailable):
        tools = {str(t).lower() for t in item.get("tools") or []}
        return bool(tools & unavailable) and tools.issubset(unavailable | {"omniscope", "deep scan", "website check", "breach check", "name search", "ip check"})
    new, removed, unchanged, changed, unavailable = [], [], [], [], []
    for k, item in fb.items():
        if k not in fa:
            (unavailable if maybe_unavailable(item, un_a) else new).append(
                dict(item, change="new (was unavailable in older scan)" if maybe_unavailable(item, un_a) else "new"))
    for k, item in fa.items():
        if k not in fb:
            if maybe_unavailable(item, un_b):
                unavailable.append(dict(item, change="missing in newer scan, but its tool was unavailable there — not proof it is gone"))
            else:
                removed.append(dict(item, change="removed"))
        else:
            other = fb[k]
            if (item.get("badge") or "") != (other.get("badge") or ""):
                changed.append(dict(other, change=f"confidence {item.get('badge') or '-'} -> {other.get('badge') or '-'}"))
            else:
                unchanged.append(dict(other, change="unchanged"))
    for lst in (new, removed, unchanged, changed, unavailable):
        lst.sort(key=lambda x: (x["group_name"], x["text"].lower()))
    return {"a": {k: a.get(k) for k in ("id", "case_id", "case_name", "started_at", "clues", "counts")},
            "b": {k: b.get(k) for k in ("id", "case_id", "case_name", "started_at", "clues", "counts")},
            "new": new, "removed": removed, "unchanged": unchanged,
            "confidence_changed": changed, "unavailable": unavailable,
            "unavailable_tools": {"older": sorted(un_a), "newer": sorted(un_b)}}

def get_settings():
    init_db()
    defaults = {"deep_default": "1", "maigret_all": "1", "photo_cleanup": "1", "ai_model": "qwen3.5:4b", "language": ""}
    with db() as c:
        for r in c.execute("SELECT key,value FROM settings"):
            defaults[r["key"]] = r["value"]
    return defaults

def set_settings(values):
    init_db()
    allowed = {"deep_default", "maigret_all", "photo_cleanup"}
    with _LOCK, db() as c:
        for k, v in (values or {}).items():
            if k in allowed:
                c.execute("INSERT INTO settings(key,value) VALUES(?,?) "
                          "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                          (k, "1" if str(v) in ("1", "true", "True") else "0"))
            if "language" in (values or {}):
                lv = re.sub(r"[^A-Za-z-]", "", str(values["language"]))[:10]
                c.execute("INSERT INTO settings(key,value) VALUES('language',?) "
                          "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (lv,))
            if "ai_model" in (values or {}):
                mv = re.sub(r"[^A-Za-z0-9_.:-]", "", str(values["ai_model"]))[:60] or "qwen3.5:4b"
                c.execute("INSERT INTO settings(key,value) VALUES('ai_model',?) "
                          "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (mv,))
    return get_settings()

def slug(text):
    s = re.sub(r"[^A-Za-z0-9]+", "-", str(text or "omniscope")).strip("-").lower()
    return (s or "omniscope")[:60]

_BADGE_WORDS = {"🟢🟢": "EXTRA SURE (2+ clues)", "🟢": "PROBABLY REAL (2+ tools)",
                "🟡": "MAYBE (1 tool)", "🧩": "DEEP CLUE", "🔴": "WARNING"}

def export_markdown(scan):
    lines = [f"# OMNISCOPE Report — {scan.get('case_name','Case')}", "",
             f"**Tagline:** See everything. Simple.  ",
             f"**Scan:** #{scan['id']} · **Started:** {scan.get('started_at')} · "
             f"**Duration:** {scan.get('duration_s')}s · **Deep Scan:** {'on' if scan.get('deep') else 'off'}",
             "", "## Executive summary", ""]
    counts = scan.get("counts") or {}
    lines.append(f"- Clues typed: {counts.get('clues', len(scan.get('clues') or []))}")
    lines.append(f"- Findings: {counts.get('findings', 0)} "
                 f"(Accounts {counts.get('Accounts',0)}, Websites {counts.get('Websites',0)}, "
                 f"Emails {counts.get('Emails',0)}, Breaches {counts.get('Breaches',0)})")
    q = scan.get("quality") or {}
    if q:
        lines += ["", "## Investigation Quality Score", "",
                  f"**{q.get('score','?')}/100 — {q.get('label','')}** "
                  f"(algorithm {q.get('algorithm_version','quality-v1')})",
                  "", "This score rates evidence quality, not identity, guilt or account ownership.", ""]
        for cat, det in (q.get("breakdown") or {}).items():
            if isinstance(det, dict):
                lines.append(f"- {cat}: {det.get('points','?')}/{det.get('max','?')} — {det.get('explanation','')}")
        for title, key in (("Strengths","strengths"),("Weaknesses","weaknesses"),("Recommended next steps","next_steps")):
            if q.get(key):
                lines += ["", f"### {title}", ""] + [f"- {x}" for x in q[key]]
    lines += ["", "## Clues", "", "| Type | Value |", "|---|---|"]
    for c in scan.get("clues") or []:
        lines.append(f"| {c.get('kind','')} | {str(c.get('target','')).replace('|','/')} |")
    lines += ["", "## Engines used", ""]
    lines += [f"- {e}" for e in scan.get("engines") or []] or ["- (none recorded)"]
    lines += ["", "## Confidence", "",
              "- 🟢🟢 EXTRA SURE — found from 2+ clues",
              "- 🟢 PROBABLY REAL — 2+ tools agree",
              "- 🟡 MAYBE — 1 tool only; same username is not proof of same person"]
    for gname, items in (scan.get("groups") or {}).items():
        if gname == "Person" or not items:
            continue
        lines += ["", f"## {gname} ({len(items)})", "",
                  "| Finding | Confidence | Found by | Link |", "|---|---|---|---|"]
        for it in items:
            badge = _BADGE_WORDS.get(it.get("badge") or "", it.get("badge") or "-")
            text = str(it.get("text", "")).replace("|", "/").replace("\n", " ")
            link = str(it.get("link") or "").replace("|", "%7C")
            lines.append(f"| {text} | {badge} | {str(it.get('foundby') or '').replace('|','/')} | {link} |")
    lines += ["", "## Warnings, timeouts, rate limits", ""]
    lines += [f"- {n}" for n in scan.get("notes") or []] or ["- None recorded."]
    lines += ["", "## Limitations", "",
              "- Public information only. A missing result is not proof something does not exist.",
              "- Rate-limited or timed-out tools can hide real findings (see warnings).",
              "- Same username/email prefix is not proof of the same person.",
              "- IP location is approximate (city/company), never an exact home.",
              "- Passwords, tokens and photo originals are never stored in OMNISCOPE cases or exports.",
              "", f"*Generated by OMNISCOPE v1 · {_now()} · localhost only*"]
    return "\n".join(lines) + "\n"

def _pdf_escape(s):
    s = str(s).encode("latin-1", "replace").decode("latin-1")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

def export_pdf(scan):
    """Minimal professional PDF, stdlib only. Logo embedded as JPEG via PIL if present."""
    md = export_markdown(scan)
    raw_lines = []
    for line in md.splitlines():
        line = re.sub(r"^#+\s*", "", line).replace("**", "").replace("`", "")
        if line.startswith("|---"):
            continue
        if line.startswith("|"):
            line = "  ".join(p.strip() for p in line.strip("|").split("|") if p.strip())
        # wrap
        while len(line) > 105:
            cut = line.rfind(" ", 0, 105)
            if cut < 40:
                cut = 105
            raw_lines.append(line[:cut]); line = "  " + line[cut:].lstrip()
        raw_lines.append(line)
    per_page = 46
    pages = [raw_lines[i:i+per_page] for i in range(0, max(1, len(raw_lines)), per_page)] or [[]]
    logo_jpeg = None
    try:
        from PIL import Image
        p = os.path.join(BASE, "omniscope.png")
        if os.path.exists(p):
            im = Image.open(p).convert("RGB").resize((180, 180))
            buf = io.BytesIO(); im.save(buf, "JPEG", quality=88)
            logo_jpeg = buf.getvalue()
    except Exception:
        logo_jpeg = None
    objects = []  # bytes per object, 1-indexed by position
    def add(body):
        objects.append(body if isinstance(body, bytes) else body.encode("latin-1", "replace"))
        return len(objects)
    # Placeholder order: 1 catalog, 2 pages, 3 font, 4 bold font, 5 logo (optional)
    add(""); add("")
    font = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    bold = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    logo_id = None
    if logo_jpeg:
        logo_id = add(b"<< /Type /XObject /Subtype /Image /Width 180 /Height 180 "
                      b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length " +
                      str(len(logo_jpeg)).encode() + b" >>\nstream\n" + logo_jpeg + b"\nendstream")
    page_ids = []
    for pi, lines in enumerate(pages):
        content = []
        content.append("0.05 0.07 0.09 rg 0 0 595 842 re f")  # dark bg
        content.append("0.18 0.63 0.27 rg 0 800 595 42 re f")  # green header band
        y = 782
        if pi == 0 and logo_id:
            content.append("q 54 0 0 54 36 730 cm /Logo Do Q")
            content.append(f"BT /F2 26 Tf 1 1 1 rg 104 758 Td (OMNISCOPE) Tj ET")
            content.append(f"BT /F1 12 Tf 0.75 0.85 0.75 rg 104 738 Td (See everything. Simple.) Tj ET")
            y = 712
        else:
            content.append(f"BT /F2 13 Tf 1 1 1 rg 36 758 Td (OMNISCOPE report - page {pi+1}) Tj ET")
            y = 730
        for line in lines:
            if y < 44:
                break
            is_head = line in ("Executive summary", "Clues", "Engines used", "Confidence",
                               "Warnings, timeouts, rate limits", "Limitations") or \
                      re.match(r"^(Accounts|Emails|Websites|Breaches|Info|Other|Clues|Links) \(\d+\)$", line)
            f, size = ("F2", 13) if is_head else ("F1", 9.5)
            color = "0.35 0.9 0.45" if is_head else "0.92 0.95 0.92"
            content.append(f"BT /{f} {size} Tf {color} rg 36 {y:.0f} Td ({_pdf_escape(line)}) Tj ET")
            y -= 15 if is_head else 12.5
        stream = "\n".join(content).encode("latin-1", "replace")
        cid = add(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
        resources = f"<< /Font << /F1 {font} 0 R /F2 {bold} 0 R >>"
        if logo_id:
            resources += f" /XObject << /Logo {logo_id} 0 R >>"
        resources += " >>"
        pid = add(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                  f"/Resources {resources} /Contents {cid} 0 R >>")
        page_ids.append(pid)
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    kids = " ".join(f"{p} 0 R" for p in page_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode()
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(out.tell())
        out.write(f"{i} 0 obj\n".encode()); out.write(body); out.write(b"\nendobj\n")
    xref = out.tell()
    out.write(f"xref\n0 {len(objects)+1}\n".encode())
    out.write(b"0000000000 65535 f \n")
    for off in offsets:
        out.write(f"{off:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return out.getvalue()

# ---------- v13 Privacy: optional encrypted cases ----------
def is_encrypted(case_id):
    init_db()
    with db() as c:
        return c.execute("SELECT 1 FROM encrypted_cases WHERE case_id=?",
                         (int(case_id),)).fetchone() is not None

def encrypt_case(case_id, password):
    """Encrypt all scans/findings of a case with user password, then
    permanently remove plaintext. Forgotten password = case lost."""
    if not password or len(str(password)) < 4:
        raise ValueError("Encryption password: at least 4 characters. Forgotten password = case lost forever.")
    if is_encrypted(case_id):
        raise ValueError("Case already encrypted.")
    case = get_case(case_id)
    if not case:
        return False
    scans = [get_scan(s["id"]) for s in case["scans"]]
    payload = json.dumps({"case": case["case"], "scans": scans}).encode()
    import omniscope_v13 as v13
    blob = v13.encrypt_blob(str(password), payload)
    init_db()
    with _LOCK, db() as c:
        c.execute("INSERT INTO encrypted_cases(case_id,blob,encrypted_at) VALUES(?,?,?)",
                  (int(case_id), blob, _now()))
        c.execute("DELETE FROM scans WHERE case_id=?", (int(case_id),))
        c.execute("UPDATE cases SET updated_at=? WHERE id=?", (_now(), int(case_id)))
    # scrub WAL plaintext remnants
    try:
        with db() as c:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            c.execute("VACUUM")
    except Exception:
        pass
    return True

def decrypt_case(case_id, password):
    """Decrypt and restore scans/findings. Wrong password = error, nothing changed."""
    init_db()
    with db() as c:
        row = c.execute("SELECT blob FROM encrypted_cases WHERE case_id=?",
                        (int(case_id),)).fetchone()
    if not row:
        raise ValueError("Case is not encrypted.")
    import omniscope_v13 as v13
    try:
        payload = json.loads(v13.decrypt_blob(str(password or ""), row["blob"]).decode())
    except Exception:
        raise ValueError("Wrong password. Case stays encrypted.")
    restored = 0
    for s in payload.get("scans") or []:
        sid, _cid = save_scan(int(case_id), None, s.get("clues") or [], bool(s.get("deep")),
                              s.get("engines") or [], s.get("notes") or [], s.get("groups") or {},
                              s.get("started_at") or _now(), s.get("duration_s") or 0)
        if sid:
            restored += 1
    with _LOCK, db() as c:
        c.execute("DELETE FROM encrypted_cases WHERE case_id=?", (int(case_id),))
    return restored
