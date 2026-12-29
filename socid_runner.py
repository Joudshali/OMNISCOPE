"""Socid profile reader runner (tools venv): stdin JSON list of public
profile URLs -> stdout JSON [{url, fields}]. Public pages only, no cookies."""
import json, re, sys
from concurrent.futures import ThreadPoolExecutor
import requests
import socid_extractor

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) OMNISCOPE/13"}

def fetch(url):
    # mutate to API endpoint when scheme knows one (e.g. GitHub API)
    candidates = [(url, {})]
    try:
        for murl, headers in socid_extractor.mutate_url(url) or []:
            if murl and murl != url:
                candidates.insert(0, (murl, headers or {}))
    except Exception:
        pass
    for u, extra in candidates[:3]:
        try:
            r = requests.get(u, headers={**UA, **extra}, timeout=10)
            if r.status_code == 200 and r.text:
                fields = socid_extractor.extract(r.text) or {}
                if fields:
                    return fields
        except Exception:
            continue
    return {}

def clean(fields):
    out = {}
    for k, v in (fields or {}).items():
        if k.startswith("_"):
            out["extractor"] = str(v)[:80]
            continue
        if isinstance(v, (list, tuple)):
            out[k] = [str(x)[:300] for x in v][:10]
        elif isinstance(v, dict):
            out[k] = {str(a): str(b)[:200] for a, b in list(v.items())[:10]}
        elif v is not None and str(v).strip():
            out[k] = str(v)[:500]
    return out

def main():
    urls = json.loads(sys.stdin.read() or "[]")
    todo = [str(u) for u in urls if re.match(r"https?://", str(u))]
    def one(url):
        try:
            return {"url": url, "fields": clean(fetch(url))}
        except Exception:
            return {"url": url, "fields": {}}
    with ThreadPoolExecutor(max_workers=8) as ex:
        rows = list(ex.map(one, todo))
    print(json.dumps(rows))

if __name__ == "__main__":
    main()
