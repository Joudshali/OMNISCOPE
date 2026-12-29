#!/usr/bin/env python3
"""OMNISCOPE v1 setup.

Downloads every third-party engine from its official home (pinned in
engines.lock.json) and builds the local virtual environments the app
expects. Nothing third-party is bundled in this repository.

Usage:
    python setup.py            # full setup (Windows, Python 3.10/3.11)
    python setup.py --dry-run  # print the plan, download nothing
    python setup.py --only binaries|data|tools|core|harvester

Idempotent: existing venvs/engines are kept, missing pieces are rebuilt,
your cases database and settings are never touched.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, tarfile, time, urllib.request, zipfile

BASE = os.path.dirname(os.path.abspath(__file__))
LOCK = json.load(open(os.path.join(BASE, "engines.lock.json"), encoding="utf-8"))
LOG = os.path.join(BASE, "setup.log")
DRY = False

def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + str(msg)
    print(line, flush=True)
    if not DRY:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")

def run(args, **kw):
    log("+ " + " ".join(str(a) for a in args))
    if DRY:
        return
    subprocess.run(args, check=True, cwd=BASE, **kw)

def venv_python(venv):
    sub = "Scripts" if os.name == "nt" else "bin"
    exe = "python.exe" if os.name == "nt" else "python"
    return os.path.join(BASE, venv, sub, exe)

def make_venv(venv, packages):
    py = venv_python(venv)
    if not os.path.exists(py):
        run([sys.executable, "-m", "venv", os.path.join(BASE, venv)])
    run([py, "-m", "pip", "install", "--upgrade", "pip"])
    if packages:
        run([py, "-m", "pip", "install"] + packages)

def download(url, dest, sha256=None):
    log("download " + url)
    if DRY:
        return dest
    req = urllib.request.Request(url, headers={"User-Agent": "OMNISCOPE-setup/1.0"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            f.write(chunk)
    got = h.hexdigest()
    log("sha256 " + os.path.basename(dest) + " = " + got)
    if sha256 and got != sha256:
        os.remove(dest)
        raise SystemExit("CHECKSUM MISMATCH for " + url + "\n expected " + sha256 + "\n got      " + got)
    return dest

def dl(name):
    for d in LOCK["downloads"]:
        if d["name"] == name:
            return d
    raise KeyError(name)

def setup_core():
    """SpiderFoot backend source + core venv (.venv310)."""
    if not os.path.exists(os.path.join(BASE, "sf.py")):
        d = dl("SpiderFoot")
        tmp = os.path.join(BASE, "_spiderfoot.tar.gz")
        download(d["url"], tmp, d.get("sha256"))
        if not DRY:
            with tarfile.open(tmp) as tf:
                tf.extractall(os.path.join(BASE, "_sf_extract"))
            inner = os.path.join(BASE, "_sf_extract", os.listdir(os.path.join(BASE, "_sf_extract"))[0])
            rename = {"LICENSE": "LICENSE.spiderfoot", "README.md": "README.spiderfoot.md"}
            for item in os.listdir(inner):
                dest = os.path.join(BASE, rename.get(item, item))
                if os.path.exists(dest):
                    continue  # never overwrite OMNISCOPE's own files
                shutil.move(os.path.join(inner, item), dest)
            shutil.rmtree(os.path.join(BASE, "_sf_extract"), ignore_errors=True)
            os.remove(tmp)
            # SpiderFoot's own LICENSE/VERSION/requirements now sit beside the
            # app; keep them (they belong to SpiderFoot, GPL-2.0 at v4.0).
            req = os.path.join(BASE, "requirements.txt")
            if os.path.exists(req):
                txt = open(req, encoding="utf-8").read()
                txt = txt.replace("pyyaml>=5.4.1,<6", "pyyaml>=6,<7")
                txt = txt.replace("python-docx>=0.8.11,<0.9", "python-docx>=1.1,<2")
                open(req, "w", encoding="utf-8").write(txt)
    make_venv(".venv310", LOCK["core_venv"]["packages"])
    req = os.path.join(BASE, "requirements.txt")
    if DRY or os.path.exists(req):
        run([venv_python(".venv310"), "-m", "pip", "install", "-r", req])

def setup_tools():
    make_venv(".venv-tools", LOCK["pip_tools_venv"]["packages"])

def setup_harvester():
    dest = os.path.join(BASE, "theHarvester")
    if not os.path.exists(os.path.join(dest, "theHarvester.py")):
        if not shutil.which("git"):
            raise SystemExit("git is required to fetch theHarvester 4.6.0 (not on PyPI). Install Git for Windows, then re-run setup.")
        run(["git", "clone", "--depth", "1", "--branch", "4.6.0",
             "https://github.com/laramies/theHarvester", dest])
    make_venv(".venv-harvester", [])
    run([venv_python(".venv-harvester"), "-m", "pip", "install",
         "git+https://github.com/laramies/theHarvester@4.6.0"])

def setup_binaries():
    if os.name != "nt":
        log("binaries step is Windows-only (subfinder.exe / exiftool.exe); skipping")
        return
    if not os.path.exists(os.path.join(BASE, "subfinder.exe")):
        d = dl("Subfinder")
        tmp = os.path.join(BASE, "_subfinder.zip")
        download(d["url"], tmp, d.get("sha256"))
        if not DRY:
            with zipfile.ZipFile(tmp) as z:
                z.extract("subfinder.exe", BASE)
            os.remove(tmp)
    if not os.path.exists(os.path.join(BASE, "exiftool", "exiftool.exe")):
        d = dl("ExifTool")
        tmp = os.path.join(BASE, "_exiftool.zip")
        download(d["url"], tmp, d.get("sha256"))
        if not DRY:
            out = os.path.join(BASE, "exiftool")
            os.makedirs(out, exist_ok=True)
            with zipfile.ZipFile(tmp) as z:
                z.extractall(out)
            for root, _dirs, files in os.walk(out):
                for fn in files:
                    if fn.lower().startswith("exiftool") and fn.lower().endswith(".exe"):
                        shutil.copy(os.path.join(root, fn), os.path.join(out, "exiftool.exe"))
            os.remove(tmp)

def setup_data():
    dest = os.path.join(BASE, "wmn-data.json")
    if not os.path.exists(dest):
        d = dl("WhatsMyName data")
        download(d["url"], dest, d.get("sha256"))
    for folder in ("easy-results", "appdata"):
        if not DRY:
            os.makedirs(os.path.join(BASE, folder), exist_ok=True)

def self_test():
    checks = ["easy_app.py", "omniscope_app.py", "translations/en.json", "omniscope.png"]
    if not DRY:
        checks += ["sf.py", "subfinder.exe", os.path.join("exiftool", "exiftool.exe"),
                   "wmn-data.json", venv_python(".venv310"), venv_python(".venv-tools")]
    missing = [c for c in checks if not os.path.exists(os.path.join(BASE, c))]
    if missing:
        log("SELF-TEST MISSING: " + ", ".join(missing))
        return False
    log("self-test OK (" + str(len(checks)) + " paths present)")
    return True

def main():
    global DRY
    ap = argparse.ArgumentParser(description="OMNISCOPE v1 setup")
    ap.add_argument("--dry-run", action="store_true", help="print plan, download nothing")
    ap.add_argument("--only", choices=["core", "tools", "harvester", "binaries", "data"])
    args = ap.parse_args()
    DRY = args.dry_run
    v = sys.version_info
    log("OMNISCOPE setup, Python %d.%d.%d on %s%s" % (v.major, v.minor, v.micro, sys.platform, " (dry run)" if DRY else ""))
    if (v.major, v.minor) not in ((3, 10), (3, 11)):
        log("WARNING: Python 3.10 or 3.11 recommended. SpiderFoot 4.0-era dependencies may not build on %d.%d." % (v.major, v.minor))
    if os.name != "nt":
        log("WARNING: OMNISCOPE v1 is tested on Windows only; engine paths assume Windows .exe/Scripts layout.")
    steps = [("core", setup_core), ("tools", setup_tools), ("harvester", setup_harvester),
             ("binaries", setup_binaries), ("data", setup_data)]
    for name, fn in steps:
        if args.only and args.only != name:
            continue
        log("== step: " + name)
        fn()
    ok = self_test()
    log("setup " + ("plan printed (dry run)" if DRY else "finished" if ok else "finished WITH MISSING PIECES - see setup.log"))
    if not DRY and ok:
        log("Launch: OMNISCOPE-App.bat  (UI http://127.0.0.1:5074, backend http://127.0.0.1:5051)")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
