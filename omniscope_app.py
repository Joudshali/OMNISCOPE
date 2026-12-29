import json, os, subprocess, time, traceback, urllib.request
BASE = os.path.dirname(os.path.abspath(__file__))
EASY = os.environ.get("OMNISCOPE_UI", "http://127.0.0.1:5074")
ADVANCED = os.environ.get("OMNISCOPE_BACKEND", "http://127.0.0.1:5051")
ICON = os.path.join(BASE, "omniscope.ico")
LOG = os.path.join(BASE, "launcher.log")
def log(msg):
    try:
        with open(LOG, "a", encoding="utf-8") as f: f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + str(msg) + "\n")
    except Exception: pass
def up(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as r: return r.status == 200
    except Exception: return False
def easy_current():
    try:
        with urllib.request.urlopen(EASY + "/api/health", timeout=2) as r:
            d = json.loads(r.read().decode()); return d.get("easy") == "omniscope-v1" and d.get("build") == "generic1"
    except Exception: return False
def launch(args, env_extra=None):
    env = dict(os.environ); env.update(env_extra or {})
    log("launch " + " ".join(args))
    subprocess.Popen(args, cwd=BASE, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
def ensure_servers():
    pythonw = os.path.join(BASE, ".venv310", "Scripts", "pythonw.exe")
    if not os.path.exists(pythonw): raise FileNotFoundError(pythonw)
    if not up(ADVANCED):
        launch([pythonw, os.path.join(BASE, "sf.py"), "-l", ADVANCED.replace("http://", "")])
    if not easy_current():
        if up(EASY): log("stale server on " + EASY + ", not killing unknown process")
        else: launch([pythonw, os.path.join(BASE, "easy_app.py")], {"EASY_PORT": EASY.rsplit(":", 1)[-1]})
    for _ in range(90):
        if easy_current(): log("servers ready " + EASY); return
        time.sleep(0.5)
    raise RuntimeError("OMNISCOPE server did not start at " + EASY)
if __name__ == "__main__":
    try:
        log("start launcher")
        ensure_servers()
        import webview
        webview.create_window("OMNISCOPE", EASY, width=1280, height=880, min_size=(900, 650))
        webview.start(icon=ICON if os.path.exists(ICON) else None)
        log("window closed")
    except Exception:
        log(traceback.format_exc())
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, "OMNISCOPE could not start. Error saved in " + LOG + "", "OMNISCOPE", 0x10)
        except Exception: pass
