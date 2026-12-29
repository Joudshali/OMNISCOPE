"""Easy SpiderFoot MERGED best-only: Username=Maigret+Sherlock consensus, Email=Holehe+breaches, Website=SpiderFoot+crt.sh/Subfinder+theHarvester, Phone=Ignorant, IP=geo/ASN/RDAP. Separate file; main SpiderFoot files untouched.
Talks to SpiderFoot local web API on 127.0.0.1:5051:
  POST /startscan (explicit passive modulelist, Accept: application/json)
  GET  /scanstatus?id=...   GET /scaneventresults?id=...   GET /ping
Passive preset = modules in 'passive' group only; no API-key modules are
added by us (SpiderFoot skips modules needing keys it doesn't have).
"""
import ast, base64, glob, hashlib, html, json, os, re, shutil, socket, subprocess, threading, time, urllib.parse, urllib.request, uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
try:
    import omniscope_cases as cases_mod
    cases_mod.init_db()
except Exception:
    cases_mod = None
try:
    import omniscope_v13 as v13
except Exception:
    v13 = None
try:
    import omniscope_v14 as v14
except Exception:
    v14 = None
VERSION = "omniscope-v1"
BUILD = "generic1"
LIVE_PARENT = {}
def engine_event(job_id, engine, status, count=None, error=None):
    parent = LIVE_PARENT.get(job_id, job_id)
    with JOBS_LOCK:
        job = JOBS.get(parent)
        if not job: return
        engines = job.setdefault("engines", [])
        now = time.strftime("%H:%M:%S")
        for e in engines:
            if e["name"] == engine:
                e["status"] = status
                if status == "running" and not e.get("started"): e["started"] = now
                if status in ("completed","failed","timed_out","cancelled"): e["finished"] = now
                if count is not None: e["findings"] = int(count)
                if error: e["error"] = str(error)[:160]
                return
        engines.append({"name":engine,"status":status,"started":now if status=="running" else None,
                        "finished":now if status in ("completed","failed","timed_out","cancelled") else None,
                        "findings":int(count or 0),"error":str(error)[:160] if error else None})
SF = os.environ.get("OMNISCOPE_BACKEND", "http://127.0.0.1:5051")
TOOLS = os.path.join(BASE, ".venv-tools", "Scripts")
JOBS = {}
JOBS_LOCK = threading.Lock()

# Explicit passive, no-API-key modules per target type (verified against
# installed modules' watchedEvents/useCases/flags, 28 Dec 2026).
# usecase=passive alone selects nothing in this build (group names are
# capitalised), so modulelist must be supplied.
MODULES = {
    "username": ["sfp_accounts", "sfp_github", "sfp_keybase", "sfp_venmo",
                 "sfp_social", "sfp_instagram", "sfp_twitter", "sfp_slideshare",
                 "sfp_wikipediaedits"],
    "email": ["sfp_accounts", "sfp_gravatar", "sfp_pgp", "sfp_myspace",
              "sfp_names", "sfp_github", "sfp_keybase", "sfp_social",
              "sfp_instagram", "sfp_twitter", "sfp_debounce", "sfp_trumail",
              "sfp_psbdmp", "sfp_threatcrowd", "sfp_wikileaks"],
    "website": ["sfp_dnsresolve", "sfp_crt", "sfp_duckduckgo", "sfp_commoncrawl",
                "sfp_emailformat", "sfp_skymem", "sfp_pgp", "sfp_whois",
                "sfp_hosting", "sfp_email", "sfp_names", "sfp_company",
                "sfp_accounts", "sfp_github"],
}

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>OMNISCOPE</title><link rel="icon" href="/omniscope.ico?v=grapho">
<style>
:root{--bg:#07090d;--bg2:#0b0f16;--panel:rgba(20,27,38,.72);--panel2:rgba(28,37,52,.62);--line:rgba(120,180,220,.14);--line2:rgba(45,230,190,.28);--txt:#eef4fb;--mut:#93a5ba;--cyan:#22d3ee;--grn:#2ee6a8;--grn2:#16b981;--amb:#f5c04e;--red:#fb5e6b;--blu:#4f8cff;--r:18px;--sh:0 18px 50px rgba(0,0,0,.45)}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{font-family:"Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Arial,sans-serif;background:radial-gradient(1100px 600px at 85% -10%,rgba(34,211,238,.14),transparent 60%),radial-gradient(900px 700px at -10% 110%,rgba(46,230,168,.10),transparent 60%),linear-gradient(160deg,var(--bg2),var(--bg));color:var(--txt);margin:0;min-height:100vh;font-size:16px;line-height:1.5}
body:before{content:"";position:fixed;inset:0;pointer-events:none;background-image:linear-gradient(rgba(140,190,230,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(140,190,230,.035) 1px,transparent 1px);background-size:44px 44px;mask-image:radial-gradient(ellipse at 50% 0%,#000 30%,transparent 75%)}
.app{display:flex;min-height:100vh;position:relative}
.sidebar{width:248px;flex:0 0 248px;position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:6px;padding:22px 16px;background:linear-gradient(180deg,rgba(16,22,33,.92),rgba(9,13,20,.92));border-right:1px solid var(--line);backdrop-filter:blur(14px);z-index:5}
.brand{display:flex;align-items:center;gap:12px;padding:4px 6px 18px;border-bottom:1px solid var(--line);margin-bottom:14px}
.brand img.logo{width:46px;height:46px;border-radius:13px;box-shadow:0 0 0 1px var(--line2),0 8px 24px rgba(34,211,238,.25)}
.brand h1{font-size:21px;letter-spacing:.14em;margin:0;font-weight:800;background:linear-gradient(90deg,#fff,var(--cyan) 60%,var(--grn));-webkit-background-clip:text;background-clip:text;color:transparent}
.brand .tag{color:var(--mut);font-size:12.5px;letter-spacing:.04em}
nav{display:flex;flex-direction:column;gap:4px}
nav button{display:flex;align-items:center;gap:11px;width:100%;text-align:left;font:inherit;font-size:15px;font-weight:600;padding:11px 13px;border-radius:12px;border:1px solid transparent;background:transparent;color:#c4d2e2;cursor:pointer;transition:all .18s}
nav button:hover{background:rgba(120,180,220,.08);color:#fff;transform:translateX(2px)}
nav button.on{background:linear-gradient(90deg,rgba(34,211,238,.16),rgba(46,230,168,.14));border-color:var(--line2);color:#fff;box-shadow:inset 3px 0 0 var(--grn)}
.ic{width:19px;height:19px;flex:0 0 19px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.sidefoot{margin-top:auto;padding:13px;border:1px solid var(--line);border-radius:14px;background:rgba(255,255,255,.025);color:var(--mut);font-size:12.5px}
.sidefoot b{color:var(--txt)} .livedot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--grn);box-shadow:0 0 10px var(--grn);margin-right:7px;animation:pulse 2s infinite}
@keyframes pulse{50%{opacity:.45}}
.legend{margin-top:9px;display:flex;flex-direction:column;gap:5px}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;vertical-align:-1px;margin-right:3px}
.dot.g{background:var(--grn);box-shadow:0 0 8px rgba(46,230,168,.8)} .dot.y{background:var(--amb);box-shadow:0 0 8px rgba(245,192,78,.7)} .dot.r{background:var(--red)} .dot.c{background:var(--cyan)}
.main{flex:1;min-width:0;padding:30px 34px 60px;max-width:1320px;margin:0 auto;width:100%}
section{animation:fade .35s ease}@keyframes fade{from{opacity:0;transform:translateY(8px)}}
.hero{position:relative;overflow:hidden;border:1px solid var(--line2);border-radius:24px;padding:34px 36px;margin-bottom:20px;background:linear-gradient(120deg,rgba(34,211,238,.13),rgba(46,230,168,.07) 55%,rgba(10,15,22,.4)),var(--panel);box-shadow:var(--sh)}
.hero:after{content:"";position:absolute;right:-70px;top:-70px;width:280px;height:280px;border-radius:50%;border:1px solid rgba(34,211,238,.25);box-shadow:0 0 0 34px rgba(34,211,238,.05),0 0 0 78px rgba(46,230,168,.04)}
.hero .kicker{color:var(--grn);font-size:12px;font-weight:800;letter-spacing:.22em;text-transform:uppercase}
.hero h2{font-size:38px;margin:8px 0 8px;letter-spacing:-.01em;max-width:640px;line-height:1.15}
.hero p{color:#b9c9da;font-size:16.5px;max-width:660px;margin:0 0 20px;position:relative;z-index:1}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:22px;padding:26px;box-shadow:var(--sh);backdrop-filter:blur(12px);margin-bottom:20px}
.panel h2{font-size:25px;margin:0 0 6px;display:flex;align-items:center;gap:11px}.panel h2 .ic{width:24px;height:24px;color:var(--cyan)}
.panel h3{font-size:18px;margin:22px 0 10px}.panel p{color:#b9c9da}
.lead{color:var(--mut);margin:0 0 18px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin:18px 0}
.stat{background:linear-gradient(160deg,var(--panel2),rgba(14,20,30,.55));border:1px solid var(--line);border-radius:18px;padding:20px;color:var(--mut);font-size:13px;letter-spacing:.06em;text-transform:uppercase;transition:.2s}
.stat:hover{border-color:var(--line2);transform:translateY(-2px)}
.stat b{font-size:36px;color:#fff;display:block;letter-spacing:0;background:linear-gradient(90deg,var(--cyan),var(--grn));-webkit-background-clip:text;background-clip:text;color:transparent}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px;margin:0 0 16px}
.box{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:18px;transition:.2s;backdrop-filter:blur(10px)}
.box:hover{border-color:rgba(120,180,220,.3)}
.box:focus-within{border-color:var(--line2);box-shadow:0 0 0 3px rgba(46,230,168,.12)}
.box label{font-size:15px;font-weight:700;display:flex;align-items:center;gap:9px;margin-bottom:11px;letter-spacing:.02em}
.box label .ic{color:var(--cyan)}
input,select{font:inherit;font-size:16px;padding:13px 15px;border-radius:13px;border:1px solid var(--line);background:rgba(6,10,16,.72);color:var(--txt);outline:none;transition:.18s}
input:focus,select:focus{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(34,211,238,.15)}
input::placeholder{color:#5d7189}
.box input{width:100%}
.panel input,.panel select{margin:4px 6px 4px 0;max-width:100%}
.chips{display:flex;flex-wrap:wrap;gap:7px;margin-top:10px}
.chip{display:inline-flex;align-items:center;gap:7px;background:linear-gradient(90deg,rgba(34,211,238,.18),rgba(46,230,168,.16));border:1px solid var(--line2);border-radius:999px;padding:6px 8px 6px 13px;font-size:14px;font-weight:600;animation:fade .25s}
.chip button{background:rgba(255,255,255,.1);border:0;color:#fff;width:20px;height:20px;border-radius:50%;cursor:pointer;line-height:1;font-size:14px}
.chip button:hover{background:var(--red)}
.addbtn{font:inherit;font-size:14px;font-weight:700;padding:9px 16px;border:1px solid var(--line2);border-radius:11px;background:rgba(46,230,168,.1);color:var(--grn);cursor:pointer;margin-top:11px;transition:.18s}
.addbtn:hover{background:rgba(46,230,168,.22);color:#fff}
.hint{color:var(--mut);font-size:13px;margin-top:8px}
.separate{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px;margin-top:16px}
.btn,.smallbtn{font:inherit;font-size:15px;font-weight:700;padding:11px 20px;border:1px solid var(--line);border-radius:13px;background:rgba(79,140,255,.14);color:#cfe2ff;cursor:pointer;margin:4px 6px 4px 0;transition:.18s;display:inline-flex;align-items:center;gap:8px;text-decoration:none}
.btn:hover,.smallbtn:hover{transform:translateY(-1px);border-color:rgba(120,180,220,.45);color:#fff}
.btn.green,.smallbtn{background:linear-gradient(90deg,var(--grn2),#0ea5a4);border-color:transparent;color:#04120c;box-shadow:0 8px 24px rgba(22,185,129,.28)}
.btn.green:hover,.smallbtn:hover{color:#04120c;filter:brightness(1.1)}
.btn.red{background:rgba(251,94,107,.13);border-color:rgba(251,94,107,.4);color:#ffb3ba}
.btn.grey{background:rgba(255,255,255,.05);color:#c4d2e2}
.scanbar{display:flex;align-items:center;gap:16px;flex-wrap:wrap;background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:18px 20px}
.switch{display:flex;align-items:center;gap:11px;font-weight:700;cursor:pointer}
.switch input{appearance:none;width:52px;height:29px;border-radius:999px;background:#243144;position:relative;cursor:pointer;transition:.2s;flex:0 0 52px;padding:0}
.switch input:after{content:"";position:absolute;top:3px;left:3px;width:23px;height:23px;border-radius:50%;background:#8fa6bd;transition:.2s}
.switch input:checked{background:linear-gradient(90deg,var(--grn2),#0ea5a4)}
.switch input:checked:after{left:26px;background:#fff}
.switch small{display:block;color:var(--mut);font-weight:500}
#start{font:inherit;font-size:19px;font-weight:800;letter-spacing:.08em;padding:16px 52px;border:0;border-radius:16px;background:linear-gradient(90deg,var(--grn),var(--cyan));color:#03140f;cursor:pointer;margin-left:auto;box-shadow:0 12px 34px rgba(46,230,168,.32);transition:.2s}
#start:hover{transform:translateY(-2px);filter:brightness(1.07)} #start:disabled{opacity:.45;transform:none;cursor:wait}
#barwrap{height:12px;background:rgba(255,255,255,.06);border:1px solid var(--line);border-radius:999px;margin:22px 0 10px;display:none;overflow:hidden}
#bar{height:100%;width:5%;border-radius:999px;background:linear-gradient(90deg,var(--grn),var(--cyan),var(--grn));background-size:200% 100%;animation:flow 1.4s linear infinite;transition:width .6s}
@keyframes flow{to{background-position:-200% 0}}
#status{font-size:16.5px;min-height:26px;color:#cfe0ef;margin:8px 0}
.warn{color:var(--amb);font-size:14.5px}
.notice{border:1px solid rgba(245,192,78,.3);background:rgba(245,192,78,.07);border-radius:14px;padding:13px 17px;margin:16px 0;color:#e8d5a8;font-size:14.5px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px;margin-top:20px;align-items:start}
.card{background:var(--panel);border:1px solid var(--line);border-radius:20px;padding:20px;box-shadow:var(--sh);backdrop-filter:blur(10px);animation:fade .4s;overflow:hidden}
.card.person{grid-column:1/-1;border-color:var(--line2);background:linear-gradient(130deg,rgba(46,230,168,.1),rgba(34,211,238,.05)),var(--panel)}
.card h2{margin:0 0 13px;font-size:19px;display:flex;align-items:center;gap:10px}
.card h2 .ic{color:var(--cyan);width:21px;height:21px}
.card h2 .count{margin-left:auto;font-size:13px;color:var(--mut);background:rgba(255,255,255,.06);border:1px solid var(--line);padding:3px 11px;border-radius:999px}
.card ul{list-style:none;margin:0;padding:0}
.card li{font-size:15px;padding:9px 0;border-bottom:1px solid rgba(120,180,220,.08);word-break:break-word}
.card li:last-child{border-bottom:0}
.foundby{color:var(--mut);font-size:13px;margin-top:2px}
a{color:#5cc8f5;text-decoration:none}a:hover{text-decoration:underline;color:var(--cyan)}
details summary{cursor:pointer;color:var(--mut);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:14.5px}
th{color:var(--mut);font-size:12px;letter-spacing:.09em;text-transform:uppercase;text-align:left;padding:11px 10px;border-bottom:1px solid var(--line2)}
td{padding:12px 10px;border-bottom:1px solid rgba(120,180,220,.08);vertical-align:top}
tr{transition:.15s}tbody tr:hover,tr:hover{background:rgba(120,180,220,.045)}
small{color:var(--mut)}
.empty{text-align:center;color:var(--mut);padding:38px 20px;border:1px dashed rgba(120,180,220,.25);border-radius:18px}
.empty .ic{width:36px;height:36px;color:#3d5875;margin-bottom:8px}
#map{margin-top:20px}#map h2{font-size:22px;display:flex;gap:10px;align-items:center}
#map svg,#graphbox svg{width:100%;height:auto;background:radial-gradient(600px 340px at 50% 50%,rgba(34,211,238,.08),transparent),rgba(8,12,19,.75);border:1px solid var(--line);border-radius:20px}
#evidence{margin-top:16px}
#aianswer{background:rgba(6,10,16,.6);border:1px solid var(--line);border-radius:16px;padding:18px;font-size:15.5px;white-space:pre-wrap;margin-top:16px;min-height:60px}
.checkline{display:flex;gap:11px;align-items:flex-start;margin:14px 0;font-size:15.5px;cursor:pointer}
.checkline input{width:20px;height:20px;accent-color:var(--grn2);margin-top:2px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px}
.toolbar input[type=text],.toolbar input:not([type]){flex:1;min-width:180px}
@media(max-width:920px){.app{flex-direction:column}.sidebar{width:100%;flex:none;height:auto;position:static;padding:14px}.brand{border:0;margin:0;padding-bottom:8px}nav{flex-direction:row;flex-wrap:wrap}nav button{width:auto;padding:9px 13px}.sidefoot{display:none}.main{padding:20px 16px 44px}.hero h2{font-size:29px}#start{margin-left:0;width:100%}table{display:block;overflow-x:auto;white-space:nowrap}}
[dir=rtl] .sidebar{border-left:1px solid var(--line);border-right:0}
[dir=rtl] nav button{text-align:right}
[dir=rtl] nav button.on{box-shadow:inset -3px 0 0 var(--grn)}
.ltr{direction:ltr;unicode-bidi:embed}
.engines{width:100%;border-collapse:collapse}.engines td,.engines th{padding:7px 10px;border-bottom:1px solid var(--line);text-align:start}
.st-waiting{color:var(--mut)}.st-running{color:#22d3ee}.st-completed{color:#2ee6a8}.st-failed,.st-timed_out{color:#fb5e6b}.st-cancelled{color:#f5c04e}
.qscore{font-size:54px;font-weight:900;background:linear-gradient(90deg,#22d3ee,#2ee6a8);-webkit-background-clip:text;color:transparent}
.qbar{height:12px;background:rgba(255,255,255,.08);border-radius:99px;overflow:hidden}.qbar i{display:block;height:100%;background:linear-gradient(90deg,#22d3ee,#2ee6a8)}

html,body{overflow-x:hidden}.main{min-width:0}.panel,.box,.card{min-width:0;overflow-wrap:anywhere}
.grid{grid-template-columns:repeat(auto-fit,minmax(min(300px,100%),1fr))}
.cards{grid-template-columns:repeat(auto-fit,minmax(min(340px,100%),1fr))}
.separate{grid-template-columns:repeat(auto-fit,minmax(min(300px,100%),1fr))}
table{display:block;overflow-x:auto;max-width:100%}th{text-align:start}
input,select{max-width:100%}#backup-cases{min-width:min(260px,100%)!important;width:min(340px,100%)}
#aiq{width:min(560px,100%)!important}
[dir=rtl] nav button:hover{transform:translateX(-2px)}
[dir=rtl] #start{margin-left:0;margin-inline-start:auto}
[dir=rtl] .livedot,[dir=rtl] .dot{margin-right:0;margin-inline-end:5px}
[dir=rtl] .chip{padding:6px 13px 6px 8px}[dir=rtl] .hero:after{right:auto;left:-70px}
[dir=rtl] .switch input:after{left:auto;right:3px}[dir=rtl] .switch input:checked:after{left:auto;right:26px}
[dir=rtl] .btn,[dir=rtl] .smallbtn{margin:4px 0 4px 6px}
[dir=rtl] .panel input,[dir=rtl] .panel select{margin:4px 0 4px 6px}
@media(max-width:920px){[dir=rtl] #start{margin-inline-start:0}}

/* v14.3 custom controls: scrollbar, file drop, modal */
*{scrollbar-width:thin;scrollbar-color:rgba(34,211,238,.55) rgba(10,16,24,.6)}
::-webkit-scrollbar{width:9px;height:9px}
::-webkit-scrollbar-track{background:rgba(10,16,24,.55);border-radius:99px}
::-webkit-scrollbar-thumb{background:linear-gradient(180deg,rgba(34,211,238,.75),rgba(46,230,168,.65));border-radius:99px;border:2px solid rgba(7,10,15,.9);background-clip:padding-box}
::-webkit-scrollbar-thumb:hover{background:linear-gradient(180deg,var(--cyan),var(--grn));background-clip:padding-box}
::-webkit-scrollbar-corner{background:transparent}
.filehidden{position:absolute!important;width:1px;height:1px;opacity:0;pointer-events:none}
.filedrop{display:flex;align-items:center;gap:13px;width:100%;padding:15px 17px;margin:4px 0 10px;border:1.5px dashed rgba(34,211,238,.4);border-radius:15px;background:linear-gradient(120deg,rgba(34,211,238,.07),rgba(46,230,168,.04)),rgba(6,10,16,.6);cursor:pointer;transition:.18s;text-align:start}
.filedrop:hover,.filedrop:focus-visible{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(34,211,238,.15);outline:none}
.filedrop.drag{border-color:var(--grn);background:rgba(46,230,168,.13);transform:scale(1.01)}
.filedrop .ic{width:26px;height:26px;color:var(--cyan);flex:0 0 26px}
.filedrop-title{display:block;font-weight:800;font-size:15.5px;color:var(--txt)}
.filedrop-name{display:block;color:var(--mut);font-size:13.5px;word-break:break-all}
.filedrop.hasfile{border-style:solid;border-color:var(--line2)}
.filedrop.hasfile .filedrop-name{color:var(--grn);font-weight:700}
.modal-overlay{position:fixed;inset:0;z-index:200;display:none;align-items:center;justify-content:center;padding:20px;background:rgba(3,6,10,.72);backdrop-filter:blur(8px)}
.modal-overlay.open{display:flex;animation:fade .2s ease}
.modal{width:min(460px,100%);background:linear-gradient(160deg,rgba(30,42,60,.96),rgba(12,18,28,.98));border:1px solid var(--line2);border-radius:22px;padding:26px;box-shadow:0 30px 80px rgba(0,0,0,.65);animation:modalin .22s ease}
@keyframes modalin{from{opacity:0;transform:translateY(14px) scale(.97)}}
.modal.danger{border-color:rgba(251,94,107,.55)}
.modal-head{display:flex;align-items:center;gap:13px;margin-bottom:12px}
.modal-icon{width:46px;height:46px;flex:0 0 46px;border-radius:14px;display:flex;align-items:center;justify-content:center;background:rgba(34,211,238,.13);color:var(--cyan);border:1px solid var(--line2)}
.modal.danger .modal-icon{background:rgba(251,94,107,.13);color:var(--red);border-color:rgba(251,94,107,.45)}
.modal.success .modal-icon{background:rgba(46,230,168,.13);color:var(--grn)}
.modal-icon .ic{width:24px;height:24px}
.modal h3{margin:0;font-size:20px}
.modal p{color:#c3d3e4;font-size:15.5px;line-height:1.55;margin:0 0 18px;word-break:break-word}
.modal input{width:100%;margin-bottom:18px}
.modal-btns{display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap}
.modal-btns .btn{margin:0}
.btn.dangerbtn{background:linear-gradient(90deg,#e11d48,#fb5e6b);border-color:transparent;color:#fff;box-shadow:0 8px 24px rgba(251,94,107,.3)}
.btn.dangerbtn:hover{color:#fff;filter:brightness(1.1)}

.scanring{width:150px;height:150px;border-radius:50%;margin:6px auto;background:conic-gradient(var(--grn) calc(var(--p,5)*1%),rgba(255,255,255,.07) 0);display:flex;align-items:center;justify-content:center;box-shadow:0 0 44px rgba(46,230,168,.22)}
.scanring i{width:118px;height:118px;border-radius:50%;background:#0b1119;display:flex;flex-direction:column;align-items:center;justify-content:center;font-style:normal}
.scanring b{font-size:32px;color:#fff}.scanring small{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.14em}
.scanstats{display:flex;gap:12px;flex-wrap:wrap;justify-content:center;margin:16px 0}
.scanstats .stat{min-width:130px;text-align:center}.scanstats .stat b{display:block;font-size:26px;color:#fff}
.engrow{display:flex;align-items:center;gap:10px;padding:9px 12px;border:1px solid var(--line);border-radius:13px;margin:7px 0;background:rgba(255,255,255,.03)}
.engrow .st{margin-inline-start:auto;font-weight:800;font-size:13px}
.st-running{color:var(--cyan)}.st-completed{color:var(--grn)}.st-waiting{color:var(--mut)}.st-failed,.st-timed_out{color:var(--red)}.st-cancelled{color:var(--amb)}
.spin{width:16px;height:16px;border:3px solid rgba(34,211,238,.25);border-top-color:var(--cyan);border-radius:50%;animation:spin .8s linear infinite;flex:none}
@keyframes spin{to{transform:rotate(360deg)}}
.profcard{display:flex;gap:13px}.profcard img{width:58px;height:58px;border-radius:16px;object-fit:cover;border:1px solid var(--line2);flex:none;background:rgba(255,255,255,.05)}
.profmeta{display:flex;gap:6px;flex-wrap:wrap;margin-top:7px}.profmeta span{font-size:12.5px;color:#cfe2ff;background:rgba(79,140,255,.13);border:1px solid var(--line);padding:3px 9px;border-radius:999px}
.profbio{color:#b9c9da;font-size:14px;margin-top:4px}
</style></head><body><svg width="0" height="0" style="position:absolute" aria-hidden="true"><symbol id="i-home" viewBox="0 0 24 24"><path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V21h14V9.5"/><path d="M9.5 21v-6h5v6"/></symbol><symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></symbol><symbol id="i-folder" viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></symbol><symbol id="i-compare" viewBox="0 0 24 24"><path d="M8 3v18M16 3v18M3 8h5M3 16h5M16 8h5M16 16h5"/></symbol><symbol id="i-file" viewBox="0 0 24 24"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M9 13h6M9 17h6"/></symbol><symbol id="i-graph" viewBox="0 0 24 24"><circle cx="6" cy="6" r="3"/><circle cx="18" cy="8" r="3"/><circle cx="10" cy="18" r="3"/><path d="M8.5 7.5 15 8M7.5 8.7 9 15.2M16 10.6l-3.6 4.8"/></symbol><symbol id="i-cpu" viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></symbol><symbol id="i-book" viewBox="0 0 24 24"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/></symbol><symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 4.5-3.4 7.7-8 9-4.6-1.3-8-4.5-8-9V6z"/><path d="m9 12 2 2 4-4.5"/></symbol><symbol id="i-gear" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1"/></symbol><symbol id="i-user" viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-3.6 4.5-5.4 8-5.4s6.5 1.8 8 5.4"/></symbol><symbol id="i-at" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M16 8v5a3 3 0 0 0 6 0v-1a10 10 0 1 0-4 8"/></symbol><symbol id="i-mail" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></symbol><symbol id="i-phone" viewBox="0 0 24 24"><rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/></symbol><symbol id="i-globe" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.7 2.6 4 5.7 4 9s-1.3 6.4-4 9c-2.7-2.6-4-5.7-4-9s1.3-6.4 4-9z"/></symbol><symbol id="i-hash" viewBox="0 0 24 24"><path d="M9 3 7 21M17 3l-2 18M4 8.5h17M3 15.5h17"/></symbol><symbol id="i-camera" viewBox="0 0 24 24"><path d="M4 8h3l2-3h6l2 3h3a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V9a1 1 0 0 1 1-1z"/><circle cx="12" cy="13.5" r="3.5"/></symbol><symbol id="i-key" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4.5"/><path d="m11.2 11.8 8.3-8.3M17 6l3 3M14 9l2.5 2.5"/></symbol><symbol id="i-play" viewBox="0 0 24 24"><path d="M7 4.5v15l13-7.5z"/></symbol><symbol id="i-lock" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9.5" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></symbol><symbol id="i-unlock" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9.5" rx="2"/><path d="M8 11V8a4 4 0 0 1 7.8-1.3"/></symbol><symbol id="i-alert" viewBox="0 0 24 24"><path d="M12 3 2.5 20h19z"/><path d="M12 10v4.5M12 17.4v.1"/></symbol><symbol id="i-check" viewBox="0 0 24 24"><path d="m4.5 12.5 5 5 10-11"/></symbol><symbol id="i-target" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.2"/></symbol><symbol id="i-layers" viewBox="0 0 24 24"><path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/></symbol><symbol id="i-link" viewBox="0 0 24 24"><path d="M10 14a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 10a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/></symbol><symbol id="i-id" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="8.5" cy="11" r="2"/><path d="M5.8 16.5c.8-1.5 4.6-1.5 5.4 0M14.5 9.5H18M14.5 13H18"/></symbol><symbol id="i-info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.6v.1"/></symbol><symbol id="i-box" viewBox="0 0 24 24"><path d="M3 8 12 3.5 21 8v8l-9 4.5L3 16z"/><path d="M3 8l9 4.5L21 8M12 12.5V20"/></symbol><symbol id="i-puzzle" viewBox="0 0 24 24"><path d="M10 4a2 2 0 1 1 4 0h6v6a2 2 0 1 0 0 4v6h-6a2 2 0 1 1-4 0H4v-6a2 2 0 1 0 0-4V4z"/></symbol><symbol id="i-download" viewBox="0 0 24 24"><path d="M12 3v12M6.5 10 12 15.5 17.5 10M4 20h16"/></symbol><symbol id="i-x" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></symbol><symbol id="i-refresh" viewBox="0 0 24 24"><path d="M20 12a8 8 0 1 1-2.3-5.7M20 3v5h-5"/></symbol><symbol id="i-eye" viewBox="0 0 24 24"><path d="M2.5 12S6 5 12 5s9.5 7 9.5 7-3.5 7-9.5 7-9.5-7-9.5-7z"/><circle cx="12" cy="12" r="3"/></symbol></svg><div class="app"><aside class="sidebar"><div class="brand"><img class="logo" src="/omniscope.png?v=grapho" alt="OMNISCOPE logo"><div><h1>OMNISCOPE</h1><div class="tag">See everything. Simple.</div></div></div><nav id="mainnav"><button data-view="dashboard" class="on"><svg class="ic" aria-hidden="true"><use href="#i-home"/></svg>Dashboard</button><button data-view="scan"><svg class="ic" aria-hidden="true"><use href="#i-search"/></svg>New Scan</button><button data-view="cases"><svg class="ic" aria-hidden="true"><use href="#i-folder"/></svg>Cases</button><button data-view="compare"><svg class="ic" aria-hidden="true"><use href="#i-compare"/></svg>Compare</button><button data-view="reports"><svg class="ic" aria-hidden="true"><use href="#i-file"/></svg>Reports</button><button data-view="graph"><svg class="ic" aria-hidden="true"><use href="#i-graph"/></svg>Graph</button><button data-view="ai"><svg class="ic" aria-hidden="true"><use href="#i-cpu"/></svg>AI Assistant</button><button data-view="sources"><svg class="ic" aria-hidden="true"><use href="#i-book"/></svg>Sources</button><button data-view="privacy"><svg class="ic" aria-hidden="true"><use href="#i-shield"/></svg>Privacy</button><button data-view="settings"><svg class="ic" aria-hidden="true"><use href="#i-gear"/></svg>Settings</button></nav><div class="sidefoot"><span class="livedot"></span><b>Local only</b> · v1 · 127.0.0.1<br>Free engines · your PC, your data<div class="legend"><span><span class="dot g"></span><span class="dot g"></span> 2+ clues — extra sure</span><span><span class="dot g"></span> 2+ tools — probably real</span><span><span class="dot y"></span> 1 tool — maybe</span></div></div></aside><main class="main">
<section id="view-dashboard"><div class="hero"><div class="kicker">Digital footprint intelligence</div><h2>Every clue. One map. Zero noise.</h2><p>Type everything you have — many usernames, emails, phones, sites at once. OMNISCOPE finds, merges, verifies and scores it, then auto-saves the scan into a case.</p><button class="btn green" style="font-size:17px;padding:14px 30px" onclick="showView('scan')"><svg class="ic" aria-hidden="true"><use href="#i-search"/></svg>Start a scan</button></div><div class="panel"><h2><svg class="ic" aria-hidden="true"><use href="#i-home"/></svg>Dashboard</h2><div class="stats" id="dashstats"></div><h3>Recent cases</h3><div id="dashcases">Loading…</div></div></section>
<section id="view-scan" style="display:none"><div class="hero" style="padding:26px 32px"><div class="kicker">New scan</div><h2 style="font-size:30px">Type everything you have.</h2><p style="margin:0">Every box holds many values. More clues = bigger map, surer results. Only check yourself and things you own.</p></div><div class="grid">
<div class="box"><label><svg class="ic" aria-hidden="true"><use href="#i-user"/></svg>Name</label><input id="clue-name" placeholder="example: Alex Smith"><div class="chips" id="chips-name"></div><button class="addbtn" type="button" onclick="addChip('name')">+ Add</button><div class="hint">Add many — type, press + Add, or paste with commas.</div></div>
<div class="box"><label><svg class="ic" aria-hidden="true"><use href="#i-at"/></svg>Username</label><input id="clue-username" placeholder="example: alexsmith"><div class="chips" id="chips-username"></div><button class="addbtn" type="button" onclick="addChip('username')">+ Add</button><div class="hint">Add many — type, press + Add, or paste with commas.</div></div>
<div class="box"><label><svg class="ic" aria-hidden="true"><use href="#i-mail"/></svg>Email</label><input id="clue-email" placeholder="example: example@email.com"><div class="chips" id="chips-email"></div><button class="addbtn" type="button" onclick="addChip('email')">+ Add</button><div class="hint">Add many — type, press + Add, or paste with commas.</div></div>
<div class="box"><label><svg class="ic" aria-hidden="true"><use href="#i-phone"/></svg>Phone</label><input id="clue-phone" placeholder="example: +1 555 123 4567"><div class="chips" id="chips-phone"></div><button class="addbtn" type="button" onclick="addChip('phone')">+ Add</button><div class="hint">Add many — type, press + Add, or paste with commas.</div></div>
<div class="box"><label><svg class="ic" aria-hidden="true"><use href="#i-globe"/></svg>Website</label><input id="clue-website" placeholder="example: example.com"><div class="chips" id="chips-website"></div><button class="addbtn" type="button" onclick="addChip('website')">+ Add</button><div class="hint">Add many — type, press + Add, or paste with commas.</div></div>
<div class="box"><label><svg class="ic" aria-hidden="true"><use href="#i-hash"/></svg>IP</label><input id="clue-ip" placeholder="example: 8.8.8.8"><div class="chips" id="chips-ip"></div><button class="addbtn" type="button" onclick="addChip('ip')">+ Add</button><div class="hint">Add many — type, press + Add, or paste with commas.</div></div>
</div>
<div class="box" style="margin-bottom:16px"><label><svg class="ic" aria-hidden="true"><use href="#i-folder"/></svg>Case name <span style="color:var(--mut);font-weight:500">(optional — scan auto-saves)</span></label><input id="casename" placeholder="example: My first check"></div>
<div class="scanbar"><label class="switch"><input type="checkbox" id="deep" checked><span>Deep Scan<small>Follow new clues automatically</small></span></label><button id="cancelbtn" class="btn red" style="display:none;margin-left:auto"><svg class="ic" aria-hidden="true"><use href="#i-x"/></svg>Cancel</button><button id="start">START SCAN</button></div>
<div class="separate">
<div class="box"><label><svg class="ic" aria-hidden="true"><use href="#i-camera"/></svg>Photo secrets</label><div class="filedrop" id="drop-photofile" tabindex="0" role="button" data-file="photofile"><svg class="ic" aria-hidden="true"><use href="#i-camera"/></svg><span><span class="filedrop-title">Choose a photo</span><span class="filedrop-name" id="name-photofile">No file chosen</span></span></div><input type="file" id="photofile" class="filehidden" accept="image/*"><button class="smallbtn" id="photobtn">Check Photo</button></div>
<div class="box"><label><svg class="ic" aria-hidden="true"><use href="#i-key"/></svg>Password leaked?</label><input type="password" id="pw" placeholder="type password (safe check)"><br><button class="smallbtn" id="pwbtn">Check Password</button></div>
</div>
</section>
<section id="view-cases" style="display:none"><div class="panel"><h2><svg class="ic" aria-hidden="true"><use href="#i-folder"/></svg>Cases</h2><div class="toolbar"><input id="casesearch" placeholder="Search cases…" oninput="loadCases()"><select id="casesort" onchange="loadCases()"><option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="name">Name A-Z</option></select><input id="newcasename" placeholder="New case name"><button class="btn green" onclick="createCase()">+ Create case</button></div><div id="caselist">Loading…</div><div id="casedetail"></div></div></section>
<section id="view-compare" style="display:none"><div class="panel"><h2><svg class="ic" aria-hidden="true"><use href="#i-compare"/></svg>Compare scans</h2><p class="lead">Pick older scan and newer scan. Missing because a tool was rate-limited is shown separate — not as “removed”.</p><select id="cmp-a"></select><select id="cmp-b"></select><button class="btn green" onclick="runCompare()">Compare</button><div id="cmpresult"></div></div></section>
<section id="view-reports" style="display:none"><div class="panel"><h2><svg class="ic" aria-hidden="true"><use href="#i-file"/></svg>Reports</h2><p class="lead">Professional report with summary, findings, confidence, sources, warnings and limits. No passwords, no photo originals.</p><select id="reportscan"></select><button class="btn green" onclick="exportScan('pdf')"><svg class="ic" aria-hidden="true"><use href="#i-download"/></svg>PDF report</button><button class="btn" onclick="exportScan('md')"><svg class="ic" aria-hidden="true"><use href="#i-download"/></svg>Markdown report</button></div></section>
<section id="view-graph" style="display:none"><div class="panel" style="max-width:1180px"><h2><svg class="ic" aria-hidden="true"><use href="#i-graph"/></svg>Intelligence Graph</h2>
<p class="lead">Click any node: where it came from, when discovered, sources, confidence. Expand = scan that clue.</p>
<select id="graphscan"></select><button class="btn green" onclick="loadGraph()">Load graph</button>
<select id="graphfilter" onchange="renderGraph()"><option value="">All types</option><option value="clue">Clues</option><option value="accounts">Accounts</option><option value="emails">Emails</option><option value="websites">Websites</option><option value="breaches">Breaches</option><option value="profiles">Profiles</option></select>
<select id="graphconf" onchange="renderGraph()"><option value="">All confidence</option><option value="verified">Verified</option><option value="probably">Probably real</option><option value="assumption">Assumption</option></select>
<div id="graphbox"></div><div id="evidence" class="panel" style="margin:16px 0 0"><div class="empty"><svg class="ic" aria-hidden="true"><use href="#i-graph"/></svg><br>Click a node to see its evidence.</div></div></div></section>
<section id="view-ai" style="display:none"><div class="panel"><h2><svg class="ic" aria-hidden="true"><use href="#i-cpu"/></svg>AI Intelligence Assistant</h2>
<p class="lead">Local qwen on your PC. Answers ONLY from case evidence, with citations [F#]. Unknown = says unknown. Never upgrades weak matches.</p>
<select id="aiscan"></select><div style="margin:10px 0">
<button class="btn" onclick="askAI('Summarize this investigation.')">Summarize</button>
<button class="btn" onclick="askAI('Which findings are independently verified?')">Verified?</button>
<button class="btn" onclick="askAI('Are there conflicting results?')">Conflicts?</button>
<button class="btn" onclick="askAI('Which findings need manual verification?')">Manual verify?</button>
<button class="btn" onclick="askAI('Explain the risk score and what to fix first.')">Risk?</button></div>
<input id="aiq" placeholder="Ask about this case…" style="width:min(560px,78%)"><button class="btn green" onclick="askAI()">Ask</button>
<div id="aianswer">Pick a scan, then ask. Answers come only from saved case evidence, with citations.</div></div></section>
<section id="view-sources" style="display:none"><div class="panel" style="max-width:1180px"><h2><svg class="ic" aria-hidden="true"><use href="#i-book"/></svg>Sources — transparency</h2>
<p class="lead">Every engine: free?, maintained?, what it checks, honest limits. Public/authorized info only.</p><div id="sourcelist">Loading…</div></div></section>
<section id="view-privacy" style="display:none"><div class="panel"><h2><svg class="ic" aria-hidden="true"><use href="#i-shield"/></svg>Privacy Center</h2>
<p class="lead">Localhost only (127.0.0.1) — nobody on network/internet can open OMNISCOPE.<br>
Password check: only 5 hash chars leave PC, password never stored.<br>
Cases stored locally in omniscope.db. Passwords/tokens/photo originals never in cases or exports.<br>
Heads up: reverse-image / name-search links upload/send only when YOU click and accept on that site.</p>
<h3>Photo cleanup</h3>
<label class="checkline"><input type="checkbox" id="set-photoclean"> Auto-delete photo original after clean copy (recommended)</label>
<button class="btn green" onclick="savePrivacy()">Save</button>
<button class="btn red" onclick="cleanupPhotos()">Secure-delete all saved photos now</button>
<h3>Encrypt a case</h3>
<p class="warn">Warning: forgotten encryption password = case lost forever. No recovery.</p>
<select id="privcase"></select><input type="password" id="privpw" placeholder="case password">
<button class="btn" onclick="encryptCase()"><svg class="ic" aria-hidden="true"><use href="#i-lock"/></svg>Encrypt a case</button>
<button class="btn green" onclick="decryptCase()"><svg class="ic" aria-hidden="true"><use href="#i-unlock"/></svg>Decrypt case</button>
<div id="privmsg" style="font-size:19px;margin-top:12px"></div></div></section>
<section id="view-settings" style="display:none"><div class="panel"><h2><svg class="ic" aria-hidden="true"><use href="#i-gear"/></svg>Settings</h2><label class="checkline"><input type="checkbox" id="set-deep"> Deep Scan on by default (follows up to 10 new clues)</label><label class="checkline"><input type="checkbox" id="set-maigret"> Maigret ALL sites in Deep mode (slower, deeper)</label><label>Language <select id="set-language" onchange="setLanguage(this.value,true)"></select></label>
<button class="btn green" onclick="saveSettings()">Save settings</button>
<h3>Backup &amp; Restore</h3>
<p class="lead">Versioned backup with integrity check. Optional encryption. Forgotten backup password cannot be recovered. No passwords, photo originals or tokens are included.</p>
<label>Backup password (optional) <input type="password" id="backup-pw" autocomplete="new-password"></label>
<button class="btn green" onclick="downloadBackup(false)">Back up all cases</button>
<select id="backup-cases" multiple size="4" style="min-width:260px"></select>
<button class="btn" onclick="downloadBackup(true)">Back up selected cases</button>
<h4>Restore</h4>
<div class="filedrop" id="drop-restore-file" tabindex="0" role="button" data-file="restore-file"><svg class="ic" aria-hidden="true"><use href="#i-download"/></svg><span><span class="filedrop-title">Choose a backup file</span><span class="filedrop-name" id="name-restore-file">No file chosen</span></span></div><input type="file" id="restore-file" class="filehidden" accept=".zip,.omniscope-backup,application/zip">
<label>Restore password <input type="password" id="restore-pw"></label>
<button class="btn" onclick="validateRestore()">Validate &amp; preview</button>
<select id="restore-mode"><option value="new">Restore as new cases</option><option value="skip">Skip duplicate cases</option><option value="individual">Resolve conflicts individually (skip duplicates, restore rest)</option></select>
<button class="btn green" onclick="doRestore()">Confirm restore</button>
<div id="backupmsg"></div><p class="lead">Cases are stored locally in omniscope.db on this PC. OMNISCOPE only opens on 127.0.0.1. Passwords and photo originals are never saved in cases.</p></div></section>
<section id="view-scanning" style="display:none"><div class="hero" style="text-align:center;padding:30px 32px"><div class="kicker">OMNISCOPE</div><h2 style="margin-inline:auto">Scanning…</h2><p style="margin-inline:auto">OMNISCOPE is digging. Watch engines finish and findings appear live.</p>
<div class="scanring" id="scanring" style="--p:5"><i><b id="scanpct">5%</b><small>Progress</small></i></div>
<div id="scanstage" style="font-size:18px;font-weight:700"></div>
<div class="scanstats"><div class="stat"><b id="scan-elapsed">0s</b>Elapsed time</div><div class="stat"><b id="scan-findings">0</b>Findings</div><div class="stat"><b id="scan-accounts">0</b>Accounts</div><div class="stat"><b id="scan-engines">0/0</b>Live results</div></div>
<button id="scanview" class="btn green" style="display:none" onclick="showView('results')"><svg class="ic" aria-hidden="true"><use href="#i-check"/></svg>Open results</button> <button id="scancancel" class="btn red"><svg class="ic" aria-hidden="true"><use href="#i-x"/></svg>Cancel</button></div>
<div class="panel"><h2><svg class="ic" aria-hidden="true"><use href="#i-cpu"/></svg>Live results</h2><div id="scanlive"></div></div>
<div class="panel"><h2><svg class="ic" aria-hidden="true"><use href="#i-search"/></svg>Live findings</h2><div id="scanfindings"><div class="empty">Waiting for first findings…</div></div></div>
</section>
<section id="view-results" style="display:none"><div class="hero" style="padding:24px 32px"><div class="kicker">OMNISCOPE</div><h2 style="font-size:30px">Results</h2><button class="btn green" onclick="showView('scan')"><svg class="ic" aria-hidden="true"><use href="#i-search"/></svg>New Scan</button></div>
<div id="barwrap"><div id="bar"></div></div>
<div id="status"></div>
<div class="notice">Only check yourself, your email, your phone, your website. <span class="dot g"></span><span class="dot g"></span> <span>2+ clues — extra sure</span> · <span class="dot g"></span> <span>2+ tools — probably real</span> · <span class="dot y"></span> <span>1 tool — maybe</span></div>
<div id="livepanel"></div><div id="qualitypanel"></div><div id="map"></div>
<div class="cards" id="cards"></div>
</section>
</main></div>
<div class="modal-overlay" id="modal-overlay" data-no-i18n><div class="modal" id="modal-box" role="dialog" aria-modal="true">
<div class="modal-head"><div class="modal-icon"><svg class="ic" aria-hidden="true"><use id="modal-icon-use" href="#i-info"/></svg></div><h3 id="modal-title"></h3></div>
<p id="modal-msg"></p><input id="modal-input" style="display:none">
<div class="modal-btns"><button class="btn grey" id="modal-cancel"></button><button class="btn green" id="modal-ok"></button></div>
</div></div>
<script>
let timer=null;
const $=id=>document.getElementById(id);
const KINDS=['name','username','email','phone','website','ip'];
let currentJob=null,lastGroups=null,shownCounts={},lastStatus=null,scanFinished=false;
const icSvg=n=>'<svg class="ic" aria-hidden="true"><use href="#i-'+n+'"/></svg>';
const CHIPS={name:[],username:[],email:[],phone:[],website:[],ip:[]};
function splitVals(v){return String(v||'').split(/[,;\n\r]+/).map(x=>x.trim()).filter(Boolean);}
function renderChips(k){$('chips-'+k).innerHTML=CHIPS[k].map((v,i)=>'<span class="chip">'+esc(v)+'<button type="button" title="'+esc(t('ui.remove'))+'" onclick="removeChip(\''+k+'\','+i+')">×</button></span>').join('');}
function addChip(k){for(const v of splitVals($('clue-'+k).value)){if(!CHIPS[k].some(x=>x.toLowerCase()===v.toLowerCase()))CHIPS[k].push(v);}$('clue-'+k).value='';renderChips(k);$('clue-'+k).focus();}
function removeChip(k,i){CHIPS[k].splice(i,1);renderChips(k);}
function collectClues(){const clues={};let total=0;for(const k of KINDS){const vals=[...CHIPS[k]];for(const v of splitVals($('clue-'+k).value)){if(!vals.some(x=>x.toLowerCase()===v.toLowerCase()))vals.push(v);}if(vals.length){clues[k]=vals;total+=vals.length;}}return{clues,total};}
function busy(on){$('start').disabled=on;$('photobtn').disabled=on;$('pwbtn').disabled=on;$('cancelbtn').style.display=on?'inline-block':'none';}

let scanStartTs=0,scanTick=null;
function openScanning(stageText){
  showView('scanning');scanStartTs=Date.now();scanFinished=false;lastStatus=null;$('scanview').style.display='none';$('scancancel').style.display='';
  $('scanstage').textContent=stageText||t('scanning.title');
  $('scanfindings').innerHTML='<div class="empty">'+esc(t('scanning.waiting_first'))+'</div>';
  $('scanlive').innerHTML='';setScanPct(5);
  clearInterval(scanTick);scanTick=setInterval(()=>{if(scanStartTs)$('scan-elapsed').textContent=fmtNum(Math.round((Date.now()-scanStartTs)/1000))+'s';},500);
}
function setScanPct(p){p=Math.max(0,Math.min(100,Math.round(p||0)));$('scanring').style.setProperty('--p',p);$('scanpct').textContent=fmtNum(p)+'%';}
function renderScanLive(d){
  lastStatus=d;
  const engines=d.engines||[],counts=d.live_counts||{};
  setScanPct((d.done&&d.status!=='CANCELLED')?100:Math.min(99,d.percent||5));
  let stageTxt=trBackend(stripEmoji(d.simple||d.stage||''));
  if(!d.done&&d.heartbeat_age_s>25)stageTxt+=' ('+fmtNum(Math.round(d.heartbeat_age_s))+'s)';
  $('scanstage').textContent=stageTxt;
  if(d.done||d.live_groups||d.groups)$('scanview').style.display='';
  $('scan-elapsed').textContent=fmtNum(d.elapsed_s||Math.round((Date.now()-scanStartTs)/1000))+'s';
  $('scan-findings').textContent=fmtNum(counts.findings||0);
  $('scan-accounts').textContent=fmtNum(counts.accounts||0);
  $('scan-engines').textContent=fmtNum(engines.filter(x=>['completed','failed','timed_out','cancelled'].includes(x.status)).length)+'/'+fmtNum(engines.length);
  const icon=s=>s==='running'?'<span class="spin"></span>':s==='completed'?'<svg class="ic" style="color:var(--grn)"><use href="#i-check"/></svg>':s==='failed'||s==='timed_out'?'<svg class="ic" style="color:var(--red)"><use href="#i-x"/></svg>':'<span class="dot y"></span>';
  $('scanlive').innerHTML=engines.length?engines.map(x=>'<div class="engrow">'+icon(x.status)+'<b>'+esc(x.name)+'</b>'+(x.findings?' <span class="foundby">'+fmtNum(x.findings)+' '+esc(t('findings'))+'</span>':'')+(x.error?' <span class="foundby">'+esc(x.error)+'</span>':'')+'<span class="st st-'+esc(x.status)+'">'+esc(t(x.status)||x.status)+'</span></div>').join(''):'<div class="empty">'+esc(t('scanning.waiting_first'))+'</div>';
  const g=d.live_groups||d.groups||{};let items=[];
  for(const n of ['Profiles','Accounts','Breaches','Emails','Websites','Info','Links'])for(const it of (g[n]||[]).slice(0,14))items.push(it);
  if(items.length)$('scanfindings').innerHTML='<ul style="list-style:none;margin:0;padding:0">'+items.slice(0,40).map(it=>'<li style="padding:7px 0;border-bottom:1px solid rgba(120,180,220,.08)">'+badgeHtml(it.badge)+(it.link?'<a href="'+esc(it.link)+'" target="_blank">'+esc(trFinding(stripEmoji(it.text)))+'</a>':esc(trFinding(stripEmoji(it.text))))+'</li>').join('')+'</ul>';
}
function finishScanning(d){
  if(scanFinished)return;scanFinished=true;
  clearInterval(scanTick);clearTimeout(timer);setScanPct((d&&d.status==='CANCELLED')?Math.min(99,parseInt($('scanpct').textContent)||99):100);
  $('scancancel').style.display='none';$('scanview').style.display='';
  $('scanstage').textContent=(d&&d.status==='CANCELLED')?t('ui.stage_cancelled'):t('scanning.done');
  setTimeout(()=>showView('results'),450);
}
async function start(){
  const {clues,total}=collectClues();
  if(!total){$('status').textContent=t('ui.fill_box');return;}
  busy(true);$('cards').innerHTML='';$('map').innerHTML='';$('livepanel').innerHTML='';$('qualitypanel').innerHTML='';shownCounts={};openScanning(tf('ui.starting',{n:fmtNum(total)}));
  $('status').textContent=tf('ui.starting',{n:fmtNum(total)});
  try{
    const r=await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({clues,deep:$('deep').checked,case_name:$('casename').value.trim()})});
    const d=await r.json();
    if(!r.ok){throw new Error(d.error||t('ui.problem'));}
    currentJob=d.id;poll(d.id);
  }catch(e){showView('scan');$('status').textContent=t('ui.error')+': '+e.message;busy(false);}
}
async function startPassword(){
  const target=$('pw').value;
  if(!target){$('status').textContent=t('ui.type_password');return;}
  busy(true);$('cards').innerHTML='';$('map').innerHTML='';openScanning(t('ui.checking_password'));setScanPct(30);
  $('status').textContent=t('ui.checking_password');
  try{
    const r=await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({type:'password',target,deep:false})});
    const d=await r.json(); if(!r.ok){throw new Error(d.error||t('ui.problem'));}
    poll(d.id);
  }catch(e){$('status').textContent=t('ui.error')+': '+e.message;busy(false);}
}
async function startPhoto(){
  const f=$('photofile').files[0];
  if(!f){$('status').textContent=t('ui.pick_photo');return;}
  busy(true);$('cards').innerHTML='';$('map').innerHTML='';openScanning(t('ui.reading_photo'));setScanPct(40);
  $('status').textContent=t('ui.reading_photo');
  try{
    const buf=await f.arrayBuffer();let bin='';const bytes=new Uint8Array(buf);
    for(let i=0;i<bytes.length;i+=32768){bin+=String.fromCharCode.apply(null,bytes.subarray(i,i+32768));}
    const r=await fetch('/api/photo',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:f.name,data:btoa(bin)})});
    const d=await r.json(); if(!r.ok){throw new Error(d.error||t('ui.problem'));}
    $('status').textContent=trBackend(stripEmoji(d.simple));show(d.groups);finishScanning();
  }catch(e){showView('scan');$('status').textContent=t('ui.error')+': '+e.message;clearInterval(scanTick);}
  busy(false);
}
async function poll(id){
  let d=null;
  try{
    const r=await fetch('/api/status?id='+encodeURIComponent(id));d=await r.json();
    if(!r.ok)throw new Error(d.error||'status');
  }catch(e){
    $('status').textContent=t('ui.waiting');
    if(!scanFinished)timer=setTimeout(()=>poll(id),1500);
    return;
  }
  const safe=fn=>{try{fn();}catch(e){console.error(e);}};
  safe(()=>{$('status').textContent=trBackend(stripEmoji(d.simple))+((d.notes&&d.notes.length)?' \u2014 '+stripEmoji(d.notes.join(' ')):'');$('bar').style.width=((d.done&&d.status!=='CANCELLED')?100:Math.min(99,d.percent||5))+'%';});
  safe(()=>renderLive(d));safe(()=>renderScanLive(d));
  if(d.done){
    busy(false);finishScanning(d);
    safe(()=>show(d.groups||d.live_groups||{}));
    safe(()=>drawMap(d));
    safe(()=>{if(d.quality)renderQuality(d.quality);});
    if(d.scan_id){safe(()=>{$('status').innerHTML+=' <b>'+esc(tf('ui.saved_case',{name:d.case_name||'',id:d.scan_id}))+'</b> '+'<button class="btn green" onclick="downloadExport('+d.scan_id+',\'pdf\')">PDF</button>'+'<button class="btn" onclick="downloadExport('+d.scan_id+',\'md\')">Markdown</button>';});
      safe(()=>loadCases());safe(()=>loadDashboard());safe(()=>loadScanPickers());}
    return;
  }
  safe(()=>{if(d.live_groups)show(d.live_groups);});
  safe(()=>{if(d.quality)renderQuality(d.quality);});
  timer=setTimeout(()=>poll(id),1500);
}
function stripEmoji(t){return String(t==null?'':t).replace(/[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}]/gu,'').replace(/\s{2,}/g,' ').trim();}
function normBadge(b){b=String(b||'');return b.replaceAll('ðŸŸ¢','🟢').replaceAll('ðŸŸ¡','🟡').replaceAll('ðŸ”´','🔴').replaceAll('ðŸ§©','🧩');}
function badgeHtml(b){b=normBadge(b);if(b.includes('🟢🟢'))return '<span class="dot g" title="'+esc(t('ui.extra_sure_title'))+'"></span><span class="dot g"></span> ';if(b.includes('🟢'))return '<span class="dot g" title="'+esc(t('ui.probably_title'))+'"></span> ';if(b.includes('🔴'))return '<span class="dot r" title="'+esc(t('ui.important_title'))+'"></span> ';if(b.includes('🟡'))return '<span class="dot y" title="'+esc(t('ui.maybe_title'))+'"></span> ';return '';}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function trFinding(x){
  x=String(x||'');if(LANG==='en'||!x)return x;
  const pre={'Breach summary':'breach.summary','Breach risk':'breach.risk','Exposed data':'breach.exposed','Password risk':'breach.password_risk','Valid number':'phone.valid','Country':'phone.country','Carrier (original)':'phone.carrier','Timezone':'phone.timezone','Line type':'phone.line_type','Formats':'phone.format','WhatsApp link':'phone.whatsapp','Telegram link':'phone.telegram','Signal link':'phone.signal','Spam/scam reports':'phone.spam','Exact number search':'phone.dork'};
  for(const k in pre){if(x.startsWith(k+':')||x.startsWith(k+' ('))return t(pre[k])+x.slice(k.length);}
  return x.replace('(not proof of account)','('+t('phone.not_proof')+')');
}

function profileCard(it){
  const p=it.profile||{};
  const host=String(it.link||'').replace(/^https?:\/\/(www\.)?/,'').split('/')[0];
  const name=p.fullname||p.name||p.display_name||host;
  const meta=[];
  const add=(label,v)=>{if(v!==undefined&&v!==null&&String(v).trim()&&String(v)!=='false')meta.push('<span>'+esc(label)+': '+esc(String(v).slice(0,60))+'</span>');};
  add(t('profile.username'),p.username);add(t('profile.location'),p.location);
  add(t('profile.joined'),p.created_at||p.joined||p.registration_date);
  add(t('profile.followers'),p.followers||p.followers_count);add(t('profile.following'),p.following||p.following_count);
  add(t('profile.posts'),p.posts||p.statuses_count||p.public_repos);
  add(t('profile.company'),p.company);add(t('profile.website'),p.website||p.url);
  if(p.verified===true||String(p.verified)==='true')meta.push('<span>'+esc(t('profile.verified'))+'</span>');
  const av=p.avatar||p.image||p.profile_image||'';
  return '<div class="profcard">'+(av?'<img src="'+esc(av)+'" alt="" loading="lazy" onerror="this.remove()">':'')
    +'<div><b>'+(it.link?'<a href="'+esc(it.link)+'" target="_blank">'+esc(name)+'</a>':esc(name))+'</b> <span class="foundby">'+esc(host)+'</span>'
    +((p.bio||p.description)?'<div class="profbio">'+esc(String(p.bio||p.description).slice(0,220))+'</div>':'')
    +(meta.length?'<div class="profmeta">'+meta.join('')+'</div>':'')
    +(it.foundby?'<div class="foundby">'+esc(t('ui.found_by'))+' '+esc(it.foundby)+'</div>':'')+'</div></div>';
}
function show(groups){
  groups=groups||{};lastGroups=groups;
  const icons={Person:'user',Risk:'target',Smart:'cpu',Profiles:'id',Accounts:'at',Emails:'mail',Websites:'globe',Breaches:'unlock',Info:'info',Other:'box',Clues:'puzzle',Links:'link',Photo:'camera'};
  let html='';
  for(const name of ['Person','Risk','Smart','Profiles','Clues','Accounts','Emails','Websites','Breaches','Photo','Links','Info','Other']){
    const items=groups[name]||[]; if(!items.length) continue;
    html+='<div class="card'+(name==='Person'?' person':'')+'"><h2>'+icSvg(icons[name]) +esc(t('ui.'+name.toLowerCase()))+'<span class="count">'+fmtNum(items.length)+'</span></h2><ul>';
    const lim=shownCounts[name]||200;
    for(const it of items.slice(0,lim)){
      if(name==='Profiles'&&it.profile){html+='<li>'+profileCard(it)+'</li>';continue;}
      html+='<li>'+badgeHtml(it.badge)+(it.link?'<a href="'+esc(it.link)+'" target="_blank">'+esc(trFinding(stripEmoji(it.text)))+'</a>':esc(trFinding(stripEmoji(it.text))))+(it.confidence?'<div class="foundby">'+esc(t('ui.confidence'))+': '+esc(it.confidence)+'</div>':'')+(it.foundby?'<div class="foundby">'+esc(t('ui.found_by'))+' '+esc(it.foundby)+'</div>':'')+(it.tech?'<details><summary>'+esc(t('ui.show_technical'))+'</summary><small>'+esc(it.tech)+'</small></details>':'')+'</li>';
    }
    html+='</ul>'+(items.length>lim?'<button class="btn" onclick="shownCounts[\''+name+'\']=(shownCounts[\''+name+'\']||200)+500;show(lastGroups)">'+esc(tf('ui.show_more',{n:fmtNum(items.length-lim)}))+'</button>':'')+'</div>';
  }
  $('cards').innerHTML=html||'<div class="card"><div class="empty">'+icSvg('search')+'<br><b>'+esc(t('ui.nothing_found'))+'</b><br>'+esc(t('ui.try_clue'))+'</div></div>';
}
function drawMap(d){
  const g=d.groups||{};let nodes=[];
  for(const name of ['Accounts','Emails','Websites','Clues']){
    for(const it of (g[name]||[]).slice(0,60)){nodes.push({text:it.text,link:it.link,badge:it.badge||'🟡'});}
  }
  nodes=nodes.slice(0,150); if(nodes.length<2){return;}
  const W=1100,H=640,cx=W/2,cy=H/2;let svg='<h2>'+icSvg('graph') +esc(t('ui.connection_map'))+'</h2><svg viewBox="0 0 '+W+' '+H+'">';
  nodes.forEach((n,i)=>{const a=2*Math.PI*i/nodes.length;const x=cx+Math.cos(a)*440,y=cy+Math.sin(a)*250;
    const dbl=normBadge(n.badge).includes('🟢🟢');
    svg+='<line x1="'+cx+'" y1="'+cy+'" x2="'+x+'" y2="'+y+'" stroke="'+(dbl?'rgba(46,230,168,.75)':'rgba(120,180,220,.22)')+'" stroke-width="'+(dbl?3:2)+'"/>';
    const label=esc(stripEmoji(String(n.text)).slice(0,26));
    const fill=dbl?'#2ee6a8':(normBadge(n.badge).includes('🟢')?'#2ee6a8':'#f5c04e');
    const circ='<circle cx="'+x+'" cy="'+y+'" r="'+(dbl?16:13)+'" fill="'+fill+'"'+(dbl?' stroke="#f0c040" stroke-width="3"':'')+'/><text x="'+x+'" y="'+(y-22)+'" fill="#fff" font-size="15" text-anchor="middle">'+label+'</text>';
    svg+=n.link?'<a href="'+esc(n.link)+'" target="_blank">'+circ+'</a>':circ;});
  const center=esc(stripEmoji(String(d.target||'YOU')).slice(0,40));
  svg+='<circle cx="'+cx+'" cy="'+cy+'" r="42" fill="#0e7490" stroke="#22d3ee" stroke-width="2"/><text x="'+cx+'" y="'+(cy+6)+'" fill="#fff" font-size="15" font-weight="bold" text-anchor="middle">'+center+'</text></svg>';
  $('map').innerHTML=svg;
}

// ---- OMNISCOPE v12 Case Manager UI ----
function showView(v){
  for(const x of ['dashboard','scan','scanning','results','cases','compare','reports','graph','ai','sources','privacy','settings']){
    $('view-'+x).style.display=(x===v?'block':'none');
  }
  document.querySelectorAll('#mainnav button').forEach(b=>b.classList.toggle('on',b.dataset.view===v));
  if(v==='dashboard')loadDashboard();
  if(v==='cases')loadCases();
  if(v==='compare'||v==='reports')loadScanPickers();
  if(v==='settings')loadSettings();
  if(v==='sources')loadSources();
  if(v==='privacy'){loadPrivacy();}
  if(v==='graph'||v==='ai')loadScanPickers();
  window.scrollTo(0,0);
}
document.querySelectorAll('#mainnav button').forEach(b=>b.onclick=()=>showView(b.dataset.view));
if(location.hash){const hv=location.hash.slice(1);if(['dashboard','scan','scanning','results','cases','compare','reports','graph','ai','sources','privacy','settings'].includes(hv))showView(hv);}
async function apiJson(url,opts){const r=await fetch(url,opts);const d=await r.json();if(!r.ok)throw new Error(d.error||t('ui.problem'));return d;}
async function loadDashboard(){
  try{const cases=await apiJson('/api/cases?sort=newest');
    const scans=cases.reduce((a,c)=>a+c.scan_count,0),finds=cases.reduce((a,c)=>a+c.findings,0),acc=cases.reduce((a,c)=>a+c.accounts,0);
    const latestQ=(cases.find(c=>c.quality&&c.quality.score!=null)||{}).quality;$('dashstats').innerHTML='<div class="stat"><b>'+fmtNum(cases.length)+'</b>'+esc(t('ui.cases_stat'))+'</div><div class="stat"><b>'+fmtNum(scans)+'</b>'+esc(t('ui.scans_saved'))+'</div><div class="stat"><b>'+fmtNum(acc)+'</b>'+esc(t('ui.accounts_found'))+'</div><div class="stat"><b>'+fmtNum(finds)+'</b>'+esc(t('ui.findings_stat'))+'</div>'+(latestQ?'<div class="stat"><b>'+fmtNum(latestQ.score)+'/100</b>'+esc(t('ui.investigation_quality'))+'</div>':'');
    $('dashcases').innerHTML=cases.length?caseTable(cases.slice(0,5)):'<div class="empty">'+esc(t('ui.no_cases_scan'))+'</div>';
  }catch(e){$('dashcases').textContent=t('ui.error')+': '+e.message;}
}
function caseTable(cases){
  let h='<table><tr><th>'+esc(t('ui.case'))+'</th><th>'+esc(t('ui.updated'))+'</th><th>'+esc(t('ui.scans'))+'</th><th>'+esc(t('ui.clues'))+'</th><th>'+esc(t('ui.accounts'))+'</th><th>'+esc(t('ui.websites'))+'</th><th>'+esc(t('ui.findings_stat'))+'</th><th></th></tr>';
  for(const c of cases){h+='<tr><td><b>'+esc(c.name)+'</b><br><small>'+esc(t('ui.created'))+' '+esc(fmtDate(c.created_at))+'</small></td><td>'+esc(fmtDate(c.updated_at))+'</td><td>'+fmtNum(c.scan_count)+'</td><td>'+fmtNum(c.clues)+'</td><td>'+fmtNum(c.accounts)+'</td><td>'+fmtNum(c.websites)+'</td><td>'+fmtNum(c.findings)+'</td>'
    +'<td><button class="btn green" onclick="openCase('+c.id+')">'+esc(t('ui.open'))+'</button>'
    +'<button class="btn grey" onclick="renameCase('+c.id+',\''+esc(c.name).replace(/'/g,"\\'")+'\')">'+esc(t('ui.rename'))+'</button>'
    +'<button class="btn red" onclick="deleteCase('+c.id+',\''+esc(c.name).replace(/'/g,"\\'")+'\')">'+esc(t('ui.delete'))+'</button></td></tr>';}
  return h+'</table>';
}
async function loadCases(){
  try{const q=encodeURIComponent($('casesearch').value||''),s=$('casesort').value;
    const cases=await apiJson('/api/cases?search='+q+'&sort='+s);
    $('caselist').innerHTML=cases.length?caseTable(cases):'<div class="empty">'+esc(t('ui.no_cases_found'))+'</div>';
  }catch(e){$('caselist').textContent=t('ui.error')+': '+e.message;}
}
async function createCase(){
  const name=$('newcasename').value.trim(); if(!name){await omniAlert(t('ui.type_case_name'));return;}
  try{await apiJson('/api/cases',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});
    $('newcasename').value='';$('casename').value=name;loadCases();loadDashboard();
  }catch(e){await omniAlert(e.message,'error');}
}
async function renameCase(id,old){
  const name=await omniPrompt(t('ui.new_case_name_prompt'),old); if(!name)return;
  try{await apiJson('/api/cases/'+id+'/rename',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});loadCases();loadDashboard();}
  catch(e){await omniAlert(e.message,'error');}
}
async function deleteCase(id,name){
  if(!await omniConfirm(tf('ui.delete_case_confirm',{name:name}),{danger:true,confirmText:t('ui.delete')}))return;
  try{await apiJson('/api/cases/'+id+'/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    $('casedetail').innerHTML='';loadCases();loadDashboard();loadScanPickers();}
  catch(e){await omniAlert(e.message,'error');}
}
async function openCase(id){
  showView('cases');
  try{const d=await apiJson('/api/cases/'+id);
    let h='<h3>'+esc(d.case.name)+'</h3>';
    if(!d.scans.length)h+='<p>'+esc(t('ui.no_scans_case'))+'</p>';
    h+='<table><tr><th>'+esc(t('ui.scan'))+'</th><th>'+esc(t('ui.date'))+'</th><th>'+esc(t('ui.clues'))+'</th><th>'+esc(t('ui.findings_stat'))+'</th><th>'+esc(t('ui.deep'))+'</th><th></th></tr>';
    for(const s of d.scans){h+='<tr><td>#'+s.id+'</td><td>'+esc(fmtDate(s.started_at))+'<br><small>'+fmtNum(s.duration_s)+'s</small></td><td>'
      +esc((s.clues||[]).map(c=>c.kind+': '+c.target).join(' + '))+'</td><td>'+((s.counts||{}).findings||0)+((s.quality&&s.quality.score!=null)?'<br><small>'+esc(t('ui.quality'))+' '+fmtNum(s.quality.score)+'/100</small>':'')+'</td><td>'+(s.deep?t('ui.on'):t('ui.off'))+'</td>'
      +'<td><button class="btn green" onclick="openScan('+s.id+')">'+esc(t('ui.open_results'))+'</button>'
      +'<button class="btn" onclick="downloadExport('+s.id+',\'pdf\')">PDF</button>'
      +'<button class="btn grey" onclick="downloadExport('+s.id+',\'md\')">MD</button></td></tr>';}
    $('casedetail').innerHTML=h+'</table>';
  }catch(e){$('casedetail').textContent=t('ui.error')+': '+e.message;}
}
async function openScan(id){
  try{const s=await apiJson('/api/scans/'+id);
    shownCounts={};show(s.groups);renderQuality(s.quality);
    drawMap({groups:s.groups,target:(s.clues||[]).map(c=>c.target).join(' + ')});
    $('status').innerHTML='Case <b>'+esc(s.case_name)+'</b> · scan #'+s.id+' · '+esc(fmtDate(s.started_at))
      +((s.notes&&s.notes.length)?'<br><span class="warn">'+esc(stripEmoji(s.notes.join(' ')))+'</span>':'');
    showView('results');
  }catch(e){await omniAlert(e.message,'error');}
}
async function loadScanPickers(){
  try{const scans=await apiJson('/api/scans');
    const opts=scans.map(s=>'<option value="'+s.id+'">#'+s.id+' · '+esc(s.case_name)+' · '+esc(fmtDate(s.started_at))+' · '
      +esc((s.clues||[]).map(c=>c.target).join(' + '))+'</option>').join('');
    $('cmp-a').innerHTML=opts;$('cmp-b').innerHTML=opts;$('reportscan').innerHTML=opts;$('graphscan').innerHTML=opts;$('aiscan').innerHTML=opts;
    if(scans.length>1)$('cmp-a').selectedIndex=1;
  }catch(e){}
}
function cmpList(title,items){
  if(!items.length)return '';
  let h='<h3>'+title+' ('+items.length+')</h3><ul>';
  for(const it of items.slice(0,500)){h+='<li>'+badgeHtml(it.badge)+(it.link?'<a href="'+esc(it.link)+'" target="_blank">'+esc(stripEmoji(it.text))+'</a>':esc(stripEmoji(it.text)))
    +' <span class="foundby">'+esc(it.group_name)+' · '+esc(it.change||'')+'</span></li>';}
  return h+'</ul>';
}
async function runCompare(){
  const a=$('cmp-a').value,b=$('cmp-b').value;
  if(!a||!b||a===b){$('cmpresult').textContent=t('ui.pick_two_scans');return;}
  $('cmpresult').textContent=t('ui.comparing');
  try{const d=await apiJson('/api/compare?a='+a+'&b='+b);
    $('cmpresult').innerHTML='<p>'+esc(t('ui.new'))+' <b>'+fmtNum(d.new.length)+'</b> · '+esc(t('ui.removed'))+' <b>'+fmtNum(d.removed.length)
      +'</b> · '+esc(t('ui.unchanged'))+' <b>'+fmtNum(d.unchanged.length)+'</b> · '+esc(t('ui.confidence_changed'))+' <b>'+fmtNum(d.confidence_changed.length)
      +'</b> · '+esc(t('ui.unavailable_blocked'))+' <b>'+fmtNum(d.unavailable.length)+'</b></p>'
      +cmpList(t('ui.new_findings'),d.new)+cmpList(t('ui.removed_findings'),d.removed)
      +cmpList(t('ui.confidence_changed'),d.confidence_changed)
      +cmpList(t('ui.not_proof_unavailable'),d.unavailable)
      +cmpList(t('ui.unchanged'),d.unchanged);
  }catch(e){$('cmpresult').textContent=t('ui.error')+': '+e.message;}
}
function downloadExport(id,fmt){window.location='/api/export?scan_id='+id+'&format='+fmt;}
function exportScan(fmt){const id=$('reportscan').value;if(id)downloadExport(id,fmt);}
async function loadSettings(){
  try{const cases=await apiJson('/api/cases?sort=newest');const bc=$('backup-cases');if(bc)bc.innerHTML=cases.map(c=>'<option value="'+c.id+'">'+esc(c.name)+'</option>').join('');}catch(e){}
  try{const s=await apiJson('/api/settings');
    $('set-deep').checked=s.deep_default==='1';$('set-maigret').checked=s.maigret_all==='1';
    $('deep').checked=s.deep_default==='1';
  }catch(e){}
}
async function saveSettings(){
  try{await apiJson('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({deep_default:$('set-deep').checked?'1':'0',maigret_all:$('set-maigret').checked?'1':'0'})});
    $('deep').checked=$('set-deep').checked;await omniAlert(t('ui.settings_saved'),'success');
  }catch(e){await omniAlert(e.message,'error');}
}
async function cancelScan(){
  if(!currentJob||scanFinished)return;
  $('scanstage').textContent=t('ui.cancelling');$('status').textContent=t('ui.cancelling');
  try{await apiJson('/api/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:currentJob})});}catch(e){}
  busy(false);finishScanning({status:'CANCELLED'});
  if(lastStatus&&(lastStatus.live_groups||lastStatus.groups)){try{show(lastStatus.groups||lastStatus.live_groups);}catch(e){}}
}
$('scancancel').onclick=cancelScan;
$('cancelbtn').onclick=async()=>{
  if(!currentJob)return;
  try{await apiJson('/api/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:currentJob})});
    $('status').textContent=t('ui.cancelling');}catch(e){}
};

// ---- OMNISCOPE v13 UI ----
let graphData=null;
async function loadSources(){
  try{const d=await apiJson('/api/sources');
    $('sourcelist').innerHTML='<table><tr><th>'+esc(t('ui.engine'))+'</th><th>'+esc(t('ui.checks'))+'</th><th>'+esc(t('ui.free_maintained'))+'</th><th>'+esc(t('ui.limits'))+'</th></tr>'
    +d.map(x=>'<tr><td><b><a href="'+esc(x.url)+'" target="_blank">'+esc(x.name)+'</a></b><br><small>'+esc(x.kind)+'</small></td><td>'+esc(x.checks)+'</td><td>'+esc(x.free)+'<br>'+esc(x.maintained)+'</td><td>'+esc(x.limits)+'</td></tr>').join('')+'</table>';
  }catch(e){$('sourcelist').textContent=t('ui.error')+': '+e.message;}
}
async function loadGraph(){
  const id=$('graphscan').value; if(!id){$('graphbox').textContent=t('ui.run_scan_first');return;}
  $('graphbox').textContent=t('ui.loading_graph');
  try{graphData=await apiJson('/api/graph?scan_id='+id);renderGraph();}
  catch(e){$('graphbox').textContent=t('ui.error')+': '+e.message;}
}
function renderGraph(){
  if(!graphData)return;
  const typeFilter=$('graphfilter').value, cf=$('graphconf').value;
  let nodes=graphData.nodes.filter(n=>(!typeFilter||n.type===typeFilter)&&(!cf||String(n.evidence).toLowerCase().includes(cf)||n.type==='clue'));
  const ids=new Set(nodes.map(n=>n.id));
  const edges=graphData.edges.filter(e=>ids.has(e.from)&&ids.has(e.to));
  nodes=nodes.slice(0,150);
  const W=1100,H=640,cx=W/2,cy=H/2,pos={};
  const clues=nodes.filter(n=>n.type==='clue'), rest=nodes.filter(n=>n.type!=='clue');
  clues.forEach((n,i)=>{pos[n.id]=[cx+(i-(clues.length-1)/2)*170,cy];});
  rest.forEach((n,i)=>{const a=2*Math.PI*i/Math.max(1,rest.length);pos[n.id]=[cx+Math.cos(a)*450,cy+Math.sin(a)*255];});
  let svg='<svg viewBox="0 0 '+W+' '+H+'">';
  for(const e of edges){if(!pos[e.from]||!pos[e.to])continue;
    svg+='<line x1="'+pos[e.from][0]+'" y1="'+pos[e.from][1]+'" x2="'+pos[e.to][0]+'" y2="'+pos[e.to][1]+'" stroke="rgba(46,230,168,.6)" stroke-width="1.5" opacity="0.55"/>';}
  window._gnodes={};
  for(const n of nodes){window._gnodes[n.id]=n;const p=pos[n.id];if(!p)continue;
    const fill=n.type==='clue'?'#22d3ee':(normBadge(n.badge).includes('🟢')?'#2ee6a8':(normBadge(n.badge)==='🔴'?'#fb5e6b':'#f5c04e'));
    svg+='<g style="cursor:pointer" onclick="nodeEvidence(\''+n.id.replace(/'/g,"\\'")+'\')">'
      +'<circle cx="'+p[0]+'" cy="'+p[1]+'" r="'+(n.type==='clue'?30:14)+'" fill="'+fill+'"/>'
      +'<text x="'+p[0]+'" y="'+(p[1]-20)+'" fill="#fff" font-size="13" text-anchor="middle">'+esc(stripEmoji(String(n.label)).slice(0,26))+'</text></g>';}
  $('graphbox').innerHTML=svg+'</svg><p>'+esc(tf('ui.nodes_connections',{n:fmtNum(nodes.length),e:fmtNum(edges.length)}))+'</p>';
}
function nodeEvidence(id){
  const n=(window._gnodes||{})[id]; if(!n)return;
  let expand='';
  const m=String(n.id).match(/^clue:(\w+):(.+)$/);
  if(m)expand='<button class="btn green" onclick="expandClue(\''+m[1]+'\',\''+esc(m[2]).replace(/'/g,"\\'")+'\')">'+esc(t('ui.expand_scan_clue'))+'</button>';
  else if(n.link)expand='<a class="btn" href="'+esc(n.link)+'" target="_blank">'+esc(t('ui.open_link'))+'</a>';
  $('evidence').innerHTML='<h3 style="font-size:24px">'+esc(n.badge||'')+' '+esc(n.label)+'</h3>'
    +'<p>'+esc(t('ui.type'))+': '+esc(n.type)+'<br>'+esc(t('ui.discovered'))+': '+esc(n.discovered_at?fmtDate(n.discovered_at):t('ui.this_scan'))+'<br>'+esc(stripEmoji(n.evidence||''))+'</p>'+expand;
}
function expandClue(kind,val){
  showView('scan');
  if($('clue-'+kind)){$('clue-'+kind).value=val;addChip(kind);}
  $('status').textContent=tf('ui.clue_added',{kind:kind,val:val});
}
async function askAI(q){
  const id=$('aiscan').value; const question=q||$('aiq').value.trim();
  if(!id){$('aianswer').textContent=t('ui.run_scan_first');return;}
  if(!question){$('aianswer').textContent=t('ui.type_question');return;}
  $('aianswer').textContent=t('ui.ai_reading');
  try{const d=await apiJson('/api/ai',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({scan_id:Number(id),question})});
    $('aianswer').textContent=d.answer+'\n\n— '+d.model+' · '+fmtNum(d.evidence_count)+' '+t('ui.evidence_lines');
  }catch(e){$('aianswer').textContent=t('ui.error')+': '+e.message;}
}
async function loadPrivacy(){
  try{const s=await apiJson('/api/settings');$('set-photoclean').checked=s.photo_cleanup!=='0';
    const cases=await apiJson('/api/cases?sort=newest');
    $('privcase').innerHTML=cases.map(c=>'<option value="'+c.id+'">'+esc(c.name)+(c.encrypted?' · '+t('ui.encrypted'):'')+'</option>').join('');
  }catch(e){$('privmsg').textContent=t('ui.error')+': '+e.message;}
}
async function savePrivacy(){
  try{await apiJson('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({photo_cleanup:$('set-photoclean').checked?'1':'0'})});
    $('privmsg').textContent=t('ui.privacy_saved');}catch(e){$('privmsg').textContent=t('ui.error')+': '+e.message;}
}
async function cleanupPhotos(){
  if(!await omniConfirm(t('ui.delete_photos_confirm'),{danger:true,confirmText:t('ui.delete')}))return;
  try{const d=await apiJson('/api/privacy/cleanup-photos',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    $('privmsg').textContent=tf('ui.deleted_photos',{n:fmtNum(d.removed)});}catch(e){$('privmsg').textContent=t('ui.error')+': '+e.message;}
}
async function encryptCase(){
  const id=$('privcase').value,pw=$('privpw').value;
  if(!id||!pw){$('privmsg').textContent=t('ui.pick_case_password');return;}
  if(!await omniConfirm(t('ui.encrypt_confirm'),{danger:true,confirmText:t('ui.encrypt_case')}))return;
  try{await apiJson('/api/cases/'+id+'/encrypt',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
    $('privpw').value='';$('privmsg').textContent=t('ui.case_encrypted');loadPrivacy();loadCases();loadDashboard();}
  catch(e){$('privmsg').textContent=t('ui.error')+': '+e.message;}
}
async function decryptCase(){
  const id=$('privcase').value,pw=$('privpw').value;
  if(!id||!pw){$('privmsg').textContent=t('ui.pick_case_password');return;}
  try{const d=await apiJson('/api/cases/'+id+'/decrypt',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
    $('privpw').value='';$('privmsg').textContent=tf('ui.decrypted_restored',{n:fmtNum(d.restored)});loadPrivacy();loadCases();loadDashboard();loadScanPickers();}
  catch(e){$('privmsg').textContent=t('ui.error')+': '+e.message;}
}

// ---- OMNISCOPE v14: i18n, live results, quality, backup ----
let I18N={},I18N_EN={},LANG='en';
const LANGS=[['en','English'],['ar','العربية'],['he','עברית'],['es','Español'],['fr','Français'],['de','Deutsch'],['pt','Português'],['pt-BR','Português (Brasil)'],['it','Italiano'],['nl','Nederlands'],['pl','Polski'],['ru','Русский'],['tr','Türkçe'],['ja','日本語'],['ko','한국어'],['zh-CN','简体中文'],['zh-TW','繁體中文'],['hi','हिन्दी'],['id','Bahasa Indonesia'],['uk','Українська']];
const TALIAS={live_results:'live.results',stage:'live.stage',elapsed:'live.elapsed',findings:'live.findings',accounts:'results.accounts',websites:'results.websites',engine:'ui.engine',status:'ui.status',started:'ui.started',finished:'ui.finished',error:'ui.error',quality_score:'quality.score',quality_note:'ui.quality_note',strengths:'quality.strengths',weaknesses:'quality.weaknesses',next_steps:'quality.next_steps',select_cases:'ui.select_cases',choose_backup:'ui.choose_backup',backup_done:'ui.backup_done',restore_done:'ui.restore_done',restore_confirm:'ui.restore_confirm',backup_preview:'ui.backup_preview',waiting:'live.waiting',running:'live.running',completed:'live.completed',failed:'live.failed',timed_out:'live.timed_out',cancelled:'live.cancelled',independent_sources:'quality.independent_sources',reliability:'quality.reliability',confirmed:'quality.confirmed',unverified:'quality.unverified',contradictions:'quality.contradictions',missing:'quality.missing',freshness:'quality.freshness',provenance:'quality.provenance'};
function t(k){k=TALIAS[k]||k;return I18N[k]||I18N_EN[k]||k;}
function tf(k,vars){let x=t(k);for(const v in (vars||{}))x=x.replaceAll('{'+v+'}',String(vars[v]));return x;}
function fmtNum(n){try{return new Intl.NumberFormat(LANG).format(n);}catch(e){return String(n);}}
function fmtDate(v){const d=new Date(String(v).replace(' ','T'));if(isNaN(d))return v;try{return new Intl.DateTimeFormat(LANG,{dateStyle:'medium',timeStyle:'short'}).format(d);}catch(e){return v;}}
const ORIG=new WeakMap(),ORIG_PH=new WeakMap(),ORIG_TI=new WeakMap();
let lastLive=null,lastQuality=null,langSeq=0;
const DYN_IDS=new Set(['dashstats','dashcases','caselist','casedetail','cmpresult','sourcelist','graphbox','evidence','aianswer','cards','map','livepanel','qualitypanel','status','backupmsg','privmsg','scanlive','scanfindings','scanstage']);
function inDynamic(el){for(let n=el;n&&n!==document.body;n=n.parentElement){if(n.id&&(DYN_IDS.has(n.id)||n.id.startsWith('chips-')))return true;if(n.dataset&&n.dataset.noI18n!==undefined)return true;}return false;}
function applyI18n(){
  document.documentElement.lang=LANG;
  document.documentElement.dir=(LANG==='ar'||LANG==='he')?'rtl':'ltr';
  const rev={};
  for(const k of Object.keys(I18N_EN).sort((a,b)=>(b.startsWith('ui.')-a.startsWith('ui.'))))rev[I18N_EN[k]]=k;
  const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT,{acceptNode:n=>{
    const pn=n.parentElement;if(!pn||pn.closest('script,style')||inDynamic(pn))return NodeFilter.FILTER_REJECT;return NodeFilter.FILTER_ACCEPT;}});
  const nodes=[];while(walker.nextNode())nodes.push(walker.currentNode);
  for(const n of nodes){
    if(!ORIG.has(n))ORIG.set(n,n.nodeValue);
    const raw=ORIG.get(n),trim=raw.trim();
    n.nodeValue=(rev[trim]&&I18N[rev[trim]])?raw.replace(trim,I18N[rev[trim]]):raw;
  }
  document.querySelectorAll('[placeholder]').forEach(el=>{
    if(!ORIG_PH.has(el))ORIG_PH.set(el,el.placeholder);
    const orig=ORIG_PH.get(el),k=rev[orig];
    if(k&&I18N[k])el.placeholder=I18N[k];
    else if(orig.startsWith('example: '))el.placeholder=t('ui.example')+': '+orig.slice(9);
    else el.placeholder=orig;
  });
  document.querySelectorAll('[title]').forEach(el=>{
    if(inDynamic(el))return;
    if(!ORIG_TI.has(el))ORIG_TI.set(el,el.title);
    const orig=ORIG_TI.get(el),k=rev[orig];el.title=(k&&I18N[k])?I18N[k]:orig;
  });
  const LTR_IDS=['clue-username','clue-email','clue-phone','clue-website','clue-ip','pw','backup-pw','restore-pw','privpw'];
  document.querySelectorAll('input,select,textarea').forEach(el=>el.classList.toggle('ltr',LTR_IDS.includes(el.id)));
  document.querySelectorAll('a,code').forEach(el=>el.classList.add('ltr'));
}
function trBackend(x){
  x=String(x||'');if(LANG==='en'||!x)return x;
  const exact={'Scanning clues':'ui.stage_scanning','Live results':'ui.stage_live','Completed':'ui.stage_completed','Cancelled':'ui.stage_cancelled','Starting…':'ui.starting_dots','Working…':'ui.working','Deep Scan following new clues… wait':'ui.deep_following','Checking leaked passwords safely…':'ui.checking_passwords','Making name search links…':'ui.name_links','Checking IP place + owner…':'ui.ip_check','OMNISCOPE starting…':'ui.starting_omni','2 detectives checking: Maigret + Sherlock… wait':'ui.detectives','Checking email: Holehe… wait':'ui.email_check','Checking phone: carrier, messaging, spam, accounts… wait':'ui.phone_check','Finding hidden doors + emails: crt.sh + Subfinder + theHarvester… wait':'ui.website_check','OMNISCOPE finishing…':'ui.finishing','Checking breaches + stealer logs…':'ui.breaches_check','WhatsMyName verifying accounts…':'ui.wmn_verify','Profile reader opening public profiles…':'ui.profile_reader','Cancelled. Tools already running finish in background, nothing saved.':'ui.cancelled_msg'};
  if(exact[x])return t(exact[x]);
  let m=x.match(/^Done! Found (\d+) things$/);if(m)return tf('ui.done_found',{n:fmtNum(+m[1])});
  m=x.match(/^Deep Scan following (\d+) new clue\(s\)… wait$/);if(m)return tf('ui.deep_following_n',{n:fmtNum(+m[1])});
  m=x.match(/^Problem, try again: (.*)$/);if(m)return tf('ui.problem_try',{e:m[1]});
  return x;
}
function trQualityLabel(q){
  const map={'Very Weak Evidence':'quality.very_weak','Limited Evidence':'quality.limited','Moderate Evidence':'quality.moderate','Strong Evidence':'quality.strong','Very Strong Evidence':'quality.very_strong'};
  return map[q.label]?t(map[q.label]):(q.label||'');
}
function trQuality(x){
  x=String(x||'');if(LANG==='en'||!x)return x;
  const rules=[
   [/^(\d+) independent source famil(?:y|ies) \(([^)]*)\) from ([^;]+); (\d+) tool\(s\) = ([\d.]+) effective sources\. Maigret\/Sherlock\/WhatsMyName share the username-site family, so they corroborate a little \(\+0\.25 each\) but do not count as independent sources\.$/,'quality.q_ind',['n','families','from','tools','eff']],
   [/^No source family recorded:.*$/,'quality.q_ind_none',[]],
   [/^Mean reliability ([\d.]+) across families \(([^)]*)\)\..*$/,'quality.q_rel',['rel','families']],
   [/^No identified source family, so reliability is unknown\.$/,'quality.q_rel_none',[]],
   [/^(\d+) of (\d+) evidence finding\(s\) confirmed .*$/,'quality.q_conf',['n','total']],
   [/^No evidence findings to confirm\.$/,'quality.q_conf_none',[]],
   [/^(\d+) of (\d+) finding\(s\) rest on a single tool.*\((\d+) more are probable.*$/,'quality.q_unv',['n','total','p']],
   [/^No evidence findings; nothing is verified\.$/,'quality.q_unv_none',[]],
   [/^(\d+) contradicted\/conflicting result\(s\) against (\d+) evidence finding\(s\).*$/,'quality.q_contra',['n','total']],
   [/^No evidence findings, so there is nothing to contradict yet\.$/,'quality.q_contra_none',[]],
   [/^(\d+) note\(s\) report rate limits.*affecting ~(\d+) source famil(?:y|ies) of (\d+) attempted\..*$/,'quality.q_missing',['n','a','t']],
   [/^No engines recorded, so coverage is unknown.*$/,'quality.q_missing_none',[]],
   [/^No rate-limit\/timeout\/block notes.*$/,'quality.q_missing_complete',[]],
   [/^Scan started ([\d-]+) \((\d+) day\(s\) ago\)\.(.*)$/,'quality.q_fresh',['date','days']],
   [/^No scan date and no profile joined dates recorded\.$/,'quality.q_fresh_none',[]],
   [/^Scan date not recorded, so recency cannot be judged\.(.*)$/,'quality.q_fresh_unknown',[]],
   [/^(\d+)\/(\d+) findings name their tool\(s\), (\d+)\/\d+ carry a link; (\d+) clue\(s\) and (\d+) engine\(s\) recorded\.$/,'quality.q_prov',['a','total','b','c','e']],
   [/^No findings; only (\d+) clue\(s\) \/ (\d+) engine\(s\) recorded\.$/,'quality.q_prov_none',['c','e']],
   [/^(\d+) independent source families agree \(([^)]*)\)\.$/,'quality.s_families',['n','families']],
   [/^Two independent source families.*$/,'quality.s_two',[]],
   [/^(\d+) confirmed finding\(s\).*$/,'quality.s_confirmed',['n']],
   [/^Complete coverage:.*$/,'quality.s_coverage',[]],
   [/^Recent scan \(within 30 days\)\.$/,'quality.s_recent',[]],
   [/^Every finding names the tool.*$/,'quality.s_provenance',[]],
   [/^No evidence findings at all\.$/,'quality.w_none',[]],
   [/^Only one independent source family.*$/,'quality.w_one_family',[]],
   [/^(\d+) unverified single-tool finding\(s\).*$/,'quality.w_unverified',['n']],
   [/^(\d+) contradicted\/conflicting result\(s\) need resolving\.$/,'quality.w_contra',['n']],
   [/^Coverage gaps from rate limits.*$/,'quality.w_gaps',[]],
   [/^Scan date not recorded; freshness unknown\.$/,'quality.w_no_date',[]],
   [/^Scan is over 90 days old.*$/,'quality.w_old',[]],
   [/^(\d+) finding\(s\) lack tool provenance\.$/,'quality.w_no_prov',['n']],
   [/^Add another clue kind.*$/,'quality.n_add_clue',[]],
   [/^Add an email clue:.*$/,'quality.n_add_email',[]],
   [/^Read the top profiles directly.*$/,'quality.n_read_profiles',[]],
   [/^Open the unverified profile links.*$/,'quality.n_open_unverified',[]],
   [/^Manually check each contradicted.*$/,'quality.n_check_contra',[]],
   [/^Re-run later \(rate limits reset\).*$/,'quality.n_rerun',[]],
   [/^Re-scan to refresh stale results\.$/,'quality.n_rescan',[]],
   [/^Export the report; re-scan in a month.*$/,'quality.n_export',[]],
  ];
  for(const [re,key,names] of rules){const m=x.match(re);if(m){const vars={};names.forEach((nm,i)=>vars[nm]=m[i+1]);
    let out=tf(key,vars);
    const jm=x.match(/(\d+) profile joined date\(s\) found; oldest ([\d-]+)/);
    if(jm&&(key==='quality.q_fresh'||key==='quality.q_fresh_unknown'))out+=' '+tf('quality.q_joined',{n:jm[1],date:jm[2]});
    return out;}}
  return x;
}
async function setLanguage(lang,save){
  if(!LANGS.some(x=>x[0]===lang))lang='en';
  const seq=++langSeq;LANG=lang;
  let en={},loc={};
  try{en=await apiJson('/translations/en.json');}catch(e){}
  try{loc=lang==='en'?en:await apiJson('/translations/'+lang+'.json');}catch(e){loc=en;}
  if(seq!==langSeq)return;
  I18N_EN=en;I18N=loc;
  const sel=$('set-language');if(sel)sel.value=lang;
  try{localStorage.setItem('omniscope-lang',lang);}catch(e){}
  if(save){try{await apiJson('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({language:lang})});}catch(e){}}
  applyI18n();updateFileLabels();
  loadDashboard();loadCases();loadScanPickers();loadSettings();loadPrivacy();
  if($('sourcelist').querySelector('table'))loadSources();
  if(graphData)renderGraph();
  if(lastGroups)show(lastGroups);
  if(lastQuality)renderQuality(lastQuality);
  if(lastLive)renderLive(lastLive);
}
async function initLanguage(){
  const sel=$('set-language');
  if(sel)sel.innerHTML=LANGS.map(x=>'<option value="'+x[0]+'">'+x[1]+'</option>').join('');
  let lang=new URLSearchParams(location.search).get('lang')||'';try{if(!lang)lang=localStorage.getItem('omniscope-lang')||'';}catch(e){}
  if(!lang){try{const s=await apiJson('/api/settings');lang=s.language||'';}catch(e){}}
  if(!lang){const nav=(navigator.language||'en');lang=LANGS.some(x=>x[0]===nav)?nav:(LANGS.some(x=>x[0]===nav.split('-')[0])?nav.split('-')[0]:'en');}
  await setLanguage(lang,false);
}
function renderLive(d){
  const el=$('livepanel');if(!el)return;
  const engines=d.engines||[];
  if(!engines.length&&d.done){el.innerHTML='';return;}
  const counts=d.live_counts||{};
  let h='<div class="panel"><h2>'+esc(t('live_results'))+'</h2><p>'+esc(t('stage'))+': '+esc(trBackend(d.stage||''))+
    ' · '+esc(t('elapsed'))+': '+fmtNum(d.elapsed_s||0)+'s · '+esc(t('findings'))+': '+fmtNum(counts.findings||0)+
    ' · '+esc(t('accounts'))+': '+fmtNum(counts.accounts||0)+' · '+esc(t('websites'))+': '+fmtNum(counts.websites||0)+'</p>';
  h+='<table class="engines"><tr><th>'+esc(t('engine'))+'</th><th>'+esc(t('status'))+'</th><th>'+esc(t('started'))+'</th><th>'+esc(t('finished'))+'</th><th>'+esc(t('findings'))+'</th><th>'+esc(t('error'))+'</th></tr>';
  for(const e of engines){h+='<tr><td>'+esc(e.name)+'</td><td class="st-'+esc(e.status)+'">'+esc(t(e.status)||e.status)+'</td><td>'+esc(e.started||'')+'</td><td>'+esc(e.finished||'')+'</td><td>'+fmtNum(e.findings||0)+'</td><td>'+esc(e.error||'')+'</td></tr>';}
  el.innerHTML=h+'</table></div>';lastLive=d;
}
function renderQuality(q){
  const el=$('qualitypanel');if(!el)return;
  if(!q||q.score==null){el.innerHTML='';return;}
  let h='<div class="panel"><h2>'+esc(t('quality_score'))+'</h2><div class="qscore">'+fmtNum(q.score)+'/100</div><b>'+esc(trQualityLabel(q))+'</b>'+
    '<div class="qbar"><i style="width:'+Math.max(0,Math.min(100,q.score))+'%"></i></div>'+
    '<p>'+esc(t('quality_note'))+' ('+esc(q.algorithm_version||'')+')</p>';
  for(const k in (q.breakdown||{})){const d=q.breakdown[k];
    h+='<details><summary>'+esc(t(k)||k)+': '+fmtNum(d.points)+'/'+fmtNum(d.max)+'</summary><p>'+esc(trQuality(d.explanation||''))+'</p>'+
      ((d.finding_refs||[]).length?'<ul>'+d.finding_refs.slice(0,20).map(r=>'<li>'+esc(typeof r==='string'?r:((r.group?r.group+': ':'')+(r.text||JSON.stringify(r))))+'</li>').join('')+'</ul>':'')+'</details>';}
  for(const [key,label] of [['strengths','strengths'],['weaknesses','weaknesses'],['next_steps','next_steps']]){
    if((q[key]||[]).length)h+='<h3>'+esc(t(label))+'</h3><ul>'+q[key].map(x=>'<li>'+esc(trQuality(x))+'</li>').join('')+'</ul>';}
  el.innerHTML=h+'</div>';lastQuality=q;
}
let restoreData=null;
async function fileB64(f){const buf=await f.arrayBuffer();let bin='';const b=new Uint8Array(buf);
  for(let i=0;i<b.length;i+=32768)bin+=String.fromCharCode.apply(null,b.subarray(i,i+32768));return btoa(bin);}
async function downloadBackup(selected){
  const ids=selected?[...$('backup-cases').selectedOptions].map(o=>Number(o.value)):null;
  if(selected&&!ids.length){$('backupmsg').textContent=t('select_cases');return;}
  try{const r=await fetch('/api/backup',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({case_ids:ids,password:$('backup-pw').value||null})});
    if(!r.ok){const d=await r.json();throw new Error(d.error||t('ui.problem'));}
    const blob=await r.blob();const a=document.createElement('a');
    a.href=URL.createObjectURL(blob);a.download='omniscope-backup.zip';a.click();
    $('backupmsg').textContent=t('backup_done');}catch(e){$('backupmsg').textContent=t('ui.error')+': '+e.message;}
}
async function validateRestore(){
  const f=$('restore-file').files[0];if(!f){$('backupmsg').textContent=t('choose_backup');return;}
  restoreData=await fileB64(f);
  try{const d=await apiJson('/api/backup/validate',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({data:restoreData,password:$('restore-pw').value||null})});
    $('backupmsg').innerHTML='<b>'+esc(t('backup_preview'))+'</b><pre>'+esc(JSON.stringify(d,null,2))+'</pre>';
  }catch(e){$('backupmsg').textContent=t('ui.error')+': '+e.message;}
}
async function doRestore(){
  if(!restoreData)await validateRestore();
  if(!restoreData)return;
  if(!await omniConfirm(t('restore_confirm'),{confirmText:t('ui.confirm_restore')}))return;
  try{const d=await apiJson('/api/backup/restore',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({data:restoreData,password:$('restore-pw').value||null,mode:$('restore-mode').value})});
    $('backupmsg').innerHTML='<b>'+esc(t('restore_done'))+'</b><pre>'+esc(JSON.stringify(d,null,2))+'</pre>';
    loadCases();loadDashboard();loadScanPickers();
  }catch(e){$('backupmsg').textContent=t('ui.error')+': '+e.message;}
}

// ---- v14.3 custom modal + file drop ----
let modalResolve=null;
function showModal(opts){
  return new Promise(resolve=>{
    modalResolve=resolve;
    const ov=$('modal-overlay'),box=$('modal-box');
    box.className='modal'+(opts.danger?' danger':opts.kind==='success'?' success':'');
    $('modal-icon-use').setAttribute('href',opts.danger?'#i-alert':opts.kind==='success'?'#i-check':opts.kind==='error'?'#i-alert':'#i-info');
    $('modal-title').textContent=opts.title||(opts.danger?t('ui.warning'):opts.kind==='error'?t('ui.error'):t('ui.notice'));
    $('modal-msg').textContent=opts.message||'';
    const inp=$('modal-input');
    inp.style.display=opts.input!==undefined?'block':'none';
    if(opts.input!==undefined)inp.value=opts.input||'';
    const ok=$('modal-ok'),cancel=$('modal-cancel');
    ok.textContent=opts.confirmText||t('ui.ok');
    ok.className='btn '+(opts.danger?'dangerbtn':'green');
    cancel.textContent=t('ui.cancel');
    cancel.style.display=opts.cancel?'inline-flex':'none';
    ov.classList.add('open');
    setTimeout(()=>{if(opts.input!==undefined){inp.focus();inp.select();}else ok.focus();},30);
  });
}
function closeModal(val){
  $('modal-overlay').classList.remove('open');
  if(modalResolve){const r=modalResolve;modalResolve=null;r(val);}
}
function omniAlert(message,kind){return showModal({message:message,kind:kind||'info'}).then(()=>true);}
function omniConfirm(message,opts){opts=opts||{};return showModal({message:message,danger:!!opts.danger,confirmText:opts.confirmText,cancel:true});}
function omniPrompt(message,value){return showModal({message:message,input:value||'',confirmText:t('ui.save'),cancel:true,title:t('buttons.rename')});}
$('modal-ok').onclick=()=>closeModal($('modal-input').style.display!=='none'?($('modal-input').value.trim()||null):true);
$('modal-cancel').onclick=()=>closeModal($('modal-input').style.display!=='none'?null:false);
$('modal-overlay').addEventListener('click',e=>{if(e.target===$('modal-overlay'))closeModal($('modal-input').style.display!=='none'?null:false);});
document.addEventListener('keydown',e=>{
  if(!$('modal-overlay').classList.contains('open'))return;
  if(e.key==='Escape')closeModal($('modal-input').style.display!=='none'?null:false);
  if(e.key==='Enter'&&document.activeElement!==$('modal-cancel')){e.preventDefault();$('modal-ok').click();}
});
function fmtSize(n){if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';return (n/1048576).toFixed(1)+' MB';}
function updateFileLabels(){
  for(const id of ['photofile','restore-file']){
    const inp=$(id),name=$('name-'+id),drop=$('drop-'+id);
    if(!inp||!name)continue;
    const f=inp.files&&inp.files[0];
    name.textContent=f?(f.name+' · '+fmtSize(f.size)):t('ui.no_file_chosen');
    if(drop)drop.classList.toggle('hasfile',!!f);
  }
}
function initFileDrops(){
  document.querySelectorAll('.filedrop').forEach(drop=>{
    const inp=$(drop.dataset.file);if(!inp)return;
    drop.addEventListener('click',()=>inp.click());
    drop.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();inp.click();}});
    inp.addEventListener('change',()=>{if(inp.id==='restore-file')restoreData=null;updateFileLabels();});
    for(const ev of ['dragenter','dragover'])drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.add('drag');});
    for(const ev of ['dragleave','drop'])drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.remove('drag');});
    drop.addEventListener('drop',e=>{
      const f=e.dataTransfer&&e.dataTransfer.files&&e.dataTransfer.files[0];if(!f)return;
      try{const dt=new DataTransfer();dt.items.add(f);inp.files=dt.files;}catch(err){}
      if(inp.id==='restore-file')restoreData=null;
      updateFileLabels();
    });
  });
  updateFileLabels();
}
initFileDrops();
initLanguage();loadDashboard();loadSettings();
if(location.hash){const v=location.hash.slice(1);if(document.getElementById('view-'+v))showView(v);}

$('start').onclick=start;
$('photobtn').onclick=startPhoto;
$('pwbtn').onclick=startPassword;
for(const k of KINDS){$('clue-'+k).addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();addChip(k);}});}
</script></body></html>"""

MAX_PER_FIELD=10
MAX_TOTAL_CLUES=30
def parse_clue_values(kind, raw):
    """Accept one string, comma/semicolon/newline list, or JSON list. Dedupe, validate each."""
    if isinstance(raw,(list,tuple)):
        parts=[]
        for item in raw:
            parts.extend(re.split(r"[,;\n\r]+",str(item or "")))
    else:
        parts=re.split(r"[,;\n\r]+",str(raw or ""))
    seen=set(); values=[]
    for part in parts:
        v=part.strip().strip('"')
        if not v or v.lower() in seen:
            continue
        seen.add(v.lower()); values.append(v)
    if len(values)>MAX_PER_FIELD:
        return None, f"Too many in one box (max {MAX_PER_FIELD}). Remove some."
    targets=[]; seen_t=set()
    for v in values:
        target,err=validate(kind,v)
        if err:
            return None, f"'{v}' looks wrong. "+err
        key=target.strip('"').lower()
        if key not in seen_t:
            seen_t.add(key); targets.append(target)
    return targets,None

def sf_get(path):
    with urllib.request.urlopen(SF + path, timeout=15) as r:
        return json.loads(r.read().decode("utf-8", "replace"))

def validate(kind, target):
    target = target.strip().strip('"')
    if kind == "username":
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{2,40}", target):
            return None, "Username: letters, numbers, _ . - only. Example: alexsmith"
        return '"' + target + '"', None  # quotes force USERNAME type in SpiderFoot
    if kind == "email":
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", target):
            return None, "That email looks wrong. Example: example@email.com"
        return target.lower(), None
    if kind == "website":
        t = re.sub(r"^https?://", "", target.lower()).split("/")[0]
        if not re.fullmatch(r"([a-z0-9\-]+\.)+[a-z]{2,}", t):
            return None, "That website looks wrong. Example: example.com"
        return t, None
    if kind == "phone":
        t = re.sub(r"[\s\-()]", "", target)
        if re.fullmatch(r"05\d{8}", t):
            t = "+972" + t[1:]
        if not re.fullmatch(r"\+\d{9,15}", t):
            return None, "That phone looks wrong. Example: +1 555 123 4567"
        return t, None
    if kind == "ip":
        try:
            socket.inet_aton(target)
            if target.count(".") != 3:
                raise ValueError
        except Exception:
            return None, "That IP looks wrong. Example: 8.8.8.8"
        return target, None
    if kind == "name":
        if not re.fullmatch(r"[A-Za-z\u0590-\u05FF\u0600-\u06FF][A-Za-z\u0590-\u05FF\u0600-\u06FF .\-']{1,59}", target):
            return None, "That name looks wrong. Example: Alex Smith"
        return target, None
    if kind == "password":
        if not (1 <= len(target) <= 128):
            return None, "Type a password to check."
        return target, None
    return None, "Pick a button first."


def friendly(data, typ):
    """Return (text, link, tech) or None to drop pure-hash rows."""
    raw = data
    for _ in range(3):
        d = html.unescape(data)
        if d == data: break
        data = d
    data = data.strip()
    if re.fullmatch(r"[a-fA-F0-9]{32,128}", data):
        return None  # pure hash: meaningless, drop from count
    if data.startswith("{") and data.endswith("}"):
        obj = None
        for parser in (ast.literal_eval, json.loads):
            try:
                obj = parser(data); break
            except Exception:
                pass
        if isinstance(obj, dict):
            low = {str(k).lower(): v for k, v in obj.items()}
            if "hash" in low and re.fullmatch(r"[a-fA-F0-9]{32,64}", str(low["hash"])):
                h = str(low["hash"])
                return "Gravatar profile found", "https://gravatar.com/" + h, None
            for k in ("displayname","name","username","title","profile","url","link"):
                if low.get(k):
                    v = str(low[k])
                    return v[:120], v if v.startswith(("http://","https://")) else None, None
            label = typ.replace("_"," ").title() + " details found"
            return label, None, data[:400]
    link = data if data.startswith(("http://","https://")) else None
    if len(data) > 180 or data.count("{") + data.count(";") > 6:
        return typ.replace("_"," ").title() + " details found", link, data[:400]
    return data, link, None

def group_results(rows):
    groups = {"Accounts": [], "Emails": [], "Websites": [], "Breaches": [], "Info": [], "Other": [], "Clues": [], "Links": [], "Photo": [], "Person": [], "Profiles": [], "Smart": [], "Risk": []}
    seen = set()
    for row in rows:
        if len(row) < 11:
            continue
        data, typ = str(row[1]), str(row[10])
        if typ in ("ROOT",) or not data:
            continue
        fr = friendly(data, typ)
        if fr is None:
            continue
        text, link, tech = fr
        key = (typ, text.lower())
        if key in seen:
            continue
        seen.add(key)
        if "EMAIL" in typ:
            g = "Emails"
        elif typ in ("USERNAME", "ACCOUNT_EXTERNAL_OWNED", "ACCOUNT_EXTERNAL_OWNED_COMPROMISED",
                     "SOCIAL_MEDIA", "HUMAN_NAME") or "ACCOUNT" in typ or "GRAVATAR" in typ:
            g = "Accounts"
        elif typ in ("INTERNET_NAME", "DOMAIN_NAME", "LINKED_URL_INTERNAL", "LINKED_URL_EXTERNAL",
                     "URL_FORM", "URL_STATIC", "URL_JAVASCRIPT", "URL_FLASH", "URL_WEB_FRAMEWORK") or link:
            g = "Websites"
        else:
            g = "Other"
        item = {"text": text, "link": link, "type": typ}
        if tech:
            item["tech"] = tech
        groups[g].append(item)
    return groups


ANSI = re.compile(r"\x1b\[[0-9;]*m")

def run_holehe(email):
    """Holehe via holehe_runner.py: 121 sites at once fails on Windows,
    runner limits concurrency to 10 and returns JSON."""
    py = os.path.join(TOOLS, "python.exe")
    runner = os.path.join(BASE, "holehe_runner.py")
    if not (os.path.exists(py) and os.path.exists(runner)):
        return [], "Holehe not installed."
    try:
        r = subprocess.run([py, runner, email], capture_output=True, text=True,
                           timeout=300, cwd=BASE,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        data = json.loads((r.stdout or "").strip().splitlines()[-1])
    except subprocess.TimeoutExpired:
        return [], "Holehe took too long."
    except Exception as e:
        return [], "Holehe problem: " + str(e)[:80]
    items, seen, limited = [], set(), 0
    for row in data:
        if row.get("rateLimit"):
            limited += 1
        if not row.get("exists"):
            continue
        site = str(row.get("domain") or row.get("name") or "").lower()
        if not site or site in seen:
            continue
        seen.add(site)
        items.append({"text": site, "link": "https://" + site, "type": "HOLEHE"})
    note = None
    if limited > 40:
        note = f"Holehe: {limited} sites blocked the check (rate limit), so some accounts may be missing."
    return items, note

def parse_holehe(out):
    items, seen = [], set()
    for line in out.splitlines():
        m = re.search(r"\[\+\]\s*([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", line)
        if not m:
            continue
        site = m.group(1).lower().strip(".")
        if site in seen or "rate limit" in line.lower():
            continue
        seen.add(site)
        items.append({"text": site, "link": "https://" + site, "type": "HOLEHE"})
    return items

def run_maigret(username, job_id, all_sites=False):
    """Return (items, note). Deep mode checks ALL Maigret sites."""
    exe = os.path.join(TOOLS, "python.exe")
    if not os.path.exists(exe):
        return [], "Maigret not installed."
    folder = os.path.join(BASE, "easy-results", job_id)
    os.makedirs(folder, exist_ok=True)
    note = None
    out = ""
    try:
        args = [exe, "-m", "maigret", username, "--timeout", "10", "--retries", "1", "-n", "100",
                            "--no-autoupdate", "--no-recursion", "--no-color",
                            "--no-progressbar", "-J", "simple", "--folderoutput", folder]
        if not all_sites:
            args[2:2] = ["--top-sites", "500"]
        r = subprocess.run(args, capture_output=True, text=True, timeout=420, cwd=BASE,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = ANSI.sub("", (r.stdout or "") + "\n" + (r.stderr or ""))
    except subprocess.TimeoutExpired as e:
        raw = e.stdout or b""
        out = ANSI.sub("", raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw)
        note = "Maigret took too long, showing what it found so far."
    except Exception as e:
        return [], "Maigret problem: " + str(e)[:80]
    items, seen = [], set()
    for path in glob.glob(os.path.join(folder, "*.json")):
        try:
            data = json.load(open(path, encoding="utf-8"))
        except Exception:
            continue
        entries = data.items() if isinstance(data, dict) else []
        for site, info in entries:
            if not isinstance(info, dict):
                continue
            status = str(info.get("status", "")).lower()
            url = info.get("url_user") or info.get("url") or ""
            if "claimed" not in status and "found" not in status and status:
                continue
            if not url:
                continue
            key = url.lower()
            if key in seen:
                continue
            seen.add(key)
            items.append({"text": str(site), "link": url, "type": "MAIGRET"})
    if not items:  # stdout fallback: [+] SiteName: https://...
        for line in out.splitlines():
            m = re.search(r"\[\+\]\s*([^:\n]{1,60}):\s*(https?://\S+)", line)
            if m and m.group(2).lower() not in seen:
                seen.add(m.group(2).lower())
                items.append({"text": m.group(1).strip(), "link": m.group(2), "type": "MAIGRET"})
    return items, note

def run_ignorant(phone):
    """Ignorant: phone -> Snapchat/Instagram/Amazon via ignorant_runner.py."""
    py = os.path.join(TOOLS, "python.exe")
    runner = os.path.join(BASE, "ignorant_runner.py")
    if not (os.path.exists(py) and os.path.exists(runner)):
        return [], "Ignorant not installed."
    digits = phone.lstrip("+")
    if digits.startswith("972"):
        cc, national = "972", digits[3:]
    elif len(digits) > 9:
        cc, national = digits[:-9], digits[-9:]
    else:
        return [], "Phone needs country code. Example: +1 555 123 4567"
    try:
        r = subprocess.run([py, runner, cc, national], capture_output=True, text=True,
                           timeout=120, cwd=BASE,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        data = json.loads((r.stdout or "").strip().splitlines()[-1])
    except subprocess.TimeoutExpired:
        return [], "Phone check took too long."
    except Exception as e:
        return [], "Phone check problem: " + str(e)[:80]
    items, limited = [], 0
    for row in data:
        if row.get("rateLimit"):
            limited += 1
        if not row.get("exists"):
            continue
        site = str(row.get("domain") or row.get("name") or "").lower()
        if site:
            items.append({"text": site, "link": "https://" + site, "type": "IGNORANT"})
    note = f"Phone check: {limited} sites blocked the check." if limited else None
    return items, note

def run_phone_intel(phone):
    """libphonenumber metadata + messaging/spam/dork links. Free, no login.
    Messaging links are contact links, NOT proof an account exists.
    Carrier is the original range carrier; ported numbers may differ."""
    info, links, note = [], [], None
    digits = phone.lstrip("+")
    try:
        import phonenumbers
        from phonenumbers import carrier as pn_carrier, geocoder as pn_geo, timezone as pn_tz
        num = phonenumbers.parse(phone, None)
        valid = phonenumbers.is_valid_number(num)
        possible = phonenumbers.is_possible_number(num)
        region = phonenumbers.region_code_for_number(num) or "?"
        country = pn_geo.country_name_for_number(num, "en") or region
        place = pn_geo.description_for_number(num, "en")
        carr = pn_carrier.name_for_number(num, "en")
        tzs = ", ".join(pn_tz.time_zones_for_number(num)) or "unknown"
        types = {0:"Fixed line",1:"Mobile",2:"Fixed line or mobile",3:"Toll free",4:"Premium rate",5:"Shared cost",6:"VoIP",7:"Personal number",8:"Pager",9:"UAN",10:"Voicemail",27:"Unknown"}
        ltype = types.get(phonenumbers.number_type(num), "Unknown")
        e164 = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
        intl = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        natl = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)
        info = [
            {"text": f"Valid number: {'Yes' if valid else 'No'} (possible: {'yes' if possible else 'no'}) - {intl}", "link": None, "type": "PHONEINFO", "tools": ["libphonenumber"]},
            {"text": f"Country: {country} ({region}, +{num.country_code})" + (f" - {place}" if place and place != country else ""), "link": None, "type": "PHONEINFO", "tools": ["libphonenumber"]},
            {"text": f"Carrier (original): {carr or 'unknown'} - ported numbers may use another carrier now", "link": None, "type": "PHONEINFO", "tools": ["libphonenumber"]},
            {"text": f"Timezone: {tzs}", "link": None, "type": "PHONEINFO", "tools": ["libphonenumber"]},
            {"text": f"Line type: {ltype}", "link": None, "type": "PHONEINFO", "tools": ["libphonenumber"]},
            {"text": f"Formats: E.164 {e164} / International {intl} / National {natl}", "link": None, "type": "PHONEINFO", "tools": ["libphonenumber"]},
        ]
        if not valid:
            note = "libphonenumber: number is not valid for its country - results below may be meaningless."
        formats = sorted({e164, intl, natl, digits, natl.replace(" ", ""), intl.replace(" ", "-")})
    except Exception as e:
        note = "libphonenumber problem: " + str(e)[:80]
        formats = [phone, digits]
    q_all = urllib.parse.quote_plus(" OR ".join(f'"{f}"' for f in formats))
    q_e164 = urllib.parse.quote_plus(f'"{phone}"')
    H = "https" + "://"
    g = H + "www." + "google" + ".com/search?q="
    links = [
        {"text": "WhatsApp link (not proof of account)", "link": H + "wa" + ".me/" + digits, "type": "MESSAGING", "tools": ["Messaging links"]},
        {"text": "Telegram link (not proof of account)", "link": H + "t" + ".me/+" + digits, "type": "MESSAGING", "tools": ["Messaging links"]},
        {"text": "Signal link (not proof of account)", "link": H + "signal" + ".me/#p/+" + digits, "type": "MESSAGING", "tools": ["Messaging links"]},
        {"text": "Spam/scam reports: search this number", "link": g + q_all + "+(spam+OR+scam+OR+fraud)", "type": "SPAMSEARCH", "tools": ["Phone dorks"]},
        {"text": "Spam/scam reports: tellows + who-called sites", "link": g + q_e164 + "+(site:tellows.com+OR+site:whocalledme.com+OR+site:whoscall.com)", "type": "SPAMSEARCH", "tools": ["Phone dorks"]},
        {"text": "Exact number search: all formats (Google)", "link": g + q_all, "type": "DORK", "tools": ["Phone dorks"]},
        {"text": "Exact number search: all formats (DuckDuckGo)", "link": H + "duckduckgo" + ".com/?q=" + q_all, "type": "DORK", "tools": ["Phone dorks"]},
        {"text": "Exact number search: all formats (Bing)", "link": H + "www." + "bing" + ".com/search?q=" + q_all, "type": "DORK", "tools": ["Phone dorks"]},
    ]
    return info, links, note

def run_breach(email):
    """Free breach details via XposedOrNot breach-analytics (no key, no pay):
    per-breach date, exposed data types, password risk, record count, plus
    risk score + password-strength summary. Falls back to check-email."""
    fallback = [{"text": "Breach check could not connect — check free on Have I Been Pwned",
                 "link": "https://haveibeenpwned.com/", "type": "XPOSEDORNOT"}]
    def get(url):
        req = urllib.request.Request(url, headers={"User-Agent": "OMNISCOPE"})
        with urllib.request.urlopen(req, timeout=25) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    try:
        data = get("https://api.xposedornot.com/v1/breach-analytics?email="
                   + urllib.parse.quote(email))
    except urllib.error.HTTPError as ex:
        if ex.code == 404:
            return [{"text": "✅ No breaches found for this email (free XposedOrNot check)",
                     "link": "https://xposedornot.com/", "type": "XPOSEDORNOT"}], None
        if ex.code == 429:
            return fallback, "Free breach check is busy (rate limit). Try again later."
        data = None
    except Exception:
        data = None
    details = []
    if isinstance(data, dict):
        details = ((data.get("ExposedBreaches") or {}).get("breaches_details") or [])
    if details:
        items = []
        metrics = data.get("BreachMetrics") or {}
        risk = (metrics.get("risk") or [{}])[0]
        pw = (metrics.get("passwords_strength") or [{}])[0]
        if risk.get("risk_label"):
            items.append({"text": f"🔴 Breach summary: {len(details)} breach(es) · "
                                  f"Breach risk: {risk.get('risk_label')} ({risk.get('risk_score')}/100) · "
                                  f"Password risk: {pw.get('PlainText',0)} plain-text, "
                                  f"{pw.get('EasyToCrack',0)} easy-to-crack, {pw.get('StrongHash',0)} strong-hash",
                          "link": "https://xposedornot.com/", "type": "XPOSEDORNOT",
                          "badge": "🔴"})
        for b in sorted(details, key=lambda x: str(x.get("xposed_date") or ""), reverse=True)[:60]:
            name = b.get("breach") or "Breach"
            bits = [f"🔴 {name}"]
            if b.get("xposed_date"):
                bits.append(str(b["xposed_date"]))
            if b.get("xposed_data"):
                bits.append("Exposed data: " + str(b["xposed_data"]).replace(";", ", ").strip(", "))
            if b.get("password_risk"):
                bits.append("Password risk: " + str(b["password_risk"]))
            if b.get("xposed_records"):
                bits.append(f"{int(b['xposed_records']):,} records")
            if str(b.get("verified") or "").lower() == "yes":
                bits.append("verified")
            items.append({"text": " · ".join(bits),
                          "link": "https://xposedornot.com/",
                          "type": "XPOSEDORNOT", "badge": "🔴",
                          "tech": str(b.get("details") or "")[:400]})
        return items, None
    # fallback: plain check-email name list
    try:
        data = get("https://api.xposedornot.com/v1/check-email/" + urllib.parse.quote(email))
    except urllib.error.HTTPError as ex:
        if ex.code == 429:
            return fallback, "Free breach check is busy (rate limit). Try again later."
        return fallback, f"Breach check problem (error {ex.code})."
    except Exception:
        return fallback, "Breach check could not connect."
    if isinstance(data, dict) and data.get("Error"):
        return [{"text": "✅ No breaches found for this email (free XposedOrNot check)",
                 "link": "https://xposedornot.com/", "type": "XPOSEDORNOT"}], None
    names = []
    raw = data.get("breaches") if isinstance(data, dict) else None
    for entry in raw or []:
        if isinstance(entry, list):
            names += [str(x) for x in entry]
        elif isinstance(entry, dict):
            names.append(str(entry.get("breachID") or entry.get("Name") or entry.get("name") or "Breach"))
        elif entry:
            names.append(str(entry))
    names = sorted(set(n for n in names if n))
    if not names:
        return [{"text": "✅ No breaches found for this email (free XposedOrNot check)",
                 "link": "https://xposedornot.com/", "type": "XPOSEDORNOT"}], None
    return [{"text": "🔴 " + n, "link": "https://xposedornot.com/", "type": "XPOSEDORNOT",
             "badge": "🔴"} for n in names], None

def merge_groups(sf_groups, tool_items):
    groups = sf_groups or {"Accounts": [], "Emails": [], "Websites": [], "Breaches": [], "Info": [], "Other": [], "Clues": [], "Links": [], "Photo": [], "Person": [], "Profiles": [], "Smart": [], "Risk": []}
    seen = set()
    merged = []
    for it in tool_items + groups.get("Accounts", []):
        key = (it.get("link") or it.get("text", "")).lower().rstrip("/")
        host = re.sub(r"^https?://(www\.)?", "", key).split("/")[0]
        textkey = it.get("text", "").lower()
        if key in seen or (host and host in seen and it.get("type") in ("HOLEHE",)):
            continue
        seen.add(key); seen.add(host)
        merged.append(it)
    groups["Accounts"] = merged
    return groups

# ---------- merged tools (crt/Subfinder, theHarvester, Sherlock, IP) ----------
def host_key(item):
    link = (item.get("link") or "").lower()
    host = re.sub(r"^https?://(www\.)?", "", link).split("/")[0].split(":")[0]
    host = re.sub(r"^(api|auth|en|m|mobile|www)\.", "", host)
    host = {"x.com": "twitter.com", "twitchtracker.com": "twitch.tv",
            "spclient.wg.spotify.com": "spotify.com",
            "scratch.mit.edu": "scratch.mit.edu"}.get(host, host)
    if host:
        return host
    return re.sub(r"[^a-z0-9]", "", item.get("text", "").lower())

def merge_consensus(sources, sf_items=None):
    """sources: dict tool->items. One list, dedupe by site, badge by agreement."""
    merged = {}
    order = []
    all_sources = dict(sources)
    if sf_items:
        all_sources["OMNISCOPE"] = sf_items
    for tool, items in all_sources.items():
        for it in items or []:
            k = host_key(it)
            if not k:
                continue
            if k not in merged:
                merged[k] = {"text": it.get("text") or k, "link": it.get("link"),
                             "type": it.get("type", "MERGED"), "tools": set()}
                order.append(k)
            m = merged[k]
            m["tools"].add(tool)
            if it.get("link") and (not m["link"] or len(it["link"]) > len(m["link"])
                    or ("api" in m["link"] and "api" not in it["link"])):
                if not (m["link"] and "api" not in m["link"] and "api" in it["link"]):
                    m["link"] = it["link"]
            if it.get("text") and len(it["text"]) < len(m["text"]) and "@" not in it["text"]:
                m["text"] = it["text"]
    out = []
    for k in order:
        m = merged[k]
        n = len(m["tools"])
        out.append({"text": m["text"], "link": m["link"], "type": m["type"],
                    "badge": "🟢" if n >= 2 else "🟡",
                    "tools": sorted(m["tools"]), "agree": n})
    out.sort(key=lambda x: (-x["agree"], x["text"].lower()))
    return out

def parse_found_lines(out, typ):
    items, seen = [], set()
    for line in ANSI.sub("", out or "").splitlines():
        m = re.search(r"\[\+\]\s*([^:\n]{1,60}):\s*(https?://\S+)", line)
        if m and m.group(2).lower() not in seen:
            seen.add(m.group(2).lower())
            items.append({"text": m.group(1).strip(), "link": m.group(2).rstrip(".,)"), "type": typ})
    return items

def run_sherlock(username, job_id):
    exe = os.path.join(TOOLS, "python.exe")
    if not os.path.exists(exe):
        return [], "Sherlock not installed."
    folder = os.path.join(BASE, "easy-results", job_id)
    os.makedirs(folder, exist_ok=True)
    try:
        r = subprocess.run([exe, "-m", "sherlock_project", username, "--print-found", "--no-color",
                            "--timeout", "10", "-fo", folder],
                           capture_output=True, text=True, timeout=300, cwd=BASE,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = (r.stdout or "") + "\n" + (r.stderr or "")
    except subprocess.TimeoutExpired as e:
        raw = e.stdout or b""
        out = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        return parse_found_lines(out, "SHERLOCK"), "Sherlock took too long, showing what it found so far."
    except Exception as e:
        return [], "Sherlock problem: " + str(e)[:80]
    items = parse_found_lines(out, "SHERLOCK")
    if not items:
        for path in glob.glob(os.path.join(folder, "*.txt")):
            for line in open(path, encoding="utf-8", errors="replace"):
                u = line.strip()
                if u.startswith("http"):
                    host = re.sub(r"^https?://(www\.)?", "", u).split("/")[0]
                    items.append({"text": host, "link": u, "type": "SHERLOCK"})
    return items, None


def run_subfinder(domain):
    exe = os.path.join(BASE, "subfinder.exe")
    if not os.path.exists(exe):
        return [], "Subfinder not installed."
    env = dict(os.environ)
    env["APPDATA"] = os.path.join(BASE, "appdata")
    os.makedirs(env["APPDATA"], exist_ok=True)
    try:
        r = subprocess.run([exe, "-d", domain, "-silent", "-timeout", "20",
                            "-max-time", "5"], capture_output=True, text=True,
                           timeout=240, cwd=BASE, env=env,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = r.stdout or ""
    except subprocess.TimeoutExpired as e:
        raw = e.stdout or b""
        out = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        subs = [l.strip().lower() for l in out.splitlines() if l.strip().endswith(domain)]
        return subs, "Subfinder took too long, showing what it found so far."
    except Exception as e:
        return [], "Subfinder problem: " + str(e)[:80]
    return [l.strip().lower() for l in out.splitlines()
            if re.fullmatch(r"([a-z0-9\-]+\.)+[a-z]{2,}", l.strip().lower())], None

def run_harvester(domain):
    py = os.path.join(BASE, ".venv-harvester", "Scripts", "python.exe")
    script = os.path.join(BASE, "theHarvester", "theHarvester.py")
    if not (os.path.exists(py) and os.path.exists(script)):
        return [], [], "theHarvester not installed, using crt.sh/Subfinder only."
    env = dict(os.environ)
    env["HOME"] = BASE
    env["USERPROFILE"] = BASE
    note = None
    try:
        r = subprocess.run([py, script, "-d", domain, "-l", "100",
                            "-b", "crtsh,duckduckgo,bing,certspotter"],
                           capture_output=True, text=True, timeout=300,
                           cwd=os.path.join(BASE, "theHarvester"), env=env,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = ANSI.sub("", (r.stdout or "") + "\n" + (r.stderr or ""))
    except subprocess.TimeoutExpired as e:
        raw = e.stdout or b""
        out = ANSI.sub("", raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw)
        note = "theHarvester took too long, showing what it found so far."
    except Exception as e:
        return [], [], "theHarvester problem: " + str(e)[:80]
    emails = sorted(set(e.lower() for e in re.findall(
        r"[A-Za-z0-9._%+\-]+@" + re.escape(domain), out, re.I)))
    hosts = sorted(set(h.lower() for h in re.findall(
        r"\b(?:[a-z0-9\-]+\.)+" + re.escape(domain) + r"\b", out, re.I)))
    return emails, hosts, note

def run_ip(ip):
    items, notes = [], []
    try:
        req = urllib.request.Request("http://ip-api.com/json/" + ip +
            "?fields=status,country,regionName,city,isp,org,as,reverse,proxy,hosting",
            headers={"User-Agent": "OMNISCOPE"})
        with urllib.request.urlopen(req, timeout=15) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        if d.get("status") == "success":
            place = ", ".join(x for x in [d.get("city"), d.get("regionName"), d.get("country")] if x)
            if place:
                items.append({"text": "📍 Approx place: " + place + " (not exact home)", "link": None, "type": "IP"})
            if d.get("isp") or d.get("org"):
                items.append({"text": "🏢 Company: " + str(d.get("isp") or d.get("org")), "link": None, "type": "IP"})
            if d.get("as"):
                items.append({"text": "🔢 Network: " + str(d["as"]), "link": None, "type": "IP"})
            if d.get("reverse"):
                items.append({"text": "🏷️ Name: " + str(d["reverse"]), "link": None, "type": "IP"})
            if d.get("proxy"):
                items.append({"text": "🕶️ Looks like VPN/proxy", "link": None, "type": "IP"})
            if d.get("hosting"):
                items.append({"text": "🖥️ Server/hosting IP, not a home", "link": None, "type": "IP"})
    except Exception:
        notes.append("IP place check could not connect.")
    try:
        req = urllib.request.Request("https://rdap.org/ip/" + ip,
                                     headers={"User-Agent": "OMNISCOPE", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        if d.get("name"):
            items.append({"text": "📋 Registered block: " + str(d["name"]), "link": None, "type": "IP"})
        if d.get("country"):
            items.append({"text": "🌍 Registered country: " + str(d["country"]), "link": None, "type": "IP"})
        for ent in d.get("entities", []) or []:
            for role in ent.get("roles", []) or []:
                if role in ("registrant", "administrative"):
                    vcard = ent.get("vcardArray", [None, []])[1]
                    for field in vcard:
                        if field and field[0] == "fn" and field[3]:
                            items.append({"text": "👤 Owner: " + str(field[3]), "link": None, "type": "IP"})
    except Exception:
        notes.append("IP owner check could not connect.")
    try:
        host = socket.gethostbyaddr(ip)[0]
        if host and host != ip and not any(host in i["text"] for i in items):
            items.append({"text": "🔁 Reverse name: " + host, "link": None, "type": "IP"})
    except Exception:
        pass
    seen, out = set(), []
    for it in items:
        if it["text"].lower() not in seen:
            seen.add(it["text"].lower()); out.append(it)
    return out, (" ".join(notes) if notes else None)


# ---------- OMNISCOPE Deep additions ----------
def username_variants(u):
    out=[]
    if "_" in u: out += [u.replace("_","."), u.replace("_","")]
    elif "." in u: out += [u.replace(".","_"), u.replace(".","")]
    else:
        m=re.match(r"^([A-Za-z]+)(\d+)$", u)
        if m: out += [m.group(1)+"_"+m.group(2), m.group(1)+"."+m.group(2)]
    return [v for v in dict.fromkeys(out) if v and v!=u and re.fullmatch(r"[A-Za-z0-9_.\-]{2,40}", v)][:2]

def run_password(pw):
    """HIBP Pwned Passwords k-anonymity: only first 5 chars of SHA1 sent."""
    h=hashlib.sha1(pw.encode()).hexdigest().upper(); prefix,suffix=h[:5],h[5:]
    req=urllib.request.Request("https://api.pwnedpasswords.com/range/"+prefix,
                               headers={"User-Agent":"OMNISCOPE","Add-Padding":"true"})
    try:
        with urllib.request.urlopen(req,timeout=20) as r:
            body=r.read().decode("utf-8","replace")
    except Exception:
        return [{"text":"Password check could not connect. Try again.","link":None,"type":"PWNED"}], "Password check could not connect."
    for line in body.splitlines():
        parts=line.strip().split(":")
        if len(parts)==2 and parts[0].upper()==suffix:
            count=int(parts[1])
            if count>0:
                return [{"text":f"🔴 This password was leaked {count:,} times! Never use it. Change it everywhere.",
                         "link":"https://haveibeenpwned.com/Passwords","type":"PWNED"}], None
    return [{"text":"🟢 This password was NOT found in known leaks. Still use a long unique one.",
             "link":"https://haveibeenpwned.com/Passwords","type":"PWNED"}], None

def run_name(name):
    q=urllib.parse.quote_plus('"'+name+'"')
    searches=[("🔎 Google: exact name",f"https://www.google.com/search?q={q}"),
      ("👤 Google: profiles",f"https://www.google.com/search?q={q}+(site:instagram.com+OR+site:tiktok.com+OR+site:youtube.com+OR+site:facebook.com+OR+site:x.com)"),
      ("📰 Google: news/pages",f"https://www.google.com/search?q={q}+-site:facebook.com"),
      ("🦆 DuckDuckGo",f"https://duckduckgo.com/?q={q}"),
      ("🔎 Bing",f"https://www.bing.com/search?q={q}"),
      ("💼 LinkedIn search",f"https://www.google.com/search?q={q}+site:linkedin.com"),
      ("🗺️ OSINT Framework","https://osintframework.com/")]
    return [{"text":t,"link":u,"type":"DORK"} for t,u in searches], None

def curl_json(url, timeout=35):
    r=subprocess.run(["curl.exe","-s","-m",str(timeout),"-A","OMNISCOPE",url],
                     capture_output=True,text=True,timeout=timeout+10,cwd=BASE,
                     creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    return json.loads(r.stdout)


def run_wayback(domain):
    url=("https://web.archive.org/cdx/search/cdx?url="+urllib.parse.quote(domain)+
         "&output=json&fl=timestamp,original,statuscode&filter=statuscode:200&collapse=timestamp:8&limit=5000")
    try:
        data=curl_json(url,35)
    except Exception:
        try:
            snap=(curl_json("https://archive.org/wayback/available?url="+urllib.parse.quote(domain),20).get("archived_snapshots") or {}).get("closest") or {}
            if snap.get("available"):
                ts=str(snap.get("timestamp",""))
                return [{"text":f"🕰️ Wayback snapshot available {ts[0:4]}-{ts[4:6]}-{ts[6:8]} (full list was slow)",
                         "link":snap.get("url") or ("https://web.archive.org/web/*/"+domain),"type":"WAYBACK"}], None
        except Exception:
            pass
        return [], "Wayback could not connect."
    rows=[r for r in data[1:] if len(r)>=2] if isinstance(data,list) and len(data)>1 else []
    if not rows:
        return [{"text":"🕰️ Wayback: no old snapshots found","link":"https://web.archive.org/web/*/"+domain,"type":"WAYBACK"}], None
    rows.sort(key=lambda r:r[0]); first,last=rows[0],rows[-1]
    def fmt(ts): return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}"
    return [{"text":f"🕰️ Wayback: {len(rows)} old snapshots, first {fmt(first[0])}, last {fmt(last[0])}",
             "link":"https://web.archive.org/web/*/"+domain,"type":"WAYBACK"},
            {"text":f"🕰️ Oldest snapshot {fmt(first[0])}","link":f"https://web.archive.org/web/{first[0]}/{first[1]}","type":"WAYBACK"},
            {"text":f"🕰️ Newest snapshot {fmt(last[0])}","link":f"https://web.archive.org/web/{last[0]}/{last[1]}","type":"WAYBACK"}], None

def run_dnstwist(domain):
    exe=os.path.join(TOOLS,"python.exe")
    if not os.path.exists(exe):
        return [], "dnstwist not installed."
    try:
        r=subprocess.run([exe,"-m","dnstwist","--registered","--format","json","-t","30",
                          "--fuzzers","omission,homoglyph,transposition,hyphenation,replacement",domain],
                         capture_output=True,text=True,timeout=240,cwd=BASE,
                         creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        data=json.loads(r.stdout or "[]")
    except subprocess.TimeoutExpired:
        return [], "Fake-domain check took too long."
    except Exception as e:
        return [], "Fake-domain check problem: "+str(e)[:80]
    items=[]
    for row in data if isinstance(data,list) else []:
        d=str(row.get("domain","")).lower()
        if d and d!=domain:
            items.append({"text":"⚠️ Fake look-alike: "+d,"link":"https://"+d,"type":"DNSTWIST"})
    if not items:
        items=[{"text":"✅ No registered fake look-alike domains found (common tricks checked)","link":None,"type":"DNSTWIST"}]
    return items[:500], None

def extract_clues(groups, kind, raw, exclude=None):
    exclude={str(x).lower().strip('"') for x in (exclude or [])}
    emails,usernames,domains,phones=set(),set(),set(),set()
    big={"gmail.com","yahoo.com","hotmail.com","outlook.com","icloud.com","google.com","youtube.com","tiktok.com","instagram.com","facebook.com","twitter.com","x.com","github.com","spotify.com","gravatar.com","wordpress.com","office365.com","hubspot.com","en.gravatar.com","gravatar.com","linkedin.com","duckduckgo.com","bing.com","osintframework.com","archive.org","web.archive.org","haveibeenpwned.com","xposedornot.com"}
    texts=[]
    for gname,items in groups.items():
        if gname in ("Links","Photo","Person"): continue
        for it in items or []:
            texts.append(str(it.get("text",""))); texts.append(str(it.get("link") or ""))
    blob=" ".join(texts)
    for e in re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",blob):
        e=e.lower()
        if e!=raw.lower() and e not in exclude: emails.add(e)
        if e.split("@")[1] not in big: domains.add(e.split("@")[1])
    if kind=="email":
        prefix=raw.split("@")[0].lower()
        if re.fullmatch(r"[a-z0-9_.\-]{3,40}",prefix) and prefix not in exclude: usernames.add(prefix)
    for it in groups.get("Accounts",[]):
        link=str(it.get("link") or "")
        m=re.search(r"https?://[^/]+/(?:@|user/|users/|profile/)?([A-Za-z0-9_.\-]{3,40})/?$",link)
        if m and m.group(1).lower() not in ("login","signup","home","watch","search") and not re.search(r"\.(json|txt|xml|html?|php)$",m.group(1).lower()):
            if m.group(1).lower()!=raw.lower() and m.group(1).lower() not in exclude: usernames.add(m.group(1).lower())
    for d in re.findall(r"\b(?:[a-z0-9\-]+\.)+(?:com|net|org|io|co|me|dev|app|site|online|info)\b",blob.lower()):
        if d not in big and not d.startswith("api.") and d!=raw.lower() and d not in exclude and not d.endswith("."+raw.lower()): domains.add(d)
    for ph in re.findall(r"\+\d{9,15}",blob):
        if ph!=raw and ph not in exclude: phones.add(ph)
    clues=[]
    for u in sorted(usernames)[:4]: clues.append(("username",u))
    for e in sorted(emails)[:2]: clues.append(("email",e))
    for d in sorted(domains)[:2]: clues.append(("website",d))
    for ph in sorted(phones)[:2]: clues.append(("phone",ph))
    return clues[:10]

def deep_scan(job_id, groups, kind, raw, notes, exclude=None, extra_clues=None):
    clues=extract_clues(groups,kind,raw,exclude)
    for ck,cv in (extra_clues or []):
        if (ck,cv) not in clues and cv.lower() not in {str(x).lower() for x in (exclude or [])}:
            clues.append((ck,cv))
    clues=clues[:10]
    if not clues:
        notes.append("🔍 Deep Scan: no new clues to follow.")
        return groups
    groups.setdefault("Clues",[])
    for ck,cv in clues:
        groups["Clues"].append({"text":f"🧩 New clue ({ck}): {cv} — scanning it too","link":None,"type":"CLUE","badge":"🧩"})
    set_job(job_id,simple="🔍 Deep Scan following "+str(len(clues))+" new clue(s)… wait",percent=94)
    for ck,cv in clues:
        if _cancelled(job_id):
            notes.append("Deep Scan cancelled."); break
        set_job(job_id, simple="\U0001F50D Deep Scan following " + ck + " clue\u2026 wait", percent=95)
        try:
            if ck=="username":
                items1,_=run_sherlock(cv,job_id+"-deep")
                merged=merge_consensus({"Sherlock":items1})
                existing={host_key(a) for a in groups["Accounts"]}
                added=[a for a in merged if host_key(a) not in existing]
                for a in added: a["text"]=a["text"]+f" (via {cv})"
                groups["Accounts"]=(groups["Accounts"]+added)
                groups["Accounts"].sort(key=lambda x:(-x.get("agree",1),x["text"].lower()))
                notes.append(f"Deep: username {cv} added {len(added)} accounts.")
            elif ck=="email":
                items,_=run_holehe(cv)
                existing={host_key(a) for a in groups["Accounts"]}
                added=[a for a in items if host_key(a) not in existing]
                groups["Accounts"]+=added
                breach,_=run_breach(cv); groups["Breaches"]+=breach
                notes.append(f"Deep: email {cv} added {len(added)} accounts.")
            elif ck=="website":
                subs,_=run_crt(cv)
                existing={a["text"].lower() for a in groups["Websites"]}
                added=[{"text":s,"link":"https://"+s,"type":"SUBDOMAIN"} for s in subs[:500] if s not in existing]
                groups["Websites"]+=added
                notes.append(f"Deep: website {cv} added {len(added)} doors.")
            elif ck=="phone":
                items,_=run_ignorant(cv)
                existing={host_key(a) for a in groups["Accounts"]}
                added=[a for a in items if host_key(a) not in existing]
                groups["Accounts"]+=added
                notes.append(f"Deep: phone clue added {len(added)} accounts.")
        except Exception as e:
            notes.append(f"Deep clue {cv} problem: "+str(e)[:60])
    for gname,items in groups.items():
        for it in items or []:
            if "clues" not in it:
                it["clues"]=["Deep"]
                it.setdefault("tools", it.get("tools") or ["Deep Scan"])
    return groups

def run_photo(filename, data_b64):
    try:
        data=base64.b64decode(data_b64,validate=True)
    except Exception:
        return None,"Photo data broken."
    if len(data)>15*1024*1024:
        return None,"Photo too big (max 15MB)."
    ext=os.path.splitext(filename or "photo.jpg")[1].lower()
    if ext not in (".jpg",".jpeg",".png",".webp",".heic",".tif",".tiff"):
        ext=".jpg"
    folder=os.path.join(BASE,"easy-results","photo"); os.makedirs(folder,exist_ok=True)
    stamp=uuid.uuid4().hex[:10]
    path=os.path.join(folder,"photo-"+stamp+ext)
    open(path,"wb").write(data)
    exe=os.path.join(BASE,"exiftool","exiftool.exe")
    items=[]
    if os.path.exists(exe):
        try:
            r=subprocess.run([exe,"-json","-n","-GPSLatitude","-GPSLongitude","-Make","-Model",
                              "-DateTimeOriginal","-CreateDate","-Software","-ImageWidth","-ImageHeight",path],
                             capture_output=True,text=True,timeout=60,cwd=BASE,
                             creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
            meta=(json.loads(r.stdout or "[{}]") or [{}])[0]
        except Exception:
            meta={}
        if meta.get("GPSLatitude") is not None and meta.get("GPSLongitude") is not None:
            lat,lon=meta["GPSLatitude"],meta["GPSLongitude"]
            items.append({"text":f"📍 GPS location inside photo: {lat}, {lon}","link":f"https://www.google.com/maps?q={lat},{lon}","type":"EXIF","badge":"🔴"})
        else:
            items.append({"text":"🟢 No GPS location inside this photo","link":None,"type":"EXIF"})
        cam=" ".join(str(meta[k]) for k in ("Make","Model") if meta.get(k))
        if cam: items.append({"text":"📷 Camera/phone: "+cam,"link":None,"type":"EXIF"})
        when=meta.get("DateTimeOriginal") or meta.get("CreateDate")
        if when: items.append({"text":"🕰️ Taken: "+str(when),"link":None,"type":"EXIF"})
        if meta.get("Software"): items.append({"text":"🛠️ Edited with: "+str(meta["Software"]),"link":None,"type":"EXIF"})
        if meta.get("ImageWidth"): items.append({"text":f"🖼️ Size: {meta['ImageWidth']}x{meta.get('ImageHeight','?')}","link":None,"type":"EXIF"})
        clean=os.path.join(folder,"clean-"+stamp+ext)
        shutil.copyfile(path,clean)
        try:
            subprocess.run([exe,"-all=","-overwrite_original",clean],capture_output=True,text=True,timeout=60,cwd=BASE,
                           creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
            items.append({"text":"🧹 Download CLEAN copy (secrets removed)","link":"/api/download?file="+os.path.basename(clean),"type":"EXIF"})
        except Exception:
            pass
    else:
        items.append({"text":"ExifTool not installed.","link":None,"type":"EXIF"})
    cleanup = True
    try:
        cleanup = (not cases_mod) or cases_mod.get_settings().get("photo_cleanup") != "0"
    except Exception:
        cleanup = True
    if cleanup and v13 and v13.secure_delete(path):
        items.append({"text":"🧹 Photo original secure-deleted from this PC (Privacy Center auto-cleanup). Clean copy kept for download.","link":None,"type":"EXIF"})
    items.append({"text":"⚠️ Reverse search uploads your photo to that site. Only if you accept. Warning before external upload.","link":None,"type":"REVERSE"})
    items.append({"text":"🔎 TinEye reverse image","link":"https://tineye.com/","type":"REVERSE"})
    items.append({"text":"🔎 Google Lens","link":"https://lens.google.com/","type":"REVERSE"})
    items.append({"text":"🔎 Bing Visual Search","link":"https://www.bing.com/images/searchbyimage","type":"REVERSE"})
    groups={"Accounts":[],"Emails":[],"Websites":[],"Breaches":[],"Info":[],"Other":[],"Clues":[],"Links":[],"Photo":items,"Person":[]}
    return groups,None


def sf_start(kind, target):
    modules = MODULES.get(kind, [])
    form = urllib.parse.urlencode({
        "scanname": "Easy: " + target.strip('"'),
        "scantarget": target, "modulelist": ",".join(modules),
        "typelist": "", "usecase": "",
    }).encode()
    req = urllib.request.Request(SF + "/startscan", data=form,
                                 headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        res = json.loads(r.read().decode("utf-8", "replace"))
    if not res or res[0] != "SUCCESS":
        raise RuntimeError(str(res[1] if len(res) > 1 else res))
    return res[1]

def sf_wait(sid, deadline):
    while time.time() < deadline:
        try:
            st = sf_get("/scanstatus?id=" + urllib.parse.quote(sid))
            status = str(st[5]).upper() if st else ""
        except Exception:
            status = ""
        if status in ("FINISHED", "ABORTED", "ERROR-FAILED"):
            try:
                return group_results(sf_get("/scaneventresults?id=" + urllib.parse.quote(sid))), None
            except Exception:
                return None, "Some results could not be read."
        time.sleep(3)
    return None, "One check took too long, showing other results."

def set_job(job_id, **kw):
    kw["heartbeat_ts"] = time.time()
    if not kw.get("done") and isinstance(kw.get("percent"), (int, float)):
        kw["percent"] = max(0, min(99, kw["percent"]))
    with JOBS_LOCK:
        job = JOBS.setdefault(job_id, {})
        if job.get("done") and not kw.pop("_force", False):
            return
        job.update(kw)

def _call_timeout(fn, seconds, default):
    """Run fn with a hard wait cap; on timeout return default (worker may finish in background)."""
    ex = ThreadPoolExecutor(max_workers=1)
    try:
        return ex.submit(fn).result(timeout=seconds)
    except Exception:
        return default
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

def _cancelled(job_id):
    with JOBS_LOCK:
        return bool((JOBS.get(job_id) or {}).get("cancelled"))

def run_job(job_id, kind, target, deep=True):
    raw = target.strip('"')
    notes = []
    try:
        groups = {"Accounts": [], "Emails": [], "Websites": [], "Breaches": [], "Info": [], "Other": [], "Clues": [], "Links": [], "Photo": [], "Person": [], "Profiles": [], "Smart": [], "Risk": []}
        if kind == "password":
            set_job(job_id, simple="🔑 Checking leaked passwords safely…", percent=50)
            items, note = run_password(raw)
            groups["Info"] = items
            if note: notes.append(note)
        elif kind == "name":
            set_job(job_id, simple="🧑 Making name search links…", percent=50)
            items, note = run_name(raw)
            groups["Links"] = items
            if note: notes.append(note)
        elif kind == "ip":
            set_job(job_id, simple="🔢 Checking IP place + owner…", percent=40)
            items, note = run_ip(raw)
            groups["Info"] = items
            if note: notes.append(note)
        else:
            set_job(job_id, simple="🔍 OMNISCOPE starting…", percent=10)
            sid = None
            if kind != "phone":
                try:
                    sid = sf_start(kind, target)
                except Exception:
                    notes.append("One check did not start, other tools still ran.")
            sources, extra = {}, {}
            if kind == "username":
                set_job(job_id, simple="👤 2 detectives checking: Maigret + Sherlock… wait", percent=30)
                variants = username_variants(raw)
                if variants:
                    notes.append("Also checking username versions: " + ", ".join(variants))
                with ThreadPoolExecutor(max_workers=5) as ex:
                    all_sites = bool(deep and (not cases_mod or cases_mod.get_settings().get("maigret_all") == "1"))
                    futs = {"Maigret": ex.submit(run_maigret, raw, job_id, all_sites),
                            "Sherlock": ex.submit(run_sherlock, raw, job_id)}
                    vfuts = [ex.submit(run_sherlock, v, job_id+"-var"+str(i)) for i, v in enumerate(variants)]
                    for name, f in futs.items():
                        items, note = f.result()
                        sources[name] = items
                        if note: notes.append(note)
                    for f in vfuts:
                        vitems, _ = f.result()
                        have = {host_key(a) for a in sources.get("Sherlock", [])}
                        sources["Sherlock"] = sources.get("Sherlock", []) + [a for a in vitems if host_key(a) not in have]
            elif kind == "email":
                set_job(job_id, simple="✉️ Checking email: Holehe… wait", percent=30)
                with ThreadPoolExecutor(max_workers=2) as ex:
                    futs = {"Holehe": ex.submit(run_holehe, raw)}
                    for name, f in futs.items():
                        items, note = f.result()
                        sources[name] = items
                        if note: notes.append(note)
            elif kind == "phone":
                set_job(job_id, simple="📱 Checking phone: carrier, messaging, spam, accounts… wait", percent=40)
                p_info, p_links, p_note = run_phone_intel(raw)
                groups["Info"] = p_info
                groups["Links"] = p_links
                if p_note: notes.append(p_note)
                items, note = run_ignorant(raw)
                sources["Ignorant"] = items
                if note: notes.append(note)
            elif kind == "website":
                set_job(job_id, simple="🌐 Finding hidden doors + emails: crt.sh + Subfinder + theHarvester… wait", percent=30)
                with ThreadPoolExecutor(max_workers=5) as ex:
                    f_crt = ex.submit(run_crt, raw)
                    f_sub = ex.submit(run_subfinder, raw)
                    f_har = ex.submit(run_harvester, raw)
                    f_way = ex.submit(run_wayback, raw)
                    f_twist = ex.submit(run_dnstwist, raw)
                    crt_subs, note = f_crt.result()
                    if note: notes.append(note)
                    sub_subs, note = f_sub.result()
                    if note: notes.append(note)
                    har_emails, har_hosts, note = f_har.result()
                    if note: notes.append(note)
                way_items, note = f_way.result()
                if note: notes.append(note)
                twist_items, note = f_twist.result()
                if note: notes.append(note)
                extra = {"wayback": way_items, "twist": twist_items,
                         "subs": sorted(set(crt_subs) | set(sub_subs) | set(har_hosts)),
                         "emails": har_emails,
                         "sub_sources": {"crt.sh": len(set(crt_subs)), "Subfinder": len(set(sub_subs)),
                                         "theHarvester": len(set(har_hosts))}}
            sf_groups = None
            if sid:
                set_job(job_id, simple="👁️ OMNISCOPE finishing…", percent=80)
                sf_groups, note = sf_wait(sid, time.time() + (300 if kind == "website" else 420))
                if note: notes.append(note)
            if sf_groups:
                for g in groups:
                    groups[g] = sf_groups.get(g, [])
            if kind in ("username", "email", "phone"):
                sf_accounts = [a for a in groups["Accounts"]
                               if a.get("text", "").lower() != raw.lower()]
                groups["Accounts"] = merge_consensus(sources, sf_accounts if kind != "phone" else None)
                if kind == "username" and v13:
                    h_items, h_note = v13.run_hudson("username", raw)
                    groups["Breaches"] = groups.get("Breaches", []) + h_items
                    if h_note: notes.append(h_note)
                green = sum(1 for a in groups["Accounts"] if a.get("agree", 0) >= 2)
                if kind == "username":
                    notes.append(f"🟢 {green} sites 2-3 tools agree, 🟡 rest 1 tool only.")
            if kind == "website":
                seen_web, websites = set(), []
                for sub in extra.get("subs", [])[:2000]:
                    if sub not in seen_web:
                        seen_web.add(sub)
                        websites.append({"text": sub, "link": "https://" + sub, "type": "SUBDOMAIN"})
                for it in groups["Websites"]:
                    k = host_key(it)
                    if k and k not in seen_web and k != raw:
                        seen_web.add(k); websites.append(it)
                groups["Websites"] = websites
                seen_em = set(e.get("text", "").lower() for e in groups["Emails"])
                for e in extra.get("emails", []):
                    if e not in seen_em:
                        seen_em.add(e)
                        groups["Emails"].append({"text": e, "link": None, "type": "HARVESTER"})
                groups["Info"] = extra.get("wayback", []) + extra.get("twist", []) + groups.get("Info", [])
                if v13:
                    comp_items, comp_note = v13.run_company(raw)
                    groups["Info"] = comp_items + groups["Info"]
                    if comp_note: notes.append(comp_note)
                    h_items, h_note = v13.run_hudson("website", raw)
                    groups["Breaches"] = groups.get("Breaches", []) + h_items
                    if h_note: notes.append(h_note)
                ss = extra.get("sub_sources", {})
                notes.append("Hidden doors found by: " + ", ".join(f"{k} {v}" for k, v in ss.items()) + " (merged, no copies).")
            if kind == "email":
                set_job(job_id, simple="🔓 Checking breaches + stealer logs…", percent=90)
                breach_items, note = run_breach(raw)
                groups["Breaches"] = breach_items
                if note: notes.append(note)
                if v13:
                    h_items, h_note = v13.run_hudson("email", raw)
                    groups["Breaches"] = groups["Breaches"] + h_items
                    if h_note: notes.append(h_note)
        if deep and kind in ("username", "email", "website", "phone"):
            groups = deep_scan(job_id, groups, kind, raw, notes)
        count = sum(len(v) for v in groups.values())
        set_job(job_id, status="FINISHED", done=True, percent=100, groups=groups,
                notes=notes, simple=f"✅ Done! Found {count} things")
    except Exception as e:
        set_job(job_id, status="ERROR-FAILED", done=True, percent=100, notes=notes,
                groups={"Accounts": [], "Emails": [], "Websites": [], "Breaches": [], "Info": [], "Other": [], "Clues": [], "Links": [], "Photo": [], "Person": [], "Profiles": [], "Smart": [], "Risk": []},
                simple="❌ Problem, try again: " + str(e)[:100])


# ---------- OMNISCOPE Multi-Clue ----------
CLUE_LABELS={"name":"Name","username":"Username","email":"Email","phone":"Phone","website":"Website","ip":"IP"}
CLUE_ICONS={"name":"🧑","username":"👤","email":"✉️","phone":"📱","website":"🌐","ip":"🔢"}

def _item_key(group,it):
    if group in ("Accounts","Websites"):
        return host_key(it)
    return re.sub(r"\s+"," ",str(it.get("text","")).lower()).strip()

def _score_item(it):
    clues=it.get("clues") or []
    tools=it.get("tools") or []
    real_clues=[c for c in clues if c!="Deep"]
    if len(real_clues)>=2:
        it["badge"]="🟢🟢"
    elif len(tools)>=2 or it.get("agree",0)>=2:
        it["badge"]="🟢"
    elif it.get("badge") not in ("🧩","🔴"):
        it["badge"]="🟡"
    parts=[]
    if clues: parts.append("+".join(clues))
    if tools: parts.append(", ".join(tools))
    it["foundby"]=" · ".join(parts)
    return it

def merge_multi(per_clue):
    """per_clue: list of (kind, raw, groups). One deduped result, provenance kept."""
    merged={"Accounts":[],"Emails":[],"Websites":[],"Breaches":[],"Info":[],"Other":[],"Clues":[],"Links":[],"Photo":[],"Person":[],"Profiles":[],"Smart":[],"Risk":[]}
    index={}
    for kind,raw,groups in per_clue:
        label=f"{CLUE_LABELS.get(kind,kind)} {raw}"
        for gname,items in (groups or {}).items():
            if gname=="Person": continue
            for it in items or []:
                item=dict(it)
                item["clues"]=[label]
                if not item.get("tools"):
                    item["tools"]={"Links":["Name search"],"Breaches":["Breach check"],
                                   "Info":["IP check"] if kind=="ip" else ["OMNISCOPE"],
                                   "Websites":["Website check"],"Emails":["OMNISCOPE"]}.get(gname,["OMNISCOPE"])
                k=(gname,_item_key(gname,item))
                if not k[1]:
                    continue
                if k in index:
                    m=index[k]
                    for c in item["clues"]:
                        if c not in m["clues"]: m["clues"].append(c)
                    for t in item["tools"]:
                        if t not in m["tools"]: m["tools"].append(t)
                    m["agree"]=len(m["tools"])
                    if item.get("link") and (not m.get("link") or "api" in str(m.get("link"))):
                        m["link"]=item["link"]
                    if item.get("tech") and not m.get("tech"):
                        m["tech"]=item["tech"]
                else:
                    item["agree"]=len(item["tools"])
                    index[k]=item
                    merged.setdefault(gname,[]).append(item)
    for gname,items in merged.items():
        for it in items: _score_item(it)
    merged["Accounts"].sort(key=lambda x:(-len([c for c in x.get("clues",[]) if c!="Deep"]),
                                           -len(x.get("tools",[])), x["text"].lower()))
    merged["Websites"]=merged["Websites"][:2000]
    return merged

def person_summary(clues,groups):
    items=[]
    for kind,raw in clues:
        items.append({"text":f"{CLUE_ICONS.get(kind,'🧩')} {CLUE_LABELS.get(kind,kind)}: {raw}","link":None,"type":"PERSON"})
    for it in groups.get("Clues",[]):
        items.append({"text":it["text"],"link":None,"type":"PERSON"})
    acc=groups.get("Accounts",[])
    dbl=sum(1 for a in acc if a.get("badge")=="🟢🟢")
    green=sum(1 for a in acc if a.get("badge")=="🟢")
    if acc:
        items.append({"text":f"👤 {len(acc)} accounts — 🟢🟢 {dbl} extra sure, 🟢 {green} probably real, 🟡 {len(acc)-dbl-green} maybe","link":None,"type":"PERSON"})
    emails=[e["text"] for e in groups.get("Emails",[]) if "@" in e.get("text","")][:5]
    if emails:
        items.append({"text":"✉️ Emails seen: "+", ".join(emails),"link":None,"type":"PERSON"})
    breach=[b["text"] for b in groups.get("Breaches",[]) if "No breaches" not in b.get("text","") and "could not" not in b.get("text","")]
    if breach:
        items.append({"text":"🔓 Breaches: "+", ".join(breach[:8]),"link":None,"type":"PERSON"})
    return items

ENGINES_FOR={"name":["Name search (dorks)"],"username":["Maigret","Sherlock","WhatsMyName verify","Socid-extractor profile reader","Hudson Rock","SpiderFoot"],"email":["Holehe","XposedOrNot breaches","Hudson Rock","Socid-extractor profile reader","SpiderFoot"],"phone":["libphonenumber","Ignorant","Messaging links","Phone dorks"],"website":["SpiderFoot","crt.sh","Subfinder","theHarvester","Wayback","dnstwist","Company/org RDAP","Hudson Rock"],"ip":["ip-api","RDAP"]}
def run_multi(job_id, clues, deep=True):
    """clues: list of (kind, validated_target). Scan in parallel, merge, deep once, auto-save case."""
    notes=[]; started=time.time(); started_at=time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        subjobs=[]
        set_job(job_id, engines=[], live_groups=None, stage="Scanning clues", started_ts=started)
        for kind,target in clues:
            for eng in ENGINES_FOR.get(kind,[]):
                engine_event(job_id, f"{eng} ({CLUE_LABELS.get(kind,kind)} {target.strip(chr(34))})", "waiting")
            sid=job_id+"-"+kind+"-"+str(len(subjobs))
            with JOBS_LOCK:
                JOBS[sid]={"status":"RUNNING","done":False,"percent":5,"simple":"Starting…",
                           "notes":[],"groups":None,"target":target.strip('"'),"kind":kind}
            subjobs.append((kind,target,sid)); LIVE_PARENT[sid]=job_id
        per_clue=[None]*len(subjobs)
        def work(i,kind,target,sid):
            for eng in ENGINES_FOR.get(kind,[]):
                engine_event(job_id, f"{eng} ({CLUE_LABELS.get(kind,kind)} {target.strip(chr(34))})", "running")
            run_job(sid,kind,target,deep=False)
            with JOBS_LOCK:
                job=dict(JOBS.get(sid) or {})
            per_clue[i]=(kind,target.strip('"'),job.get("groups") or {})
            _fc=sum(len(v or []) for v in (job.get("groups") or {}).values())
            _st="failed" if str(job.get("status","")).startswith("ERROR") else "completed"
            for eng in ENGINES_FOR.get(kind,[]):
                engine_event(job_id, f"{eng} ({CLUE_LABELS.get(kind,kind)} {target.strip(chr(34))})", _st, _fc if eng==ENGINES_FOR.get(kind,[])[0] else None)
            try:
                _live=merge_multi([p for p in per_clue if p])
                set_job(job_id, live_groups=_live, stage="Live results")
            except Exception:
                pass
            for n in job.get("notes",[]):
                notes.append(f"{CLUE_LABELS.get(kind,kind)} {target.strip(chr(34))}: {n}")
        ex=ThreadPoolExecutor(max_workers=min(6,len(subjobs)))
        try:
            futs=[ex.submit(work,i,k,t,sid) for i,(k,t,sid) in enumerate(subjobs)]
            deadline=started+900
            while not all(f.done() for f in futs):
                if time.time()>deadline:
                    notes.append("Hard time limit (15 min): showing finished clues, slow tools stopped waiting.")
                    for _e_name in [e["name"] for e in (JOBS.get(job_id) or {}).get("engines",[])]:
                        pass
                    with JOBS_LOCK:
                        for _e in (JOBS.get(job_id) or {}).get("engines",[]):
                            if _e["status"] in ("waiting","running"): _e["status"]="timed_out"
                    break
                with JOBS_LOCK:
                    cancelled=bool((JOBS.get(job_id) or {}).get("cancelled"))
                if cancelled:
                    with JOBS_LOCK:
                        for _e in (JOBS.get(job_id) or {}).get("engines",[]):
                            if _e["status"] in ("waiting","running"): _e["status"]="cancelled"
                    set_job(job_id,status="CANCELLED",done=True,percent=100,notes=notes,stage="Cancelled",
                            simple="✋ Cancelled. Tools already running finish in background, nothing saved.")
                    return
                parts=[]; pcts=[]
                for kind,target,sid in subjobs:
                    with JOBS_LOCK:
                        sj=dict(JOBS.get(sid) or {})
                        _sm=sj.get('simple','Working…')
                    if sj.get('done'): _sm='finished'
                    parts.append(f"{CLUE_ICONS.get(kind,'')} {CLUE_LABELS.get(kind,kind)} {target.strip(chr(34))}: {_sm}")
                    pcts.append(sj.get("percent",10))
                set_job(job_id,simple=" · ".join(parts),
                        percent=max(10,min(88,int(sum(pcts)/max(1,len(pcts))*0.88))))
                time.sleep(2)
            for f in futs:
                if f.done():
                    try: f.result()
                    except Exception: pass
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
        groups=merge_multi([p for p in per_clue if p])
        set_job(job_id, live_groups=groups, stage="Finalizing", simple="OMNISCOPE finishing…", percent=89)
        raw_clues=[(k,t.strip('"')) for k,t in clues]
        profile_clues=[]
        if v13:
            try:
                for k,t in raw_clues:
                    if k=="username":
                        set_job(job_id,simple="✅ WhatsMyName verifying accounts…",percent=90)
                        verified,contradicted,wnote=_call_timeout(lambda: v13.whatsmyname_verify(t,groups.get("Accounts",[])),120,(set(),set(),"WhatsMyName verify timed out."))
                        for a in groups.get("Accounts",[]):
                            h=host_key(a)
                            if h in verified:
                                a["wmn"]="verified"
                                if "WhatsMyName verify" not in a.get("tools",[]): a["tools"].append("WhatsMyName verify")
                            elif h in contradicted:
                                a["wmn"]="contradicted"
                        if wnote: notes.append(wnote)
                for items in groups.values():
                    for it in items or []: _score_item(it)
                set_job(job_id,simple="🪪 Profile reader opening public profiles…",percent=93,live_groups=groups)
                p_items,profile_clues,_fields,p_note=_call_timeout(lambda: v13.profile_reader(groups.get("Accounts",[])),180,([],[],{},"Profile reader timed out."))
                if p_items:
                    for it in p_items:
                        it["clues"]=["Profile reader"]; _score_item(it)
                    groups["Profiles"]=p_items
                if p_note: notes.append(p_note)
            except Exception as e:
                notes.append("v13 verify/profile problem: "+str(e)[:80])
        if deep and any(k in ("username","email","website","phone") for k,_ in clues):
            set_job(job_id,simple="🔍 Deep Scan following new clues… wait",percent=95,live_groups=groups)
            first_kind,first_target=next(((k,t) for k,t in clues if k in ("username","email","website","phone")),clues[0])
            exclude=set()
            for k,t in raw_clues:
                exclude.add(t.lower())
                if k=="email": exclude.add(t.split("@")[0].lower())
            groups=_call_timeout(lambda: deep_scan(job_id,groups,first_kind,first_target.strip('"'),notes,exclude=exclude,extra_clues=profile_clues),330,groups)
            for items in groups.values():
                for it in items or []: _score_item(it)
            groups["Accounts"].sort(key=lambda x:(-len([c for c in x.get("clues",[]) if c!="Deep"]),
                                                   -len(x.get("tools",[])), x["text"].lower()))
        if v13:
            try:
                set_job(job_id,simple="OMNISCOPE finishing…",percent=97,live_groups=groups)
                risk_score=_call_timeout(lambda: v13.smart_analyze(groups,raw_clues,notes),60,0)
                notes.append(f"🎯 Risk score {risk_score}/100. Raw results always visible; smart/AI never upgrades weak matches.")
            except Exception as e:
                notes.append("Smart analysis problem: "+str(e)[:80])
        quality=None
        if v14:
            try:
                _engines=[]
                for k,_t in clues:
                    for e in ENGINES_FOR.get(k,[]):
                        if e not in _engines: _engines.append(e)
                set_job(job_id,simple="OMNISCOPE finishing…",percent=98,live_groups=groups)
                quality=_call_timeout(lambda: v14.investigation_quality(groups,notes,_engines,raw_clues,started_at),60,None)
            except Exception as e:
                notes.append("Quality score problem: "+str(e)[:80])
        groups["Person"]=person_summary(raw_clues,groups)
        if groups.get("Risk"):
            groups["Person"].append({"text":groups["Risk"][0]["text"],"link":None,"type":"PERSON"})
        count=sum(len(v) for k,v in groups.items() if k!="Person")
        dbl=sum(1 for a in groups.get("Accounts",[]) if a.get("badge")=="🟢🟢")
        notes.append(f"🧩 {len(clues)} clue(s) merged, no copies. 🟢🟢 {dbl} account(s) found from 2+ clues.")
        scan_id=case_id=case_name=None
        set_job(job_id,simple="OMNISCOPE finishing…",percent=99,live_groups=groups,stage="Saving")
        if _cancelled(job_id):
            return
        if cases_mod:
            try:
                with JOBS_LOCK:
                    _job=dict(JOBS.get(job_id) or {})
                engines=[]
                for k,_t in clues:
                    for e in ENGINES_FOR.get(k,[]):
                        if e not in engines: engines.append(e)
                if deep: engines.append("Deep Scan")
                scan_id,case_id=_call_timeout(lambda: cases_mod.save_scan(
                    _job.get("case_id"),_job.get("case_name"),
                    [{"kind":k,"target":t.strip('"')} for k,t in clues],deep,engines,notes,groups,
                    started_at,time.time()-started,host_key_fn=host_key,quality=quality),60,(None,None))
                if case_id:
                    _c=cases_mod.get_case(case_id)
                    case_name=_c["case"]["name"] if _c else None
            except Exception as e:
                notes.append("Case save problem: "+str(e)[:80])
        set_job(job_id,status="FINISHED",done=True,percent=100,groups=groups,notes=notes,quality=quality,stage="Completed",
                scan_id=scan_id,case_id=case_id,case_name=case_name,
                simple=f"✅ Done! Found {count} things")
    except Exception as e:
        set_job(job_id,status="ERROR-FAILED",done=True,percent=100,notes=notes,
                groups={"Accounts":[],"Emails":[],"Websites":[],"Breaches":[],"Info":[],"Other":[],"Clues":[],"Links":[],"Photo":[],"Person":[],"Profiles":[],"Smart":[],"Risk":[]},
                simple="❌ Problem, try again: "+str(e)[:100])


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def send_bytes(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def send_json(self, code, obj):
        self.send_bytes(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/":
            return self.send_bytes(200, PAGE.encode(), "text/html; charset=utf-8")
        if u.path in ("/omniscope.png", "/omniscope.ico", "/spiderfoot.png", "/spiderfoot.ico"):
            p = os.path.join(BASE, u.path[1:])
            if os.path.exists(p):
                return self.send_bytes(200, open(p, "rb").read(),
                                       "image/png" if p.endswith("png") else "image/x-icon")
            return self.send_json(404, {"error": "no logo"})
        if u.path == "/api/download":
            name = os.path.basename((q.get("file") or [""])[0])
            p = os.path.join(BASE, "easy-results", "photo", name)
            if name.startswith("clean-") and os.path.exists(p):
                body = open(p, "rb").read()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", "attachment; filename=" + name)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body); return
            return self.send_json(404, {"error": "file not found"})
        if u.path == "/api/health":
            try:
                ping = sf_get("/ping")
                return self.send_json(200, {"ok": True, "easy": VERSION, "build": BUILD, "spiderfoot": ping})
            except Exception as e:
                return self.send_json(200, {"ok": False, "error": str(e)})
        if cases_mod and u.path == "/api/cases":
            rows = cases_mod.list_cases((q.get("search") or [""])[0], (q.get("sort") or ["newest"])[0])
            for r in rows:
                try: r["encrypted"] = cases_mod.is_encrypted(r["id"])
                except Exception: r["encrypted"] = False
            return self.send_json(200, rows)
        if cases_mod and u.path == "/api/scans":
            return self.send_json(200, cases_mod.list_scans())
        if cases_mod and u.path == "/api/settings":
            return self.send_json(200, cases_mod.get_settings())
        if cases_mod and u.path == "/api/compare":
            try:
                d = cases_mod.compare_scans(int((q.get("a") or [0])[0]), int((q.get("b") or [0])[0]))
            except Exception:
                d = None
            return self.send_json(200 if d else 404, d or {"error": "scan not found"})
        if cases_mod and u.path == "/api/export":
            try:
                scan = cases_mod.get_scan(int((q.get("scan_id") or [0])[0]))
            except Exception:
                scan = None
            if not scan:
                return self.send_json(404, {"error": "scan not found"})
            fmt = (q.get("format") or ["md"])[0]
            fname = "omniscope-" + cases_mod.slug(scan.get("case_name")) + "-scan" + str(scan["id"])
            if fmt == "pdf":
                body, ctype, fname = cases_mod.export_pdf(scan), "application/pdf", fname + ".pdf"
            else:
                body, ctype, fname = cases_mod.export_markdown(scan).encode(), "text/markdown; charset=utf-8", fname + ".md"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", "attachment; filename=" + fname)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body); return
        if cases_mod and re.fullmatch(r"/api/cases/\d+", u.path):
            d = cases_mod.get_case(int(u.path.rsplit("/", 1)[1]))
            return self.send_json(200 if d else 404, d or {"error": "case not found"})
        if cases_mod and re.fullmatch(r"/api/scans/\d+", u.path):
            d = cases_mod.get_scan(int(u.path.rsplit("/", 1)[1]))
            return self.send_json(200 if d else 404, d or {"error": "scan not found"})
        if u.path.startswith("/translations/") and u.path.endswith(".json"):
            name = os.path.basename(u.path)
            if re.fullmatch(r"[A-Za-z-]+\.json", name):
                p = os.path.join(BASE, "translations", name)
                if os.path.exists(p):
                    return self.send_bytes(200, open(p,"rb").read(), "application/json; charset=utf-8")
            return self.send_json(404, {"error": "translation not found"})
        if u.path == "/api/sources":
            return self.send_json(200, v13.SOURCES if v13 else [])
        if u.path == "/api/graph" and cases_mod and v13:
            try:
                scan = cases_mod.get_scan(int((q.get("scan_id") or [0])[0]))
            except Exception:
                scan = None
            if not scan:
                return self.send_json(404, {"error": "scan not found"})
            clues = [(c.get("kind",""), c.get("target","")) for c in scan.get("clues") or []]
            return self.send_json(200, v13.graph_data(scan.get("groups") or {}, clues,
                                                      scan.get("started_at") or ""))
        if u.path == "/api/status":
            sid = (q.get("id") or [""])[0]
            with JOBS_LOCK:
                job = dict(JOBS.get(sid) or {})
            if not job:
                return self.send_json(404, {"error": "scan not found"})
            return self.send_json(200, {"status": job.get("status", "RUNNING"),
                                        "simple": job.get("simple", "Working…"),
                                        "done": bool(job.get("done")),
                                        "percent": 100 if (job.get("done") and job.get("status")!="CANCELLED") else max(0,min(99,job.get("percent",30))),
                                        "heartbeat_age_s": round(time.time()-job.get("heartbeat_ts",time.time()),1),
                                        "notes": job.get("notes", []), "target": job.get("target",""), "kind": job.get("kind",""), "clues": job.get("clues",[]),
                                        "scan_id": job.get("scan_id"), "case_id": job.get("case_id"), "case_name": job.get("case_name"),
                                        "engines": job.get("engines", []), "stage": job.get("stage",""),
                                        "elapsed_s": round(time.time()-job.get("started_ts", time.time()),1) if job.get("started_ts") else 0,
                                        "live_groups": job.get("live_groups"), "quality": job.get("quality"),
                                        "live_counts": {"findings": sum(len(v or []) for k,v in ((job.get("groups") if job.get("done") else None) or job.get("live_groups") or job.get("groups") or {}).items() if k!="Person"),
                                                        "accounts": len(((job.get("groups") if job.get("done") else None) or job.get("live_groups") or job.get("groups") or {}).get("Accounts",[])),
                                                        "websites": len(((job.get("groups") if job.get("done") else None) or job.get("live_groups") or job.get("groups") or {}).get("Websites",[]))},
                                        "groups": job.get("groups")})
        return self.send_json(404, {"error": "not found"})
    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/photo":
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except Exception:
                return self.send_json(400, {"error": "bad photo"})
            groups, err = run_photo(str(body.get("filename","photo.jpg")), str(body.get("data","")))
            if err:
                return self.send_json(400, {"error": err})
            count = sum(len(v) for v in groups.values())
            return self.send_json(200, {"simple": f"✅ Done! Found {count} things", "groups": groups})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except Exception:
            return self.send_json(400, {"error": "bad request"})
        if cases_mod and path == "/api/cases":
            try:
                cid, created = cases_mod.create_case(body.get("name"))
                return self.send_json(200, {"id": cid, "created": created})
            except Exception as e:
                return self.send_json(400, {"error": str(e)})
        if cases_mod and path == "/api/settings":
            return self.send_json(200, cases_mod.set_settings(body))
        if path in ("/api/backup","/api/backup/validate","/api/backup/restore") and cases_mod and v14:
            try:
                if path == "/api/backup":
                    body_bytes = v14.create_backup(cases_mod.DB_PATH, body.get("case_ids"), body.get("password") or None)
                    self.send_response(200); self.send_header("Content-Type","application/zip")
                    self.send_header("Content-Disposition","attachment; filename=omniscope-backup.zip")
                    self.send_header("Content-Length",str(len(body_bytes))); self.end_headers()
                    self.wfile.write(body_bytes); return
                raw = base64.b64decode(str(body.get("data") or ""), validate=True)
                if len(raw) > 200*1024*1024: raise ValueError("Backup too large")
                if path == "/api/backup/validate":
                    return self.send_json(200, v14.validate_backup(raw, body.get("password") or None))
                mode = str(body.get("mode") or "new")
                if mode not in ("new","skip","individual"): raise ValueError("Bad restore mode")
                return self.send_json(200, v14.restore_backup(cases_mod.DB_PATH, raw, body.get("password") or None, mode, body.get("choices")))
            except Exception as e:
                return self.send_json(400, {"error": str(e)[:200]})
        if path == "/api/ai" and cases_mod and v13:
            scan = None
            try:
                scan = cases_mod.get_scan(int(body.get("scan_id") or 0))
            except Exception:
                scan = None
            if not scan:
                return self.send_json(404, {"error": "scan not found — run/save a scan first"})
            question = str(body.get("question") or "Summarize this investigation.")[:500]
            clues = [(c.get("kind",""), c.get("target","")) for c in scan.get("clues") or []]
            model = "qwen3.5:4b"
            try: model = cases_mod.get_settings().get("ai_model") or model
            except Exception: pass
            return self.send_json(200, v13.ai_answer(scan.get("groups") or {}, clues,
                                                      scan.get("notes") or [], question, model))
        if path == "/api/privacy/cleanup-photos" and v13:
            return self.send_json(200, {"ok": True, "removed": v13.cleanup_photos()})
        m2 = re.fullmatch(r"/api/cases/(\d+)/(encrypt|decrypt)", path)
        if cases_mod and m2:
            cid, action = int(m2.group(1)), m2.group(2)
            try:
                if action == "encrypt":
                    ok = cases_mod.encrypt_case(cid, body.get("password"))
                    return self.send_json(200 if ok else 404, {"ok": bool(ok)} if ok else {"error": "case not found"})
                restored = cases_mod.decrypt_case(cid, body.get("password"))
                return self.send_json(200, {"ok": True, "restored": restored})
            except Exception as e:
                return self.send_json(400, {"error": str(e)})
        if path == "/api/cancel":
            jid = str(body.get("id", ""))
            with JOBS_LOCK:
                job = JOBS.get(jid)
                already = bool(job and job.get("done"))
            if job and not already:
                with JOBS_LOCK:
                    for _e in job.get("engines", []):
                        if _e["status"] in ("waiting", "running"):
                            _e["status"] = "cancelled"
                set_job(jid, cancelled=True, status="CANCELLED", done=True, stage="Cancelled",
                        percent=min(99, job.get("percent", 99)),
                        simple="Cancelled. Tools already running finish in background, nothing saved.")
            return self.send_json(200, {"ok": True, "already_done": already})
        m = re.fullmatch(r"/api/cases/(\d+)/(rename|delete)", path)
        if cases_mod and m:
            cid, action = int(m.group(1)), m.group(2)
            try:
                ok = cases_mod.rename_case(cid, body.get("name")) if action == "rename" else cases_mod.delete_case(cid)
            except Exception as e:
                return self.send_json(400, {"error": str(e)})
            return self.send_json(200 if ok else 404, {"ok": bool(ok)} if ok else {"error": "case not found"})
        if path != "/api/start":
            return self.send_json(404, {"error": "not found"})
        job_id = uuid.uuid4().hex[:16]
        deep = bool(body.get("deep", True))
        if isinstance(body.get("clues"), dict):
            clues = []
            for kind in ("name", "username", "email", "phone", "website", "ip"):
                targets, err = parse_clue_values(kind, body["clues"].get(kind, ""))
                if err:
                    return self.send_json(400, {"error": CLUE_LABELS[kind] + ": " + err})
                clues.extend((kind, target) for target in targets)
            if not clues:
                return self.send_json(400, {"error": "Fill at least 1 box."})
            if len(clues) > MAX_TOTAL_CLUES:
                return self.send_json(400, {"error": f"Too many clues together (max {MAX_TOTAL_CLUES}). Remove some."})
            display = " + ".join(t.strip('"') for _, t in clues)
            with JOBS_LOCK:
                JOBS[job_id] = {"status": "RUNNING", "done": False, "percent": 5,
                                "simple": "Starting…", "notes": [], "groups": None,
                                "target": display, "kind": "multi",
                                "case_id": body.get("case_id"), "case_name": body.get("case_name"),
                                "clues": [{"kind": k, "target": t.strip('"')} for k, t in clues]}
            threading.Thread(target=run_multi, args=(job_id, clues, deep), daemon=True).start()
            return self.send_json(200, {"id": job_id})
        target, err = validate(str(body.get("type", "")), str(body.get("target", "")))
        if err:
            return self.send_json(400, {"error": err})
        kind = str(body.get("type", ""))
        with JOBS_LOCK:
            JOBS[job_id] = {"status": "RUNNING", "done": False, "percent": 5,
                            "simple": "Starting…", "notes": [], "groups": None,
                            "target": target.strip('"') if kind != "password" else "password", "kind": kind,
                            "case_id": body.get("case_id"), "case_name": body.get("case_name"),
                            "clues": [{"kind": kind, "target": target.strip('"')}]}
        if kind == "password":
            threading.Thread(target=run_job, args=(job_id, kind, target, False), daemon=True).start()
        else:
            threading.Thread(target=run_multi, args=(job_id, [(kind, target)], deep), daemon=True).start()
        return self.send_json(200, {"id": job_id})
if __name__ == "__main__":
    class Server(ThreadingHTTPServer):
        allow_reuse_address = False
    Server(("127.0.0.1", int(os.environ.get("EASY_PORT", "5074"))), H).serve_forever()

