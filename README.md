<p align="center"><img src="omniscope.png" width="140" alt="OMNISCOPE logo"></p>

# OMNISCOPE v1 — First Release

**See everything. Simple.**

Free, local-first OSINT workspace for checking your own digital footprint and
authorized investigations of public information. It runs on your PC,
localhost only, with no account, no paid APIs and no telemetry.

<p align="center">
  <a href="https://github.com/Joudshali/OMNISCOPE/releases/tag/v1">
    <img src="docs/cinematic-preview.svg" width="800" alt="OMNISCOPE cinematic launch preview">
  </a>
</p>

<p align="center"><em>OMNISCOPE cinematic launch preview — click for the v1 release.</em></p>

![New Scan](docs/screenshots/new-scan.png)

## What it does

- **Multi-clue scans** — many names, usernames, emails, phones, websites and
  IPs in one scan; more clues make a bigger map and surer results.
- **Merged, deduped findings** with confidence badges: found from 2+ clues,
  agreed by 2+ tools, or single-tool maybe. Same-name strangers are never
  merged into one person.
- **Scanning page** with live progress, per-engine status and live findings,
  then a Results page.
- **Deep Scan** follows new clues found in results, one extra level.
- **Profile reader** opens public profiles (name, bio, photo, links, joined,
  followers) and feeds new clues back into Deep Scan.
- **Verification** re-checks username hits against the WhatsMyName dataset.
- **Breach and stealer checks** (XposedOrNot, Hudson Rock summaries — never
  passwords), **phone intelligence** (carrier, country, timezone, line type,
  messaging/spam links), **photo metadata** (ExifTool, clean-copy download),
  **safe password check** (only a 5-character hash prefix leaves your PC).
- **Smart discovery**: identity clusters, conflicts, provenance, suggested
  next checks. **Intelligence graph** with clickable evidence panels.
- **Investigation Quality Score** — evidence quality, not identity proof.
- **Cases**: auto-save, history, compare scans, PDF/Markdown reports,
  optional AES-GCM encrypted cases, Backup & Restore with integrity checks.
- **Local AI assistant** (optional Ollama model) that answers only from saved
  case evidence, with citations, and says "Unknown" when evidence is absent.
- **Privacy Center**, custom scrollbar/file-drop/warning modals, no emojis.
- **20 languages** with native selector and RTL for Arabic/Hebrew.

![Scanning](docs/screenshots/scanning.png)

## Install (Windows)

Requirements: Windows 10/11, Python 3.10 or 3.11, Git (for theHarvester),
internet for the one-time engine download.

```bat
setup.bat
put-on-desktop.bat
```

Then open the Desktop **OMNISCOPE** icon. UI: http://127.0.0.1:5074 ·
backend: http://127.0.0.1:5051 — both localhost only.

`setup.py` downloads every engine from its official home at pinned versions
(see `engines.lock.json`), verifies published SHA-256 checksums, and builds
local virtual environments. Nothing third-party is bundled in this repo.
Re-running setup is safe: it keeps your cases and settings.
Preview the plan first with `python setup.py --dry-run`.
Details: [INSTALL.md](INSTALL.md).

Optional local AI: install [Ollama](https://ollama.com) and pull a small
model (for example `qwen3.5:4b`). OMNISCOPE works without it.

## Engines and credits

OMNISCOPE merges the best free engines instead of stacking copies:
SpiderFoot, Sherlock, Maigret, Holehe, Ignorant, theHarvester, Subfinder,
dnstwist, ExifTool, socid-extractor and the WhatsMyName dataset, plus public
sources such as crt.sh, Wayback Machine, XposedOrNot and Hudson Rock.
Each keeps its own license — see [THIRD_PARTY.md](THIRD_PARTY.md).
OMNISCOPE's own code is MIT licensed ([LICENSE](LICENSE)).

## Privacy and authorized use

Cases live in a local SQLite database on your PC. No cloud upload of cases,
no telemetry. Scans do query public sources about the clues you type, so
only check yourself, your own assets, or targets you are authorized to
investigate. No face recognition, no private-account access, no hacking
features. See [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md).

## Languages

English, العربية, עברית, Español, Français, Deutsch, Português,
Português (Brasil), Italiano, Nederlands, Polski, Русский, Türkçe, 日本語,
한국어, 简体中文, 繁體中文, हिन्दी, Bahasa Indonesia, Українська.
See [TRANSLATIONS.md](TRANSLATIONS.md).

![Arabic RTL](docs/screenshots/arabic-rtl.png)

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md). New engines need a license,
maintenance and privacy review plus a Sources-page entry.
