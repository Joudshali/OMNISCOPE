# Install OMNISCOPE v1 (Windows)

Tested platform: Windows 10/11. macOS/Linux are not supported in v1
(engine paths assume Windows `.exe` / `Scripts` layout).

## You need

- Python 3.10 or 3.11 (64-bit) from https://www.python.org/downloads/
  (tick "Add python.exe to PATH"). Python 3.12+ may fail building
  SpiderFoot 4.0-era dependencies.
- Git for Windows (setup clones theHarvester 4.6.0, which is not on PyPI).
- Internet for the one-time engine download (a few hundred MB total).
- Optional: Ollama + a small model (e.g. `qwen3.5:4b`) for the AI assistant.

## Steps

1. Download/clone this repo into a folder you own, e.g. `C:\OMNISCOPE`.
2. Preview the plan (optional): `python setup.py --dry-run`
3. Run `setup.bat`. It downloads pinned engines from their official homes
   (engines.lock.json), verifies published SHA-256 checksums, builds three
   local venvs (`.venv310`, `.venv-tools`, `.venv-harvester`) and self-tests.
   Progress and fetched hashes go to `setup.log`. Re-running is safe and
   never touches your cases database.
4. Run `put-on-desktop.bat` once, then open the Desktop OMNISCOPE icon.
   Manual: UI http://127.0.0.1:5074, backend http://127.0.0.1:5051.
   Both are localhost only — never expose them to a network.

## Troubleshooting

- "OMNISCOPE is not set up yet" — run `setup.bat` first.
- Setup fails building a package — check `setup.log`; most often the Python
  version is too new. Install Python 3.11 and re-run `setup.bat`.
- Window does not open — read `launcher.log` beside the app.
- An engine finds nothing — some sources rate-limit or block; the Scanning
  page shows per-engine status and notes instead of failing the whole scan.
