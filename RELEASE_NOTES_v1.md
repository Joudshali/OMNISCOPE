# OMNISCOPE v1 — First Release

See everything. Simple.

Free, local-first OSINT workspace for Windows. Type every clue you have —
names, usernames, emails, phones, websites, IPs, a photo, a password — and
OMNISCOPE merges the best free engines into one deduped, confidence-labelled
result, auto-saved into a case on your own PC.

## Highlights

- Multi-clue scans (many values per box), Deep Scan following new clues
- Dedicated Scanning page: live progress, per-engine status, live findings
- Merged consensus badges; same-name strangers never merged
- Profile reader, WhatsMyName verification, breach/stealer checks
- Phone intelligence, photo metadata + clean copy, safe password check
- Smart clusters/conflicts, intelligence graph with evidence panels
- Investigation Quality Score (evidence quality, not identity proof)
- Cases, history, compare, PDF/Markdown reports, encrypted cases
- Backup & Restore with integrity checks and optional AES-GCM encryption
- Local AI assistant (optional Ollama), evidence-only with citations
- Privacy Center, custom scrollbar/file-drop/modals, no emojis
- 20 languages with RTL for Arabic/Hebrew
- Localhost only, no account, no paid APIs, no telemetry

## Install

Windows 10/11 + Python 3.10/3.11 + Git. Run `setup.bat` (downloads pinned
engines from their official homes, verifies checksums), then
`put-on-desktop.bat` and open the Desktop icon. See INSTALL.md.

## Known limits

- Windows only in v1. Some sources rate-limit; partial results are labelled.
- WhatsMyName dataset is archived upstream and will decay over time.
- Translations are machine-authored; native-speaker review is welcome.
- Findings are leads with confidence labels, not proof of identity.
