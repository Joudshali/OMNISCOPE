# Privacy

- **Local first.** Cases, scans, findings and settings live in a local
  SQLite database (`omniscope.db`) on your PC. There is no OMNISCOPE cloud,
  account or telemetry.
- **What leaves your PC:** a scan queries public sources about the clues you
  type (for example username sites, breach lookups, certificate logs, IP and
  domain registries). That is how OSINT works; the clue itself is sent to
  those services. The Sources page in the app lists every engine and source.
- **Passwords:** only a 5-character SHA-1 hash prefix is sent for the leaked
  password check. The full password never leaves your PC and is never saved.
- **Photos:** metadata is read locally with ExifTool. Originals are
  auto-deleted by default. Reverse-image buttons open external sites; the
  app warns you before anything is uploaded anywhere.
- **AI assistant:** runs against your local Ollama model and only reads the
  saved case you open. Nothing is sent to a cloud AI.
- **Backups** exclude password-check passwords, photo originals and tokens.
  Encrypted backups/cases cannot be recovered without the password.
- **Your responsibility:** only check yourself or authorized targets, and
  treat findings as leads, not proof — same-name false positives exist and
  the app labels confidence instead of claiming identity.
