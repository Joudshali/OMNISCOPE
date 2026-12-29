# Backup & Restore
Settings → Backup & Restore. Archive format versioned ZIP manifest with SHA-256 integrity per payload. Optional AES-GCM encryption, PBKDF2-HMAC-SHA256 200,000 iterations; password never stored/logged; forgotten password cannot be recovered.
Includes cases, scans, findings, quality scores, settings. Excludes password-check passwords, photo originals, tokens, temp files, encrypted-case blobs.
Restore: validate → preview cases/scans/findings/conflicts/version → choose restore-as-new, skip duplicates, or individual (skip duplicates, restore rest) → confirm. Transactional with rollback on failure; existing data never silently overwritten.
