# Security policy

OMNISCOPE is a local-first tool. Its UI (127.0.0.1:5074) and backend
(127.0.0.1:5051) bind to localhost only and have no authentication, because
they are meant to be reachable only from your own machine.

- Never expose these ports to a network, tunnel or port-forward.
- Only investigate yourself, your own assets, or targets you are authorized
  to check. OMNISCOPE contains no account-hacking, brute-force, phishing or
  private-data features, and contributions adding them will be rejected.
- Password checks send only the first 5 characters of the SHA-1 hash
  (k-anonymity). Full passwords are never sent or stored.
- Photo originals are auto-deleted by default; encrypted cases and backups
  use AES-GCM with PBKDF2-HMAC-SHA256 (200,000 iterations). A forgotten
  password cannot be recovered.
- `setup.py` downloads pinned engines from their official homes and verifies
  published SHA-256 checksums where available (see engines.lock.json).

## Reporting a vulnerability

Please open a GitHub issue with the label `security` describing the problem
without including personal data, real case contents, passwords or tokens.
If the issue could expose other users' data, say so in the title and keep
details minimal until a fix is available.
