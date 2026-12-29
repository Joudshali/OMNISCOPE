# Third-party engines, data and credits

OMNISCOPE's own code is MIT licensed (see [LICENSE](LICENSE)).
**No third-party engine code, binaries or datasets are bundled in this
repository.** `setup.py` downloads each pinned component below from its
official home at install time, into your own machine, where it runs as a
separate local process under its own license. Pinned versions and URLs live
in [engines.lock.json](engines.lock.json).

| Component | Pin | License | Official home |
|---|---|---|---|
| SpiderFoot | 4.0 (tag `v4.0`) | GPL-2.0 at that tag | https://github.com/smicallef/spiderfoot |
| Sherlock | sherlock-project 0.16.2 | MIT | https://github.com/sherlock-project/sherlock |
| Maigret | 0.6.7 | MIT | https://github.com/soxoj/maigret |
| Holehe | 1.61 | GPL-3.0 | https://github.com/megadose/holehe |
| Ignorant | 1.2 | GPL-3.0 | https://github.com/megadose/ignorant |
| theHarvester | 4.6.0 | GPL-2.0-only | https://github.com/laramies/theHarvester |
| Subfinder | 2.17.0 | MIT | https://github.com/projectdiscovery/subfinder |
| dnstwist | 20250130 | Apache-2.0 | https://github.com/elceef/dnstwist |
| ExifTool | 13.71 | Artistic-1.0-Perl OR GPL-1.0-or-later | https://exiftool.org/ |
| socid-extractor | 0.1.2 | MIT | https://github.com/soxoj/socid-extractor |
| WhatsMyName dataset | final dataset (repo archived 2026-11-09) | CC BY-SA 4.0 | https://github.com/WebBreacher/WhatsMyName |

Notes:

- SpiderFoot's current master was relicensed to MIT in May 2022, but the
  tested `v4.0` tag used here carries GPL-2.0. Setup preserves its license
  text as `LICENSE.spiderfoot` after download.
- The WhatsMyName dataset is CC BY-SA 4.0: attribution above, and any
  adapted redistribution of the dataset itself must stay share-alike.
  OMNISCOPE only reads it locally for verification.
- Checksums: Subfinder and ExifTool downloads are verified against
  officially published SHA-256 values in `engines.lock.json`. Components
  without an official checksum are pinned by version/tag and their fetched
  hash is recorded in `setup.log`.
- Python packages installed into the local venvs (pywebview, cryptography,
  phonenumbers, Pillow, requests and each engine's dependencies) keep their
  own licenses; see each package on PyPI.

Public data sources queried at scan time (no keys, free tiers):
crt.sh certificate transparency logs, Wayback Machine, XposedOrNot,
Hudson Rock, Have I Been Pwned Pwned Passwords (k-anonymity range API),
ip-api, RDAP registries, and search-engine result links. Their terms apply
to your use of those services.

## License boundary inside this repo

OMNISCOPE's own code is MIT, with two exceptions: `holehe_runner.py` and
`ignorant_runner.py` import the GPL-3.0 Holehe/Ignorant libraries in-process,
so those two runner files are GPL-3.0-or-later (SPDX headers in the files).
They execute as separate subprocesses; the main app only exchanges plain
JSON data with them and with every other engine (subprocess CLI or localhost
HTTP), and imports no GPL code itself.
