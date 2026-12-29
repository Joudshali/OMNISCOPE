# Contributing
Preserve existing features/data, localhost-only, free engines, authorized/public info only. Back up before changes, test regressions, never store passwords/tokens/photo originals. Translations: see TRANSLATIONS.md, run translations/validate_translations.py. New engines need license/maintenance/privacy review and Sources-page entry.

Third-party engines are never bundled: setup.py downloads pinned versions
from their official homes (engines.lock.json, THIRD_PARTY.md). Do not commit
venvs, engine downloads, databases, logs or personal case data — .gitignore
already covers them.
