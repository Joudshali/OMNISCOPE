# OMNISCOPE Translations — Contributor Guide

UI strings live in this directory as flat JSON files, one per locale.
Every file must contain **exactly the same keys** as `en.json` (the reference),
with a non-empty translated string for each key.

## Files

| File | Language | Direction |
|---|---|---|
| `en.json` | English (reference) | LTR |
| `ar.json` | Arabic (العربية) | **RTL** |
| `he.json` | Hebrew (עברית) | **RTL** |
| `es.json` | Spanish | LTR |
| `fr.json` | French | LTR |
| `de.json` | German | LTR |
| `pt.json` | Portuguese (Portugal) | LTR |
| `pt-BR.json` | Portuguese (Brazil) | LTR |
| `it.json` | Italian | LTR |
| `nl.json` | Dutch | LTR |
| `pl.json` | Polish | LTR |
| `ru.json` | Russian | LTR |
| `tr.json` | Turkish | LTR |
| `ja.json` | Japanese | LTR |
| `ko.json` | Korean | LTR |
| `zh-CN.json` | Chinese (Simplified, mainland) | LTR |
| `zh-TW.json` | Chinese (Traditional, Taiwan) | LTR |
| `hi.json` | Hindi | LTR |
| `id.json` | Indonesian | LTR |
| `uk.json` | Ukrainian | LTR |
| `template.json` | Copy of `en.json` — starting point for a new locale | LTR |

File names use BCP 47 language tags (`pt-BR`, `zh-CN`, `zh-TW` keep their
region subtag; do not rename them to `pt_br` etc.).

## Format

- Flat object, dotted keys grouped by area: `nav.*`, `hero.*`, `clues.*`,
  `scan.*`, `live.*`, `quality.*`, `backup.*`, `buttons.*`, `empty.*`,
  `errors.*`, `risk.*`, `person.*`, `results.*`, `language.*`, `settings.*`,
  `privacy.*`, `common.*`.
- UTF-8, 2-space indent, keys in the same order as `en.json`.
- Values are plain UI text. Keep them short — buttons and nav labels must fit
  small screens; prefer the term a native speaker would see in similar apps.
- Do **not** translate the product name `OMNISCOPE`, or technical terms such
  as `IP`, `AI`/`IA` equivalents already conventional in your language, and
  keep any `{placeholder}` tokens and trailing punctuation/ellipsis (`…`)
  exactly as in English.
- Translate meaning, not word-for-word. Empty-state and error strings are
  full sentences — translate them as natural sentences.
- Regional variants matter: `pt` (Portugal) vs `pt-BR` (Brazil) and
  `zh-CN` (Simplified) vs `zh-TW` (Traditional) are separate files; do not
  copy one into the other.

## RTL languages (Arabic `ar`, Hebrew `he`)

- Translations are stored in logical order as plain text — do not add
  bidi control characters (U+200E/U+200F/U+202A–U+202E) or reverse strings.
- The app must set `dir="rtl"` (and `lang="ar"` / `lang="he"`) on the root
  element for these locales so layout, nav, and icons mirror correctly.
  Strings alone do not flip the layout.
- Latin-script fragments inside RTL text (e.g. `OMNISCOPE`, `IP`) are fine;
  the browser's bidi algorithm places them. Check hero/empty/error sentences
  visually after editing — punctuation should land at the visual end.
- Numbers, dates, and elapsed times follow the app's locale formatting, not
  the translation files; don't bake digits into strings.
- When adding a new RTL locale (e.g. `fa`, `ur`), add it to the table above
  marked RTL and make sure the app's RTL locale list includes it.

## Adding or updating a translation

1. Copy `template.json` to `<tag>.json` (new locale) or edit the existing file.
2. Translate every value; leave no English fallback and no empty strings.
3. If you add a new UI key, add it to `en.json` first, then to **every**
   locale file and `template.json` in the same position.
4. Run the validator — it must pass before submitting:

   ```sh
   python3 validate_translations.py
   ```

   It checks each file against `en.json` for missing keys, extra keys, and
   empty/non-string values, verifies `template.json` matches `en.json`,
   prints a per-file key count, and exits non-zero on any problem.
5. Spot-check the UI in your language, especially nav, buttons, live engine
   statuses, and (for RTL) mirrored layout.

## Review checklist

- [ ] Validator passes (`exit code 0`)
- [ ] No untranslated English left (except `OMNISCOPE` / `IP`-style terms)
- [ ] Buttons/labels short enough for mobile widths
- [ ] Regional variant respected (`pt` vs `pt-BR`, `zh-CN` vs `zh-TW`)
- [ ] RTL text reads correctly with punctuation at the visual end
