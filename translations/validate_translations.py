"""Validate OMNISCOPE translation files: key parity, placeholders, mojibake, untranslated."""
import json, os, re, sys
BASE = os.path.dirname(os.path.abspath(__file__))
LANGS = ['en','ar','he','es','fr','de','pt','pt-BR','it','nl','pl','ru','tr','ja','ko','zh-CN','zh-TW','hi','id','uk']
MOJI = re.compile(r'Ã[\x80-\xbf]|ðŸ|â€|�')
def placeholders(s): return sorted(re.findall(r'\{[a-z]+\}', str(s)))
def main():
    en = json.load(open(os.path.join(BASE,'en.json'),encoding='utf-8'))
    errors, warnings = [], []
    for lang in LANGS:
        path = os.path.join(BASE, lang+'.json')
        if not os.path.exists(path): errors.append(lang+': missing file'); continue
        try: data = json.load(open(path,encoding='utf-8'))
        except Exception as e: errors.append(f'{lang}: invalid JSON {e}'); continue
        missing = sorted(set(en)-set(data)); extra = sorted(set(data)-set(en))
        if missing: errors.append(f'{lang}: missing keys {missing[:10]} ({len(missing)})')
        if extra: errors.append(f'{lang}: extra keys {extra[:10]} ({len(extra)})')
        same = 0
        for k in en:
            if k not in data: continue
            if placeholders(en[k]) != placeholders(data[k]):
                errors.append(f'{lang}:{k} placeholders {placeholders(data[k])} != {placeholders(en[k])}')
            if MOJI.search(str(data[k])): errors.append(f'{lang}:{k} possible mojibake')
            if lang != 'en' and data[k] == en[k] and re.search(r'[A-Za-z]{3,}', str(en[k])): same += 1
        if same: warnings.append(f'{lang}: {same} value(s) identical to English (check if proper noun)')
        print(f'{lang}: {len(data)} keys')
    for w in warnings: print('WARN', w)
    for e in errors: print('ERROR', e)
    print('FAIL' if errors else 'OK', f'({len(errors)} errors, {len(warnings)} warnings)')
    return 1 if errors else 0
if __name__ == '__main__': sys.exit(main())
