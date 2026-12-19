# Contributing to IA-N Pare-feu

*Version française : [CONTRIBUTING.md](CONTRIBUTING.md)*

IA-N Pare-feu is free software (GPL-3.0-or-later). Contributions are welcome, especially **translation
fixes**: the interface exists in 24 languages, but only **French** is the reference language. The other 23
languages were **machine-translated and only partly reviewed**. If you speak one of them, your corrections
help a lot.

Security vulnerabilities: do **not** open a public issue, write to `security@electronisafe.fr` (see `SECURITY.md`).

## Fixing a translation

### Where the texts are

| What | Files |
|---|---|
| Administration interface (shared texts) | `ui/langues/<language>.json` |
| Administration interface (one file per module) | `ui/langues/<module>/<language>.json` (e.g. `ui/langues/vpn/de.json`) |
| Anti-ransomware guide shown in the interface | `ui/guides/<language>.html` |
| Windows agent for workstations (messages) | `postes/agent-windows/langues/<language>.txt` |

`<language>` is the two-letter code: bg, cs, da, de, el, en, es, et, fi, fr, ga, hr, hu, it, lt, lv, mt, nl, pl,
pt, ro, sk, sl, sv. **French (`fr`) is authoritative**: when in doubt about the meaning, translate the French text.

### Format

- `.json` files: one `"key": "text"` object, UTF-8. Example: `"connexion.titre": "Sign in to the firewall"`.
- Windows agent `.txt` files: one `key=text` line; lines starting with `#` are comments.
- **Plurals**: some texts have several forms separated by `|`, in the order of the language's plural rules
  (French: 2 forms, singular then plural; Czech, Slovak, Polish, Croatian…: 3 forms; Slovenian: 4 forms). Keep
  the same number of forms as in your language's file.

### Rules (otherwise the automatic checks reject the contribution)

1. **Never change a key** (the part before `:` or `=`), never add or remove one.
2. **Never change the `{variables}`**: `{n}`, `{nom}`, `{0}`… must stay exactly as written; you may only move
   them within the sentence. Every text must contain the same variables as the French text with the same key.
3. Do not touch HTML tags (`<b>`, `<a href=…>`), file, command or service names.
4. Keep valid JSON (double quotes escaped as `\"`, no trailing comma).
5. The product is called **IA-N Pare-feu**; we speak of "the **firewall**" (never "firewall PC" or its
   equivalents); "Nx Witness", "CrowdSec", "Suricata"… stay as they are.
6. No key, password or payment link in these files.

### Check locally

Python 3 is enough:

```
python3 -I banc/essai-textes-traductions.py
```

The check verifies, for every language, the JSON, the keys, the `{variables}` and the retired expressions; it
must end with "0 échec(s)". To see the result in the interface without an installed firewall:

```
python3 outils/apercu-interface.py
```

then open http://127.0.0.1:8765 and pick the language at the top of the page (fastapi, uvicorn and jinja2
required; the preview uses demonstration data and changes nothing on your computer).

### Submitting the fix on GitHub

1. Fork https://github.com/ElectroniSafe/ia-n-pare-feu.
2. Edit your language's file(s) (small fixes: directly in GitHub's editor).
3. Open a pull request with the **Translation** template
   (`.github/PULL_REQUEST_TEMPLATE/traduction.md`, add `?template=traduction.md` to the pull request URL): language, files, what was wrong, and whether you are
   a native speaker.
4. Prefer not to edit files? Open an issue with the **Translation** template, quoting the key or a screenshot,
   the current text and your proposal.

By contributing, you agree that your contribution is published under the project's licence (GPL-3.0-or-later).

## Other contributions

Code, documentation, tests: please open an issue first to discuss it. Every change must pass the relevant tests
in `banc/`; any new stored data must have a retention period and a purge (GDPR).
