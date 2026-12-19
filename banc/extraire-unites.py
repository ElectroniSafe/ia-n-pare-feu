#!/usr/bin/env python3
"""Extrait d'install.sh les blocs de variables communes (SANS_ADMIN, SANS_SYSTEMD, CONFINE_*, DURCI) et le texte
des unités demandées, et écrit un script bash qui les génère dans un dossier (sans rien installer).
Usage : extraire-unites.py <install.sh> <dossier> [--banc] unite.service ...  > script.sh
Sert aux essais hors box (essai-service-root.py, systemd-analyze verify)."""
import re
import sys

src, dossier, reste = sys.argv[1], sys.argv[2], sys.argv[3:]
banc = "--banc" in reste
unites = [u for u in reste if u != "--banc"]
s = open(src, encoding="utf-8").read()
out = ["set -eu", f"UNITS='{dossier}'", 'NSOPT=""', 'DEP=""', "NETNS=" + ("rp-box" if banc else '""')]
if banc:
    out.append('NSOPT="NetworkNamespacePath=/run/netns/rp-box"')
# variables multilignes entre apostrophes
for nom in ("SANS_ADMIN", "DURCI", "SANS_SYSTEMD"):
    m = re.search(r"(?ms)^%s='.*?'$" % nom, s)
    assert m, nom
    out.append(m.group(0))
m = re.search(r'(?ms)^if \[ -n "\$\{NETNS:-\}" \]; then\n  CAP_NS=.*?^fi$', s)
assert m, "CAP_NS"
out.append(m.group(0))
m = re.search(r'(?ms)^CONFINE_ROOT=".*?"$', s)
assert m, "CONFINE_ROOT"
out.append(m.group(0))
for u in unites:
    m = re.search(r"(?ms)^cat > \$UNITS/%s <<EOF\n.*?^EOF$" % re.escape(u), s)
    assert m, u
    out.append(m.group(0))
sys.stdout.buffer.write(("\n".join(out) + "\n").encode("utf-8"))
