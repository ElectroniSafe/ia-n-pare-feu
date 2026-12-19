#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE de la liaison à la Console CrowdSec (travail CS, 12/12/2026) : faux cscli, aucune
# connexion (root : dans un espace réseau vide, unshare -n). Détail des cas : banc/essai-crowdsec-console.py.
#   bash banc/essai-crowdsec-console.sh        (Linux / WSL ; root conseillé : sinon la sonde hidepid n'est pas jouée -> 77)
# Nettoyage P19 : piège EXIT/INT/TERM (banc/nettoyage-essai.sh) ; aucun serveur d'arrière-plan.
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" != "--dans-espace" ] && [ "$(id -u)" = 0 ] && command -v unshare >/dev/null 2>&1 && unshare -n true 2>/dev/null; then
  exec unshare -n bash "$0" --dans-espace
fi
PY=$(command -v python3 || command -v python)
. "$ICI/banc/nettoyage-essai.sh"
# sous root, les parties A, B, D tournent sous le compte 65534 : son dossier doit être traversable, donc pris dans /tmp
# même quand TMPDIR désigne un dossier root en 700 (p16s d'essai-batterie-codes) ; nettoyé par le piège dans tous les cas
if [ "$(id -u)" = 0 ]; then ESSAI_TMP=$(mktemp -d -p /tmp ianpf-console.XXXXXX); else ESSAI_TMP=$(mktemp -d); fi
chmod 755 "$ESSAI_TMP"
essai_pieger 'rm -rf -- "$ESSAI_TMP"'
"$PY" -I "$ICI/banc/essai-crowdsec-console.py" "$ESSAI_TMP" </dev/null
