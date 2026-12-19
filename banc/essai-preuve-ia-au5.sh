#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : P14B-IA, AU5 de banc/preuve-ia-autonome.sh (10/12/2026). Au passage 14
# bis, AU5 « Journal de la décision » était passé « ok » alors qu'AU3 n'avait rien isolé : il lisait la DERNIÈRE
# décision « isoler / applique » du journal, laissée par une preuve précédente. On joue ici le VRAI bloc d'AU5 (extrait
# de la preuve) sur un journal de décisions fabriqué :
#   A1  seule une décision ANTÉRIEURE au début de l'essai -> pas « ok »
#   A2  une décision complète postérieure au début -> « ok »
#   A3  une décision postérieure incomplète (sans échéance) -> pas « ok », même si une ancienne était complète
# Sur l'ancienne preuve : A1 échoue.
#   bash banc/essai-preuve-ia-au5.sh      (Linux / WSL ; aucun réseau, aucun root)
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
P=${AU5_PREUVE:-$ICI/preuve-ia-autonome.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
case "$T" in ""|/|/tmp) echo "dossier temporaire refusé : $T"; exit 2 ;; esac
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ECHEC $1 ($3)"; fi; }
# bloc d'AU5 : de « j=$(py "$JA" » à la ligne « r AU5 » exclue
tr -d '\r' < "$P" | awk '/^j=\$\(py "\$JA"/ {on=1} /^r AU5 / {on=0} on' > "$T/au5.sh"
[ -s "$T/au5.sh" ] || { echo "ECHEC bloc AU5 introuvable dans $P"; exit 1; }
py() { python3 -I -B - "$@" <<<"import sys
$(cat)"; }
JA=$T/ia-autodefense.jsonl
dec() {   # <ts> <complete:1|0>
  python3 -I -c 'import json,sys; t=float(sys.argv[1]); c=sys.argv[2]=="1"
print(json.dumps({"ts": t, "auteur": "ia-auto", "action": "isoler", "resultat": "applique", "raison": "r",
                  "donnees": [{"ref": "e1"}], "reversible": True, **({"echeance": "2026-12-10 10:00:00"} if c else {})}))' "$1" "$2"; }
jouer() { ( T0=$1; JA=$JA; . "$T/au5.sh"; echo "$j" ); }
T0=2000000000
dec $((T0 - 3600)) 1 > "$JA"
r=$(jouer $T0 || true); v "A1 décision d'une preuve précédente seule -> pas « ok »" $([ "$r" != ok ]; echo $?) "$r"
dec $((T0 + 5)) 1 >> "$JA"
r=$(jouer $T0 || true); v "A2 décision complète de CET essai -> « ok »" $([ "$r" = ok ]; echo $?) "$r"
dec $((T0 - 3600)) 1 > "$JA"; dec $((T0 + 5)) 0 >> "$JA"
r=$(jouer $T0 || true); v "A3 décision de cet essai incomplète -> pas « ok »" $([ "$r" != ok ]; echo $?) "$r"
echo "Bilan : $OK réussis, $KO échoués."
[ "$KO" = 0 ]
