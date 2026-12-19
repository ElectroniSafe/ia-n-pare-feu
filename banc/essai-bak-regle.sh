#!/bin/bash
# Essai hors ligne BAK-REGLE (10/12/2026) : une copie de secours .bak_ ne remplace JAMAIS une autre. Pour install.sh
# (sauve, bak_nom), bin/ianpf-secours et bin/ianpf-ssh-durcir (bak_nom) : deux copies du même fichier dans la même
# seconde donnent deux fichiers distincts, chacun avec son contenu ; le nom porte l'horloge réelle (AAAAMMJJ_HHMMSS du
# moment) et le PID ; plus aucune copie à nom fixe (« .bak_$TS ») dans install.sh, bin/ ni banc/.
#   bash banc/essai-bak-regle.sh [racine des sources à juger]   (échoue sur l'ancien code)
# Licence : GPL-3.0-or-later
set -euo pipefail
RACINE=$(cd "$(dirname "$0")/.." && pwd)
SRC=${1:-$RACINE}
[ -n "$SRC" ] && [ "$SRC" != / ] || { echo "racine des sources introuvable : refus"; exit 2; }
T=$(mktemp -d)
case "$T" in ""|/|/tmp|/tmp/) echo "dossier temporaire invalide : refus"; exit 2 ;; esac
trap 'rm -rf -- "$T"' EXIT
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK + 1)); echo "ok      $1"; else KO=$((KO + 1)); echo "ÉCHEC   $1"; [ -n "${3:-}" ] && echo "        $3"; fi; return 0; }
set +e +o pipefail
# date figée sur une seule seconde : les deux copies tombent forcément dans la même seconde
mkdir -p "$T/bin"; printf '#!/bin/sh\necho 20261210_135500\n' > "$T/bin/date"; chmod +x "$T/bin/date"
for f in install.sh bin/ianpf-secours bin/ianpf-ssh-durcir; do
  d="$T/$(basename "$f")"; mkdir -p "$d"
  fonctions=$(sed 's/\r$//' "$SRC/$f" | sed -n '/^cp_n() {/,/^}$/p; /^bak_nom() {/,/^}$/p; /^sauve() {/p')
  echo un > "$d/fichier"
  ( PATH="$T/bin:$PATH"; eval "$fonctions"
    if type sauve >/dev/null 2>&1; then sauve "$d/fichier"; echo deux > "$d/fichier"; sauve "$d/fichier"
    elif type bak_nom >/dev/null 2>&1; then
      cp -an "$d/fichier" "$(bak_nom "$d/fichier")"; echo deux > "$d/fichier"; cp -an "$d/fichier" "$(bak_nom "$d/fichier")"
    fi ) >/dev/null 2>&1
  n=$(ls "$d"/fichier.bak_* 2>/dev/null | wc -l)
  c=$(cat "$d"/fichier.bak_* 2>/dev/null | sort | tr '\n' ' ')
  noms=$(cd "$d" && ls fichier.bak_* 2>/dev/null | tr '\n' ' ')
  v "$f : deux copies dans la même seconde = deux fichiers, contenus « un » et « deux » gardés" \
    "$([ "$n" = 2 ] && [ "$c" = "deux un " ]; echo $?)" "copies=$n contenus=[$c] noms=[$noms]"
  v "$f : nom = horloge réelle + PID (fichier.bak_20261210_135500_<pid>[_N])" \
    "$(cd "$d" && ls fichier.bak_* 2>/dev/null | grep -vqE '^fichier\.bak_20261210_135500_[0-9]+(_[0-9]+)?$'; [ $? = 1 ] && [ "$n" -ge 1 ]; echo $?)" "noms=[$noms]"
done
fixes=$(grep -nE '\.bak_\$TS|\.bak_\$\{TS\}' "$SRC/install.sh" "$SRC"/bin/* "$SRC"/banc/*.sh 2>/dev/null | grep -v '\.bak_[0-9]\{8\}' | grep -vE '^[^:]*\.bak_' | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#')
v "plus aucune copie à nom fixe « .bak_\$TS » (install.sh, bin/, banc/)" "$([ -z "$fixes" ]; echo $?)" "$fixes"
echo "$OK réussis / $KO échoué(s)"
[ "$KO" = 0 ]
