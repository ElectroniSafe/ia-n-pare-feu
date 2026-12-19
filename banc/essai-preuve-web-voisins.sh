#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : P14B-W3 (10/12/2026). Au passage 14, W3 de preuve-web a vu « '' / NXDOMAIN » :
# la compilation de W1 (hors de l'espace de la box) ignore les voisins IPv6 ; le minuteur de la minute les trouve,
# recompile et recharge Unbound (~5 s sans réponse) pendant la 1re question de W3. On joue ici le VRAI passage W2 -> W3
# de banc/preuve-web.sh avec un faux DNS qui modélise cette course :
#   - tant que les voisins IPv6 n'ont pas été compilés, la 1re question tombe dans le rechargement du minuteur (pas de
#     réponse), puis le minuteur a compilé ;
#   - « $BOX $W horaires » (espace de la box) compile les voisins tout de suite, rechargement fini au retour.
#   V1  W3 réussi (NXDOMAIN pour le site et son sous-domaine)       V2  relevé des voisins fait DANS l'espace de la box
#   V3  W3 n'est pas assoupli : un DNS toujours muet fait toujours échouer W3
# Sur l'ancien preuve-web.sh : V1 et V2 échouent.
#   bash banc/essai-preuve-web-voisins.sh      (Linux / WSL ; aucun réseau, aucun root)
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
P=${PW_PREUVE:-$ICI/preuve-web.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
case "$T" in ""|/|/tmp) echo "dossier temporaire refusé : $T"; exit 2 ;; esac
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ECHEC $1"; fi; }

src=$(tr -d '\r' < "$P")
ed=$(grep -n '^etat_dns() ' <<<"$src" | head -1 | cut -d: -f1)
d=$(grep -n '^r W2 ' <<<"$src" | head -1 | cut -d: -f1)
f=$(grep -n '^r W3 ' <<<"$src" | head -1 | cut -d: -f1)
[ -n "$ed" ] && [ -n "$d" ] && [ -n "$f" ] && [ "$f" -gt "$d" ] || { echo "ECHEC passage W2 -> W3 introuvable dans $P"; echo "Bilan : 0 réussis, 1 échoués."; exit 1; }
{ sed -n "${ed}p" <<<"$src"; sed -n "$((d + 1)),${f}p" <<<"$src"; } > "$T/passage.sh"

jouer() {   # $1 = modèle du DNS : course | muet
  rm -f "$T"/etat-*; : > "$T/journal"
  MODELE=$1 T=$T bash -c '
    set -u
    seq() { local i=$1; while [ "$i" -le "$2" ]; do echo "$i"; i=$((i + 1)); done; }
    sleep() { :; }
    ns() { echo "ns=$*" >> "$T/journal"; local n=$1; shift; NS=$n "$@"; }
    python3() { :; }
    faux_w() {   # « python3 -I ianpf_categories.py horaires » : compile les voisins seulement dans l espace de la box
      [ "${NS:-hote}" = box ] && [ "$1" = horaires ] && touch "$T/etat-voisins"; return 0; }
    dig() {
      local nom=""; for a in "$@"; do case $a in -*|+*|@*) ;; *) nom=$a ;; esac; done
      echo "dig $nom" >> "$T/journal"
      [ "$MODELE" = muet ] && return 9
      if [ ! -f "$T/etat-voisins" ]; then touch "$T/etat-voisins"; return 9; fi   # rechargement du minuteur
      case $nom in *adulte.web-banc.test) echo ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1" ;;
                   *) echo ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2" ;; esac; }
    r() { echo "VERDICT $1 $5 ($4)"; }
    PC="ns pc"; BOX="ns box"; CAM="ns cam"; W="faux_w"
    . "$T/passage.sh"
  ' 2>>"$T/erreurs"
}
s=$(jouer course || true)
c=0; grep -q '^VERDICT W3 0 ' <<<"$s" || c=1; v "V1 W3 réussi malgré le rechargement du minuteur ($(grep '^VERDICT W3' <<<"$s" || echo 'W3 non joué'))" $c
c=0; grep -q '^ns=box faux_w horaires' "$T/journal" || c=1
v "V2 relevé des voisins IPv6 fait dans l'espace de la box avant W3" $c
s=$(jouer muet || true)
c=0; grep -q '^VERDICT W3 1 ' <<<"$s" || c=1; v "V3 DNS toujours muet : W3 échoue toujours (pas d'assouplissement)" $c
echo "Bilan : $OK réussis, $KO échoués."
[ "$KO" = 0 ]
