#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : MAJ-FAUX-VERTS (10/12/2026). Au passage 14 bis, la construction refusée
# n'a produit aucune archive ; P3, P4, P10c et P14 de banc/preuve-maj.sh ont pourtant été comptés RÉUSSIS (le refus
# venait du fichier manquant). Les VRAIS contrôles de preuve-maj.sh (fonctions ref_ok / rr et lignes P3, P4, P10c,
# P14) sont joués ici sans droits :
#   F1  sans archive : P3, P4, P10c et P14 ÉCHOUENT avec « prérequis absent : archive » (jamais réussis)
#   F2  archive de référence valide (empreinte = P1, acceptée en P2) + objets à refuser présents + refus : RÉUSSIS
#   F3  archive présente mais empreinte différente de celle de la construction : ÉCHEC (prérequis absent)
#   F4  preuve-pays (I1-I3) et preuve-portail (P12) : même garde « prérequis absent » avant de juger un refus
# Sur l'ancien preuve-maj.sh (lignes « r Px » jouées telles quelles) : F1 et F3 échouent (P3, P4, P10c, P14 « réussis » sans archive).
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
PM=${FV_PREUVE_MAJ:-$ICI/preuve-maj.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
case "$T" in ""|/|/tmp) echo "dossier temporaire refusé : $T"; exit 2 ;; esac
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
S=$(tr -d '\r' < "$PM")
aides=$(awk '/^P2_OK=0$/{f=1} f{print} f && /^rr\(\) \{/{g=1} g && /^}$/{exit}' <<<"$S")
lignes() { awk -v id="$1" '$0 ~ "^rr? " id " " {f=1} f{print; if ($0 !~ /\\$/) exit}' <<<"$S"; }
jouer() {   # <dossier de travail> : joue les 4 contrôles, écrit « n° verdict obtenu » dans $1/res
  ( set +eu
    T=$1; V1=0.0.1-preuvesaine; VB=0.0.0-rc1; PL=0.0.1; lien_avant=x; c=1; c2=1; m=""; m2=""
    r() { echo "$1 $5 $4" >> "$T/res"; }
    readlink() { echo x; }
    eval "$aides"
    P2_OK=${FV_P2_OK:-0}; A1=$T/r1/ianpf-$V1.tar.gz; H1=${FV_H1:-}
    for id in P3 P4 P10c P14; do
      [ "$id" = P14 ] && [ "${FV_P14_ORDRE_OK:-0}" = 1 ] && c=0
      eval "$(lignes "$id")"
      [ "$id" = P10c ] || c=1
    done ) 2>>"$T/err"
}
# F1 : rien de construit
mkdir -p "$T/f1"; FV_P14_ORDRE_OK=1 jouer "$T/f1"   # cas du passage 14 bis : ordre accepté, archive absente
n=$(grep -c ' 1 prérequis absent : archive' "$T/f1/res" 2>/dev/null || true)
v "F1 sans archive : P3, P4, P10c, P14 en ÉCHEC « prérequis absent : archive »" $([ -n "$aides" ] && [ "${n:-0}" = 4 ]; echo $?) \
  "$(tr '\n' '/' < "$T/f1/res" 2>/dev/null | cut -c1-300) $(head -c 200 "$T/err" 2>/dev/null)"
# F2 : tout est là, refus réels
d=$T/f2; mkdir -p "$d/r1" "$d/r4"; echo archive > "$d/r1/ianpf-0.0.1-preuvesaine.tar.gz"; echo s > "$d/r1/ianpf-0.0.1-preuvesaine.tar.gz.sig"
echo m > "$d/modifiee.tar.gz"; echo s > "$d/autre.sig"; echo b > "$d/r4/ianpf-0.0.0-rc1.tar.gz"; echo s > "$d/r4/ianpf-0.0.0-rc1.tar.gz.sig"
echo o > "$d/o2"; echo s > "$d/o2.sig"
H=$(sha256sum < "$d/r1/ianpf-0.0.1-preuvesaine.tar.gz" | cut -c1-64)
FV_P2_OK=1 FV_H1=$H FV_P14_ORDRE_OK=1 jouer "$d"
n=$(grep -cE '^P(3|4|10c|14) 0 ' "$d/res" 2>/dev/null || true)
v "F2 archive de référence valide + objets à refuser + refus réels : les 4 RÉUSSIS" $([ "${n:-0}" = 4 ]; echo $?) "$(tr '\n' '/' < "$d/res" 2>/dev/null | cut -c1-300)"
# F3 : archive présente mais pas celle de la construction (empreinte différente)
rm -f "$d/res"; FV_P2_OK=1 FV_H1=0000 FV_P14_ORDRE_OK=1 jouer "$d"
v "F3 empreinte de l'archive différente de celle de la construction : P3, P4, P14 en ÉCHEC (prérequis absent)" \
  $([ "$(grep -cE '^P(3|4|14) 1 prérequis absent : archive' "$d/res" 2>/dev/null || true)" = 3 ]; echo $?) "$(tr '\n' '/' < "$d/res" 2>/dev/null | cut -c1-300)"
# F4 : autres séries qui jugent un refus
pa=$(tr -d '\r' < "$ICI/preuve-pays.sh"); po=$(tr -d '\r' < "$ICI/preuve-portail.sh")
c=0
[ "$(grep -c '^if pq "\$T/[a-z.]*"; then r I[123] ' <<<"$pa")" = 3 ] || c=1
[ "$(grep -c 'prérequis absent : importeur ou base à refuser" 1; fi' <<<"$pa")" = 3 ] || c=1
grep -q '^if \[ -s "\$B" \]; then r P12 ' <<<"$po" || c=1
grep -q 'prérequis absent : archive (sauvegarde)" 1; fi' <<<"$po" || c=1
v "F4 preuve-pays I1-I3 et preuve-portail P12 : refus jugé seulement si son objet existe" $c
echo "Bilan : $OK réussis, $KO échoués."
[ "$KO" = 0 ]
