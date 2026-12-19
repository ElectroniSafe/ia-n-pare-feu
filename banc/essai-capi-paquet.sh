#!/bin/bash
# Essai hors ligne CAPI-PAQUET (10/12/2026) : le postinst du paquet crowdsec (1.8.3, /var/lib/dpkg/info/crowdsec.postinst
# relu au banc le 10/12, lignes 35-45) fait « cscli capi register » si debconf crowdsec/capi vaut true (défaut du
# gabarit : true). Inscription du banc le 07/12 à 08:58:31 par cette voie. Ici, dans un environnement simulé :
# les préréglages debconf d'install.sh, pris AVANT tout apt qui installe crowdsec, sont joués contre une base debconf
# simulée, puis la logique du postinst (reproduite ci-dessous) : crowdsec/capi=false, crowdsec/lapi=true, AUCUN
# « capi register », online_api_credentials.yaml SANS identifiant (le postinst crée toujours un fichier VIDE, 0 octet,
# sans condition : « install -m 600 /dev/null »). Témoin : sans préréglage, « capi register » EST appelé.
#   bash banc/essai-capi-paquet.sh [install.sh]
# Licence : GPL-3.0-or-later
set -euo pipefail
RACINE=$(cd "$(dirname "$0")/.." && pwd)
[ -n "$RACINE" ] && [ "$RACINE" != / ] || { echo "racine des sources introuvable : refus"; exit 2; }
INSTALL=${1:-$RACINE/install.sh}
T=$(mktemp -d)
case "$T" in ""|/|/tmp|/tmp/) echo "dossier temporaire invalide : refus"; exit 2 ;; esac
trap 'rm -rf -- "$T"' EXIT
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK + 1)); echo "ok      $1"; else KO=$((KO + 1)); echo "ÉCHEC   $1"; [ -n "${3:-}" ] && echo "        $3"; fi; return 0; }
set +e +o pipefail
I=$(sed 's/\r$//' "$INSTALL")
# première ligne qui installe crowdsec : appel de depots_editeurs (apt des éditeurs) ou apt Ubuntu du paquet
n_apt=$(grep -n -m1 -E '^depots_editeurs( |$)' <<<"$I" | cut -d: -f1)
n_set=$(grep -n -m1 '^echo "crowdsec crowdsec/capi boolean false" | debconf-set-selections$' <<<"$I" | cut -d: -f1)
n_lapi=$(grep -n -m1 '^echo "crowdsec crowdsec/lapi boolean true" | debconf-set-selections$' <<<"$I" | cut -d: -f1)
n_env=$(grep -n -m1 '^export CROWDSEC_SETUP_UNATTENDED_DISABLE=1$' <<<"$I" | cut -d: -f1)
v "P1 préréglages crowdsec/capi=false et crowdsec/lapi=true AVANT le premier apt qui installe crowdsec" \
  "$([ -n "$n_apt" ] && [ -n "$n_set" ] && [ -n "$n_lapi" ] && [ "$n_set" -lt "$n_apt" ] && [ "$n_lapi" -lt "$n_apt" ]; echo $?)" \
  "apt=$n_apt capi=$n_set lapi=$n_lapi"
v "P2 « cscli setup unattended » du postinst sauté (CROWDSEC_SETUP_UNATTENDED_DISABLE=1 exporté avant l'apt)" \
  "$([ -n "$n_env" ] && [ -n "$n_apt" ] && [ "$n_env" -lt "$n_apt" ]; echo $?)"

# ---------------------------------------------------------------- simulation : debconf + postinst (logique relue)
simuler() {   # <dossier> <préréglages (lignes d'install.sh)> ; écrit cscli.log
  local d=$1; mkdir -p "$d/cs"; : > "$d/debconf"; : > "$d/cscli.log"
  debconf-set-selections() { cat >> "$d/debconf"; }
  eval "$2"
  unset -f debconf-set-selections
  db_get() {   # valeur préréglée, sinon défaut du gabarit (crowdsec.templates du paquet : lapi true, capi true)
    RET=$(awk -v q="$1" '$2 == q && $3 != "seen" {v = $4} END {print v}' "$d/debconf")
    [ -n "$RET" ] || case "$1" in crowdsec/lapi|crowdsec/capi) RET=true ;; esac
  }
  db_input() { :; }; db_go() { :; }   # DEBIAN_FRONTEND=noninteractive : aucune question posée
  cscli() { echo "cscli $*" >> "$d/cscli.log"; }
  local CS=$d/cs LAPI CAPI
  # --- crowdsec.postinst 1.8.3, « configure », lignes 21-45 (relues au banc le 10/12/2026) ---
  if [ ! -f "$CS/local_api_credentials.yaml" ] || [ ! -f "$CS/online_api_credentials.yaml" ]; then
    [ -f "$CS/local_api_credentials.yaml" ] || install -m 600 /dev/null "$CS/local_api_credentials.yaml"
    [ -f "$CS/online_api_credentials.yaml" ] || install -m 600 /dev/null "$CS/online_api_credentials.yaml"
    db_input medium crowdsec/lapi || true; db_go || true
    db_get crowdsec/lapi; LAPI=$RET
    if [ "$LAPI" = true ]; then
      db_input medium crowdsec/capi || true; db_go || true
      db_get crowdsec/capi; CAPI=$RET
      [ -s "$CS/local_api_credentials.yaml" ] || cscli machines add -a --force --error
      if [ "$CAPI" = true ]; then cscli capi register --error; fi
    fi
  fi
  unset -f db_get db_input db_go cscli
}
pre=$(head -n "${n_apt:-0}" <<<"$I" | grep -E '^echo "crowdsec crowdsec/[a-z_]+ [a-z]+ [^"]*" \| debconf-set-selections$')
simuler "$T/box" "$pre"
capi=$(awk '$2 == "crowdsec/capi" {v = $4} END {print v}' "$T/box/debconf")
v "P3 après install.sh simulé : debconf porte crowdsec/capi=false" "$([ "$capi" = false ]; echo $?)" "capi=$capi"
v "P4 aucun « cscli capi register » (le paquet ne s'inscrit jamais seul) ; API locale gardée (machines add)" \
  "$(! grep -q 'capi register' "$T/box/cscli.log" && grep -q 'machines add' "$T/box/cscli.log"; echo $?)" "$(tr '\n' '|' < "$T/box/cscli.log")"
v "P5 online_api_credentials.yaml sans identifiant (fichier vide de 0 octet créé par le postinst, jamais rempli)" \
  "$([ -f "$T/box/cs/online_api_credentials.yaml" ] && [ ! -s "$T/box/cs/online_api_credentials.yaml" ]; echo $?)"
simuler "$T/temoin" ""
v "P6 témoin SANS préréglage : le postinst appelle « cscli capi register » (l'essai voit bien le défaut)" \
  "$(grep -q 'capi register' "$T/temoin/cscli.log"; echo $?)"
echo "$OK réussis / $KO échoué(s)"
[ "$KO" = 0 ]
