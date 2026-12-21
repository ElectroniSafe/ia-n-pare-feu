#!/bin/bash
# Essai local (sans banc, compte sans droits, aucun réseau) du partage CrowdSec (CAPI, choix RGPD du 09/12/2026) :
#   installation par défaut : CAPI désactivée par la configuration, AUCUN « cscli capi register » (donc aucune connexion
#   à api.crowdsec.net) ; case cochée : enregistrement puis activation, vérifiés par la configuration seule (faux cscli,
#   aucun envoi) ; décochée : désactivée, identifiants GARDÉS ; action root « crowdsec_capi » à code.
# Usage : bash banc/essai-crowdsec-capi.sh
# Licence : GPL-3.0-or-later
set -u
SRC=$(cd "$(dirname "$0")/.." && pwd)
if [ "$(id -u)" = 0 ]; then   # compte sans droits (sous root hors banc, les chemins d'essai sont ignorés : voulu)
  C=$(mktemp -d); chmod 755 "$C"; cp "$0" "$C/e.sh"; mkdir -p "$C/bin" "$C/agent"; cp "$SRC/install.sh" "$C/"
  cp "$SRC/bin/ianpf-crowdsec-capi" "$C/bin/"; cp "$SRC/agent/ianpf_action.py" "$C/agent/"; chmod -R a+rX "$C"
  setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp ESSAI_SRC="$C" bash "$C/e.sh" "$@"; rc=$?; rm -rf "$C"; exit $rc
fi
SRC=${ESSAI_SRC:-$SRC}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; [ -f "$T/sortie" ] && sed 's/^/     /' "$T/sortie" | head -5; fi; }
sed 's/\r$//' "$SRC/install.sh" > "$T/install.sh"; sed 's/\r$//' "$SRC/bin/ianpf-crowdsec-capi" > "$T/capi"
I=$T/install.sh

# ---------------------------------------------------------------- install.sh
l_debconf=$(grep -n '^echo "crowdsec crowdsec/capi boolean false" | debconf-set-selections$' "$I" | cut -d: -f1)
l_depots=$(grep -n '^depots_editeurs || {' "$I" | cut -d: -f1)
l_inst=$(grep -n '^apt_sans_ubuntu obligatoire \\$' "$I" | head -1 | cut -d: -f1)
v "install.sh : debconf crowdsec/capi=false posé AVANT toute installation de crowdsec" \
  $([ -n "$l_debconf" ] && [ "$l_debconf" -lt "$l_depots" ] && [ "$l_debconf" -lt "$l_inst" ]; echo $?)
! grep -vE '^[[:space:]]*#' "$I" | grep -qE 'capi +register'
v "install.sh : jamais « cscli capi register »" $?
! grep -vE '^[[:space:]]*#' "$I" | grep -qE 'rm [^;|&]*online_api_credentials'
v "install.sh : online_api_credentials.yaml jamais supprimé" $?
grep -q '^/opt/ianpf/bin/ianpf-crowdsec-capi appliquer --sans-relance' "$I"
v "install.sh : choix posé par « ianpf-crowdsec-capi appliquer » (aucun enregistrement)" $?

# ---------------------------------------------------------------- ianpf-crowdsec-capi (faux cscli / systemctl)
mkdir -p "$T/cs" "$T/fb" "$T/etc"
printf 'api:\n  server:\n    online_client:\n      credentials_path: %s/cs/online_api_credentials.yaml\n' "$T" > "$T/cs/config.yaml"
cat > "$T/fb/cscli" <<'EOF'
#!/bin/bash
echo "$*" >> "$APPELS"
[ "$1 $2" = "capi register" ] || exit 0
[ "${CAPI_RESEAU:-ok}" = ok ] || exit 1
printf 'url: https://api.crowdsec.net/\nlogin: essai-machine\npassword: x\n' > "$CS_ESSAI/online_api_credentials.yaml"
EOF
cat > "$T/fb/systemctl" <<'EOF'
#!/bin/bash
echo "systemctl $*" >> "$APPELS"; [ "$1" = is-active ] && exit 0; exit 0
EOF
chmod +x "$T/fb/"*
capi() { env PATH="$T/fb:$PATH" IANPF_CROWDSEC_DIR="$T/cs" IANPF_CAPI_CHOIX="$T/etc/crowdsec-capi" APPELS="$T/appels" \
           CS_ESSAI="$T/cs" CAPI_RESEAU=${CAPI_RESEAU:-ok} bash "$T/capi" "$@" > "$T/sortie" 2>&1; echo $? > "$T/rc"; }
desactivee() { grep -q '^      credentials_path: ""$' "$T/cs/config.yaml.local" 2>/dev/null; }
: > "$T/appels"
capi appliquer
v "installation par défaut : CAPI désactivée par la configuration (config.yaml.local, credentials_path vide)" $(desactivee; echo $?)
! grep -q 'capi register' "$T/appels"
v "installation par défaut : aucun « cscli capi register » (aucune connexion à api.crowdsec.net)" $?
printf 'url: https://api.crowdsec.net/\nlogin: ancienne\npassword: y\n' > "$T/cs/online_api_credentials.yaml"; h0=$(sha256sum "$T/cs/online_api_credentials.yaml")
capi appliquer
v "identifiants déjà présents, choix par défaut : gardés à l'octet, CAPI quand même désactivée" \
  $([ "$(sha256sum "$T/cs/online_api_credentials.yaml")" = "$h0" ] && desactivee && ! grep -q 'capi register' "$T/appels"; echo $?)
rm -f "$T/cs/online_api_credentials.yaml"; : > "$T/appels"
capi oui
v "case cochée sans identifiants : enregistrement (faux cscli, rien envoyé) puis surcouche retirée, choix « oui »" \
  $([ "$(cat "$T/rc")" = 0 ] && grep -q '^capi register' "$T/appels" && [ ! -e "$T/cs/config.yaml.local" ] && grep -qx oui "$T/etc/crowdsec-capi"; echo $?)
grep -q 'login: essai-machine' "$T/cs/online_api_credentials.yaml" && grep -q 'credentials_path: .*online_api_credentials.yaml' "$T/cs/config.yaml"
v "case cochée : enregistrement vérifié par la configuration seule (identifiants + chemin dans config.yaml)" $?
: > "$T/appels"; capi oui
v "case cochée, identifiants présents : pas de second enregistrement" $(! grep -q 'capi register' "$T/appels"; echo $?)
h1=$(sha256sum "$T/cs/online_api_credentials.yaml"); capi non
v "case décochée : désactivée, identifiants GARDÉS (réversible), choix « non »" \
  $(desactivee && [ "$(sha256sum "$T/cs/online_api_credentials.yaml")" = "$h1" ] && grep -qx non "$T/etc/crowdsec-capi"; echo $?)
capi appliquer
v "réinstallation après « non » : reste désactivée" $(desactivee; echo $?)
capi oui; capi appliquer
v "réinstallation après « oui » : reste active, sans enregistrement" $([ ! -e "$T/cs/config.yaml.local" ]; echo $?)
rm -f "$T/cs/online_api_credentials.yaml"; capi non; : > "$T/appels"; CAPI_RESEAU=coupe capi oui
v "case cochée, éditeur injoignable : échec (code 3), partage laissé désactivé, choix inchangé" \
  $([ "$(cat "$T/rc")" = 3 ] && desactivee && grep -qx non "$T/etc/crowdsec-capi"; echo $?)
printf 'common:\n  log_level: info\n' > "$T/cs/config.yaml.local"; capi non
v "surcouche étrangère : gardée de côté (.avant-ianpf) puis remise à l'activation" \
  $(desactivee && grep -q log_level "$T/cs/config.yaml.local.avant-ianpf"; echo $?)
printf 'url: x\nlogin: l\npassword: p\n' > "$T/cs/online_api_credentials.yaml"; capi oui
grep -q log_level "$T/cs/config.yaml.local" && [ ! -e "$T/cs/config.yaml.local.avant-ianpf" ]
v "  … remise intacte" $?
# 09/12/2026 : « non » veut dire non -> décisions reçues de la CAPI (origines CAPI et lists) purgées, locales gardées
: > "$T/appels"; capi non
grep -qx 'decisions delete --origin CAPI' "$T/appels" && grep -qx 'decisions delete --origin lists' "$T/appels" \
  && ! grep -qE 'decisions delete --(all|origin (crowdsec|cscli))' "$T/appels"
v "case décochée : décisions CAPI et lists purgées (jamais les décisions locales crowdsec / cscli)" $?
: > "$T/appels"; capi appliquer
grep -qx 'decisions delete --origin CAPI' "$T/appels"; v "installation, choix « non » : décisions CAPI restantes purgées" $?
printf 'url: x\nlogin: l\npassword: p\n' > "$T/cs/online_api_credentials.yaml"; capi oui; : > "$T/appels"; capi appliquer
! grep -q 'decisions delete' "$T/appels"; v "choix « oui » : aucune purge" $?
capi non --sans-relance; : > "$T/appels"; capi non --sans-relance
v "« --sans-relance » : CrowdSec jamais relancé" $(! grep -q restart "$T/appels"; echo $?)

# ---------------------------------------------------------------- action root
A=$SRC/agent/ianpf_action.py
grep -q '"crowdsec_capi": a_crowdsec_capi,' "$A" && grep -q '"crowdsec_capi": lambda p: p.get("choix") != "etat",' "$A"
v "action « crowdsec_capi » : présente, code exigé pour oui / non (lecture libre)" $?
grep -q 'msg.crowdsec_capi_active' "$A" && grep -q 'msg.crowdsec_capi_desactivee' "$A"
v "action : évènement à chaque changement" $?
# ---------------------------------------------------------------- désinstallation (P31-CAPI, 16/12)
# le partage, choisi dans l'interface d'IA-N, ne survit pas à IA-N : coupé AVANT le retrait de /opt/ianpf et avant la
# relance de CrowdSec ; choix remis seulement sans --tout
DS=$SRC/bin/ianpf-desinstaller
l_capi=$(grep -n 'ianpf-crowdsec-capi non' "$DS" | head -1 | cut -d: -f1)
l_opt=$(grep -n '^rm -rf /opt/ianpf ' "$DS" | head -1 | cut -d: -f1)
l_cs=$(grep -n 'systemctl try-restart \$s' "$DS" | head -1 | cut -d: -f1)
[ -n "$l_capi" ] && [ -n "$l_opt" ] && [ -n "$l_cs" ] && [ "$l_capi" -lt "$l_opt" ] && [ "$l_capi" -lt "$l_cs" ]
v "désinstallation : partage CrowdSec coupé avant le retrait d'IA-N et la relance de CrowdSec ($l_capi < $l_opt, $l_cs)" $?
grep -q '\[ "\$TOUT" = non \] && \[ -n "\$CAPI_CHOIX" \]' "$DS"
v "désinstallation : choix remis seulement sans --tout" $?
# ---------------------------------------------------------------- services du courrier (P31-FRESHCLAM, 16/12)
# état d'AVANT IA-N noté par install.sh, remis par la désinstallation (avant : clamav-freshclam restait actif et activé)
IN=$SRC/install.sh
F_NOTER=$(sed -n '/^noter_services_courrier() {/,/^}/p' "$IN")
F_REMET=$(sed -n '/^remettre_services_courrier() {/,/^}/p' "$DS")
SC=$(mktemp -d)
cat > "$SC/systemctl" <<'EOF'
#!/bin/bash
echo "$*" >> "$SC_APPELS"
case "$1 $2" in
  "is-enabled clamav-freshclam") echo disabled ;; "is-active clamav-freshclam") echo inactive ;;
  "is-enabled postfix") echo enabled ;; "is-active postfix") echo active ;;
  is-enabled*|is-active*) exit 4 ;;
esac
exit 0
EOF
chmod +x "$SC/systemctl"
# joué comme dans install.sh : set -euo pipefail (P31 : sans « || true », la 1re unité désactivée arrêtait l'installation)
( set -euo pipefail; [ -n "$F_NOTER" ] && eval "$F_NOTER" && PATH="$SC:$PATH" SC_APPELS="$SC/a0" noter_services_courrier "$SC/avant"; echo fini > "$SC/noter-fini" ) 2>/dev/null
[ -s "$SC/noter-fini" ]; v "installation : relevé de l'état mené à son terme sous set -euo pipefail" $?
grep -qx 'clamav-freshclam disabled inactive' "$SC/avant" 2>/dev/null && grep -qx 'postfix enabled active' "$SC/avant" \
  && grep -qx 'rspamd absent inactive' "$SC/avant"
v "installation : état des services du courrier noté (désactivé, activé, absent)" $?
printf 'clamav-freshclam disabled inactive\npostfix enabled active\nrspamd absent inactive\nsshd disabled inactive\n' > "$SC/etat"
( set -u; [ -n "$F_REMET" ] && eval "$F_REMET" && PATH="$SC:$PATH" SC_APPELS="$SC/a1" remettre_services_courrier "$SC/etat" ) 2>/dev/null
grep -qx 'disable clamav-freshclam' "$SC/a1" 2>/dev/null && grep -qx 'stop clamav-freshclam' "$SC/a1"
v "désinstallation : clamav-freshclam remis désactivé et arrêté (état d'avant)" $?
grep -qx 'enable postfix' "$SC/a1" 2>/dev/null && grep -qx 'start postfix' "$SC/a1" && ! grep -q 'disable postfix\|stop postfix' "$SC/a1"
v "désinstallation : service activé et en marche avant IA-N laissé activé et en marche" $?
grep -qx 'disable rspamd' "$SC/a1" 2>/dev/null && ! grep -q sshd "$SC/a1"
v "désinstallation : service absent avant IA-N désactivé ; service hors liste jamais touché" $?
: > "$SC/vide"; ( [ -n "$F_REMET" ] && eval "$F_REMET" && PATH="$SC:$PATH" SC_APPELS="$SC/a2" remettre_services_courrier "$SC/vide" ) 2>/dev/null
[ -n "$F_REMET" ] && [ ! -s "$SC/a2" ]
v "désinstallation : aucun état noté (box plus ancienne) -> rien de touché" $?
l_note=$(grep -n '^\[ -e /var/lib/ianpf/services-courrier-avant \]' "$IN" | cut -d: -f1)
l_apt=$(grep -n 'rspamd redis-server clamav-daemon clamav-freshclam postfix python3-yaml' "$IN" | head -1 | cut -d: -f1)
l_rem=$(grep -n '^remettre_services_courrier /var/lib/ianpf/services-courrier-avant' "$DS" | cut -d: -f1)
l_tout=$(grep -n '^if \[ "\$TOUT" = oui \]' "$DS" | head -1 | cut -d: -f1)
[ -n "$l_note" ] && [ -n "$l_apt" ] && [ "$l_note" -lt "$l_apt" ] && [ -n "$l_rem" ] && [ -n "$l_tout" ] && [ "$l_rem" -lt "$l_tout" ]
v "ordre : état noté avant l'installation des paquets ($l_note < $l_apt), remis avant le retrait des données ($l_rem < $l_tout)" $?
rm -rf "$SC"
echo "== essai-crowdsec-capi : $ok OK, $ko échec(s)"
[ $ko = 0 ]
