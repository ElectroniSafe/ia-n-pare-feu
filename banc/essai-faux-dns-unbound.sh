#!/bin/bash
# Essai hors ligne de banc/faux-dns-unbound.sh et de son branchement par banc/faux-dns-banc.sh (passage 6, 09/12/2026 :
# Unbound de la box resté sur DNS4EU / Quad9 pendant la batterie). Faux unbound-checkconf ; si le vrai est là (banc),
# il relit aussi le résultat. Usage : bash banc/essai-faux-dns-unbound.sh
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd)
S=$ICI/faux-dns-unbound.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; fi; }
modele() { cat > "$T/u.conf" <<'EOF'
server:
  verbosity: 1
  module-config: "respip validator iterator"
  auto-trust-anchor-file: "/var/lib/unbound/root.key"
forward-zone:
  name: "banc.test."
  forward-addr: 198.51.100.53
forward-zone:
  name: "."
  # DNS4EU puis Quad9
  forward-addr: 86.54.11.1
  forward-addr: 9.9.9.9

view:
  name: "ianpf_box"
  local-zone: "maps.rspamd.com." always_nxdomain
EOF
}
printf '#!/bin/sh\nexit 0\n' > "$T/ok"; printf '#!/bin/sh\necho refus >&2; exit 1\n' > "$T/refus"; chmod +x "$T/ok" "$T/refus"
lancer() { FAUX_DNS_DRAPEAU=$T/drapeau FAUX_DNS_MEMO=$T/memo UNBOUND_CONF=$T/u.conf UNBOUND_CHECKCONF=${CK:-$T/ok} sh "$S" 2>"$T/err"; }

modele; echo 198.51.100.35 > "$T/drapeau"; lancer; rc=$?
v "faux DNS posé : code 0" $rc
z=$(awk '/^forward-zone:/{z=""} /name: "\."/{z="racine"} z=="racine" && /forward-addr:/{print $2}' "$T/u.conf" | tr '\n' ' ')
[ "$z" = "198.51.100.35 " ]; v "zone « . » : faux DNS SEUL (DNS4EU / Quad9 retirés) [$z]" $?
grep -qx '  forward-addr: 198.51.100.53' "$T/u.conf"; v "autre zone de transfert (banc.test) gardée" $?
! grep -qE '^[[:space:]]*(auto-trust-anchor-file|domain-insecure):' "$T/u.conf"; v "ancre DNSSEC de la racine retirée, aucun domain-insecure (refusé par unbound 1.24)" $?
grep -q 'local-zone: "maps.rspamd.com." always_nxdomain' "$T/u.conf"; v "reste de la configuration gardé (vue ianpf_box)" $?
# MESURES DNS (10/12/2026) : 2e démarrage, configuration identique -> unbound-checkconf NON relancé (~10,6 s au banc) ;
# configuration changée ou programme de contrôle changé -> relancé
printf '#!/bin/sh\necho x >> %s/compte\nexit 0\n' "$T" > "$T/compteur"; chmod +x "$T/compteur"
rm -f "$T/memo" "$T/compte"; modele; CK=$T/compteur lancer; CK=$T/compteur lancer; CK=$T/compteur lancer
[ "$(wc -l < "$T/compte" 2>/dev/null)" = 1 ] && grep -q "contrôle non refait" "$T/err"
v "mémo : configuration identique au démarrage suivant, unbound-checkconf sauté (1 contrôle pour 3 démarrages)" $?
modele; sed -i 's/verbosity: 1/verbosity: 2/' "$T/u.conf"; CK=$T/compteur lancer
[ "$(wc -l < "$T/compte")" = 2 ]; v "mémo : configuration changée -> unbound-checkconf refait" $?
CK=$T/refus lancer; [ $? = 1 ]; v "mémo : autre programme de contrôle (qui refuse) -> refait, refus respecté" $?
cp "$T/u.conf" "$T/u1"; lancer; cmp -s "$T/u.conf" "$T/u1"; v "idempotent (deuxième passage identique)" $?
modele; rm -f "$T/drapeau"; cp "$T/u.conf" "$T/u0"; lancer; rc=$?; cmp -s "$T/u.conf" "$T/u0" && [ $rc = 0 ]; v "drapeau absent : configuration intacte (production)" $?
modele; echo 9.9.9.9 > "$T/drapeau"; cp "$T/u.conf" "$T/u0"; lancer; rc=$?; [ $rc = 1 ] && cmp -s "$T/u.conf" "$T/u0"; v "adresse hors documentation : refus, fichier intact" $?
modele; echo 198.51.100.35 > "$T/drapeau"; cp "$T/u.conf" "$T/u0"; CK=$T/refus lancer; rc=$?
[ $rc = 1 ] && cmp -s "$T/u.conf" "$T/u0" && [ ! -e "$T/u.conf.banc" ]; v "unbound-checkconf refuse : code 1 (Unbound ne démarre pas), fichier intact" $?
if [ -x /usr/sbin/unbound-checkconf ]; then
  modele; sed -i 's#^  auto-trust-anchor-file:.*#  auto-trust-anchor-file: "/var/lib/unbound/root.key"#' "$T/u.conf"
  CK=/usr/sbin/unbound-checkconf lancer; v "vrai unbound-checkconf accepte le résultat" $?
fi
F=$ICI/faux-dns-banc.sh
grep -q 'ExecStartPre=+/bin/sh %s' "$F" && grep -q 'OVR=/run/systemd/system/ianpf-unbound.service.d/' "$F"
v "faux-dns-banc.sh on : unité d'exécution (/run) appelant faux-dns-unbound.sh après ianpf-unbound-conf" $?
awk '/^  off\)/{f=1} f&&/;;/{exit} f' "$F" | grep -q 'rm -f "$DRAPEAU" "$OVR" "$SCRIPT_RUN"'
v "faux-dns-banc.sh off : drapeau, unité et script retirés (retour aux vrais résolveurs)" $?
grep -qF '/^[[:space:]]*(auto-trust-anchor-file|trust-anchor-file|trust-anchor|domain-insecure):/ { print "  # BANC (faux DNS)' "$ICI/../bin/ianpf-unbound-conf" \
  && ! grep -q 'printf "  # BANC (faux DNS) : réponses non signées' "$ICI/../bin/ianpf-unbound-conf"
v "ianpf-unbound-conf (banc) : ancre retirée au lieu de « domain-insecure » (cause du refus du passage 6)" $?
echo "== essai-faux-dns-unbound : $ok OK, $ko échec(s)"; [ $ko = 0 ]
