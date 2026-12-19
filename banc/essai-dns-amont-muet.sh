#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) de DNS-AMONT-MUET (10/12/2026).
#   D1  etc/unbound-ianpf.conf : jeu 2 de mesure-dns-options installé (serve-expired BORNÉ, client-timeout, max-rtt,
#       retry) ; jamais de réponse périmée sans limite (serve-expired-ttl 1..86400, 0 = illimité refusé)
#   D1b copie jugée par unbound-checkconf indépendante de la machine (P14B-M1 : clé /etc/unbound absente au banc)
#   D2  mesure-dns-options : seule la configuration INSTALLÉE est jugée ; les autres jeux sont ℹ️ (jamais comptés)
#   D3  mesure-dns-froid : la coupure se juge sur un nom LOCAL ; le nom neuf n'est relevé que pour information
#   D4  mesure-dns-froid : décomposition jouée sur un faux journal où la ligne du banc arrive APRÈS « Started »
#       (cas S0D du passage 13 bis) -> aucune durée négative, anomalie signalée ; cas normal inchangé
# Aucun réseau, aucun service : journalctl est simulé.
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd); S=$(dirname "$ICI")
T=$(mktemp -d /tmp/essai-dns-muet.XXXXXX)
case "$T" in /tmp/essai-dns-muet.*) ;; *) echo "REFUS : dossier temporaire inattendu '$T'" >&2; exit 2 ;; esac
trap 'case "$T" in /tmp/essai-dns-muet.*) rm -rf -- "$T" ;; esac' EXIT
set +e
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
CONF=$(tr -d '\r' < "$S/etc/unbound-ianpf.conf")
opt() { awk -v o="$1:" '$1==o {print $2}' <<<"$CONF" | head -1; }
n_opt() { awk -v o="$1:" '$1==o' <<<"$CONF" | wc -l; }
ttl=$(opt serve-expired-ttl)
[ "$(opt serve-expired)" = yes ] && [ "$(n_opt serve-expired)" = 1 ] && [[ $ttl =~ ^[0-9]+$ ]] && [ "$ttl" -ge 1 ] && [ "$ttl" -le 86400 ]
v "D1 serve-expired actif et BORNÉ (serve-expired-ttl 1..86400 s, jamais 0 = illimité)" $? "serve-expired=$(opt serve-expired) ttl=$ttl"
[ "$(opt serve-expired-client-timeout)" = 1800 ] && [ "$(opt serve-expired-reply-ttl)" = 30 ]
v "D1 réponse fraîche préférée (client-timeout 1800 ms), réponse périmée marquée TTL 30 s" $? "$(opt serve-expired-client-timeout) $(opt serve-expired-reply-ttl)"
[ "$(opt infra-cache-max-rtt)" = 1000 ] && [ "$(opt outbound-msg-retry)" = 2 ]
v "D1 amont muet abandonné vite (infra-cache-max-rtt 1000, outbound-msg-retry 2 : jeu 2 mesuré SERVFAIL 1,17 s puis 40 ms)" $? "$(opt infra-cache-max-rtt) $(opt outbound-msg-retry)"
! grep -q '^ *infra-keep-probing:' <<<"$CONF"
v "D1 jeu 2 et non jeu 3 (pas d'infra-keep-probing : même mesure, une option de moins)" $?
# P14B-M1 : la copie jugée par unbound-checkconf ne dépend d'AUCUN fichier de la machine. Au banc (Unbound 1.24.2
# installé), le contrôle à distance restait actif sans son adresse locale (control-interface retirée) : unbound-checkconf
# exigeait /etc/unbound/unbound_server.key (« does not exist ») -> D1 en échec sur le banc seulement. Le contrôle à
# distance est coupé dans la copie (control-enable: no) : il n'est pas l'objet de l'essai.
sed -e 's#@BOX_IP@#10.99.0.1#g; s#@BOX_RESEAU@#10.99.0.0/24#g; s#@RESEAU_VPN@#10.98.0.0/24#g' -e '/^ *include:/d; /^ *include-toplevel:/d; /^ *auto-trust-anchor-file:/d; /^ *logfile:/d; /^ *control-interface:/d; /^ *pidfile:/d; /^ *username:/d' \
  -e 's#^\( *\)control-enable: *yes#\1control-enable: no#' -e "s#\"/var/lib/ianpf/rpz-menaces-\([0-9]*\)\.zone\"#\"$T/rpz-\1.zone\"#" \
  "$S/etc/unbound-ianpf.conf" | tr -d '\r' > "$T/u.conf"
# P29 (15/12) : zones des menaces de l'essai (minimales) au lieu des vraies de /var/lib/ianpf (absentes sur une machine
# sans IA-N : unbound-checkconf refusait « cannot open zonefile »)
for i in $(seq -w 0 15); do printf '$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\n' > "$T/rpz-$i.zone"; done
! grep -q '"/var/lib/ianpf' "$T/u.conf" && ! grep -Eq '^ *(include|include-toplevel|auto-trust-anchor-file|logfile|pidfile|username|control-interface|[a-z-]*-(key|cert)-file|root-hints|tls-cert-bundle):' "$T/u.conf" \
  && grep -Eq '^ *control-enable: no$' "$T/u.conf" && ! grep -Eq '^ *control-enable: yes' "$T/u.conf"
v "D1b copie pour unbound-checkconf hermétique : contrôle à distance coupé, aucun fichier de la machine (clés, inclusions, ancre)" $?
if command -v unbound-checkconf >/dev/null 2>&1; then
  uv=$(unbound -V 2>/dev/null | awk 'NR==1{print $2}')
  unbound-checkconf "$T/u.conf" > "$T/cc" 2>&1; rcc=$?
  v "D1 unbound-checkconf accepte les options (version locale $uv)" "$rcc" "$(tail -2 "$T/cc")"
else echo "INFO  unbound-checkconf absent ici : options déjà acceptées à chaud sur le banc (set_option, passage 13 bis)"; fi

MO=$(tr -d '\r' < "$S/banc/mesure-dns-options.sh")
grep -q '^for j in I ancien sonde; do' <<<"$MO" && grep -q 'jv() { if \[ "$j" = I \]; then echo "$1"; else echo i; fi; }' <<<"$MO" \
  && [ "$(grep -c '\$(jv \$(' <<<"$MO")" = 4 ] && grep -q '^r AI0 ' <<<"$MO" \
  && ! grep -q '^for j in 0 1 2 3; do' <<<"$MO"
v "D2 mesure-dns-options : seule la configuration installée est jugée (AI0 + AIa-AId), jeux « ancien » et « sonde » en ℹ️" $?

MF=$(tr -d '\r' < "$S/banc/mesure-dns-froid.sh")
grep -q 'c=$(premiere_locale "$t0"); wait' <<<"$MF" \
  && grep -q 'r "${p}0" "Coupure totale au redémarrage d.Unbound (restart -> 1re réponse d.un nom LOCAL)"' <<<"$MF" \
  && grep -q 'r "${p}0N" .*"relevée (information)" "$c ms" i$' <<<"$MF"
v "D3 mesure-dns-froid : coupure jugée sur un nom LOCAL, nom neuf relevé pour information" $?

# D4 : décomposition sur un faux journal
printf '%s\n' "$MF" | awk '/^decomposer\(\) \{/,/^\}/' > "$T/decomp.sh"
cat > "$T/jeu.sh" <<'EOF'
OK=0; KO=0; OUT=$T/out.md
r() { echo "$1|$4|$5"; }
journalctl() { cat "$JOURNAL"; }
. "$T/decomp.sh"
decomposer S 1000
EOF
cat > "$T/j-tard" <<'EOF'
1000.10 serveur systemd[1]: Stopping ianpf-unbound.service - DNS
1000.90 serveur systemd[1]: Starting ianpf-unbound.service - DNS
1001.60 serveur ianpf-unbound-conf[12]: contrôle non refait
1009.00 serveur systemd[1]: Started ianpf-unbound.service - DNS
1010.80 serveur bash[13]: BANC : configuration identique à la dernière acceptée par unbound-checkconf : contrôle non refait
1010.80 serveur bash[13]: BANC : Unbound de la box -> faux DNS 198.51.100.53 seul (ancre DNSSEC de la racine retirée)
EOF
cat > "$T/j-normal" <<'EOF'
1000.10 serveur systemd[1]: Stopping ianpf-unbound.service - DNS
1000.80 serveur systemd[1]: Starting ianpf-unbound.service - DNS
1001.50 serveur ianpf-unbound-conf[12]: contrôle non refait
1001.55 serveur bash[13]: BANC : configuration identique à la dernière acceptée par unbound-checkconf : contrôle non refait
1001.60 serveur bash[13]: BANC : Unbound de la box -> faux DNS 198.51.100.53 seul (ancre DNSSEC de la racine retirée)
1009.10 serveur systemd[1]: Started ianpf-unbound.service - DNS
EOF
JOURNAL=$T/j-tard T=$T bash "$T/jeu.sh" > "$T/r-tard" 2>&1
l=$(grep '^S0D|' "$T/r-tard")
! grep -q -- ' -[0-9]' <<<"$l" && grep -q 'chargement + ExecStartPost 7.4 s (ligne du banc reçue 1.8 s APRÈS « Started »' <<<"$l"
v "D4 ligne du banc reçue après « Started » (S0D du passage 13 bis) : aucune durée négative, anomalie signalée" $? "$l"
JOURNAL=$T/j-normal T=$T bash "$T/jeu.sh" > "$T/r-normal" 2>&1
l=$(grep '^S0D|' "$T/r-normal")
grep -q 'arrêt 0.7 s ; ianpf-unbound-conf 0.7 s ; contrôle du banc 0.1 s ; chargement + ExecStartPost 7.5 s|' <<<"$l" && ! grep -q 'APRÈS' <<<"$l"
v "D4 cas normal : décomposition inchangée (F0D du passage 13 bis : 0.7 / 0.7 / 0.1 / 7.5 s)" $? "$l"
echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
