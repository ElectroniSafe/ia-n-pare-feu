#!/bin/sh
# IA-N Pare-feu — BANC SEULEMENT : force le faux DNS du banc dans la configuration d'Unbound de la box, QUELLE QUE SOIT
# la version installée (passage 6, 09/12/2026 : l'ancienne version ne connaissait pas /run/ianpf-banc/faux-dns, la
# nouvelle voyait son modèle refusé par unbound-checkconf -> Unbound de la box sur DNS4EU / Quad9 pendant la batterie,
# requêtes de Rspamd et des catégories parties vers eux, jetées par la garde).
# Posé par banc/faux-dns-banc.sh dans /run (disparaît au redémarrage), appelé APRÈS ianpf-unbound-conf par une unité
# d'exécution (/run/systemd/system/ianpf-unbound.service.d/zz-banc-faux-dns.conf, ExecStartPre) : zone « . » -> seul
# amont = faux DNS ; ancre DNSSEC de la racine retirée (le faux Internet ne signe rien) ; contrôle unbound-checkconf.
# Refus = code 1 : Unbound ne démarre PAS (la box n'a plus de DNS, mais rien ne part vers un vrai résolveur).
# Variables (essais) : FAUX_DNS_DRAPEAU, UNBOUND_CONF, UNBOUND_CHECKCONF.
# Licence : GPL-3.0-or-later
set -u
DRAPEAU=${FAUX_DNS_DRAPEAU:-/run/ianpf-banc/faux-dns}
C=${UNBOUND_CONF:-/etc/ianpf/unbound.conf}
CHECK=${UNBOUND_CHECKCONF:-/usr/sbin/unbound-checkconf}
[ -s "$DRAPEAU" ] || exit 0                       # faux DNS retiré : configuration normale, rien à faire
IP=$(head -c 64 "$DRAPEAU" | tr -d '[:space:]')
case $IP in 198.51.100.*|203.0.113.*|192.0.2.*) ;; *) echo "faux DNS « $IP » : adresse de documentation attendue" >&2; exit 1 ;; esac
[ -s "$C" ] || { echo "configuration Unbound absente : $C" >&2; exit 1; }
awk -v fd="$IP" '
  /^forward-zone:/ { fz = 1; racine = 0; print; next }
  fz && /^[^[:space:]#]/ { fz = 0 }
  /^  # BANC : faux DNS seul \(banc\/faux-dns-unbound.sh\)$/ { next }
  fz && /^[[:space:]]*forward-(addr|host):/ { if (racine) next }
  fz && /^[[:space:]]*name:[[:space:]]*"\."/ { racine = 1; print; printf "  # BANC : faux DNS seul (banc/faux-dns-unbound.sh)\n  forward-addr: %s\n", fd; next }
  fz && /^[[:space:]]*name:/ { racine = 0 }
  /^[[:space:]]*(auto-trust-anchor-file|trust-anchor-file|trust-anchor|domain-insecure):/ { next }
  { print }
' "$C" > "$C.banc" || exit 1
grep -qx "  forward-addr: $IP" "$C.banc" || { rm -f "$C.banc"; echo "zone « . » absente de $C : faux DNS non posé" >&2; exit 1; }
# MESURES DNS (passage 12, 10/12/2026) : ce 2e unbound-checkconf (relit les 260 000 lignes de la zone) coûtait ~10,6 s
# à CHAQUE démarrage d'Unbound au banc (journal : « contrôle non refait » 02:34:55,7 -> « BANC : » 02:35:06,3), en plus
# du produit : F0 et P8 mesuraient donc ~10 s de trop. Même mémo que ianpf-unbound-conf : empreinte de la
# configuration, des fichiers qu'elle lit et du programme de contrôle ; identique à la dernière acceptée -> sauté.
MEMO=${FAUX_DNS_MEMO:-/run/ianpf-banc/faux-dns-checkconf.ok}
empreinte() {
  { sha256sum "$1" "$CHECK" 2>&1
    sed -n 's/^[[:space:]]*\(zonefile\|include\|include-toplevel\):[[:space:]]*"\{0,1\}\([^"]*\)"\{0,1\}[[:space:]]*$/\2/p' "$1" \
      | while read -r g; do for f in $g; do sha256sum "$f" 2>/dev/null || echo "absent $f"; done; done
  } | sha256sum | cut -d' ' -f1
}
E=$(empreinte "$C.banc")
if [ -s "$MEMO" ] && [ "$(head -c 64 "$MEMO")" = "$E" ]; then
  echo "BANC : configuration identique à la dernière acceptée par unbound-checkconf : contrôle non refait" >&2
else
  "$CHECK" "$C.banc" >/dev/null 2>&1 || { "$CHECK" "$C.banc" >&2; rm -f "$C.banc" "$MEMO"; echo "faux DNS : configuration refusée par unbound-checkconf" >&2; exit 1; }
  [ "$(empreinte "$C.banc")" = "$E" ] && { mkdir -p "$(dirname "$MEMO")"; (umask 077; echo "$E" > "$MEMO"); }
fi
chmod 644 "$C.banc"; mv -f "$C.banc" "$C"
echo "BANC : Unbound de la box -> faux DNS $IP seul (ancre DNSSEC de la racine retirée)" >&2
exit 0
