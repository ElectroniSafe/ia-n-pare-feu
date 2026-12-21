#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve au banc du CONTRÔLE PAR NOM de batterie.sh (09/12/2026) : une résolution faite par un
# processus de l'unité, y compris via systemd-resolved (127.0.0.53, qui relaie ensuite DEPUIS SON PROPRE cgroup), est-elle
# vue par le relevé ? Noms pièges (*.ianpf-piege.example), cinq chemins : glibc (getent, nsswitch « files dns »), Python
# (getaddrinfo), dig UDP et TCP vers 127.0.0.53 (dont une requête répétée : cache), dig direct vers un résolveur public.
# Règle de relevé IDENTIQUE à celle de batterie.sh (socket cgroupv2 … th dport 53 log group 7) ; analyse par dns_fin()
# lue dans batterie.sh. RIEN ne sort : tout paquet de l'unité qui quitte la machine est jeté, et systemd-resolved ne peut
# rien relayer (port 53/853 hors « lo » jeté pendant la preuve, quelques secondes) ; compteurs relevés.
# Partie B (installation, choix ElectroniSafe du 09/12/2026) : comme batterie.sh pour install.sh, espace de montage privé dont
# /etc/resolv.conf pointe le faux DNS LOCAL (127.0.0.35) ; vrai suricata-update (ET Open) et noms ClamAV / listes :
# servis par le faux DNS (son journal), absents du relevé direct, rien vers resolved ni vers Internet.
#   sudo bash banc/preuve-dns-nom.sh <dossier>
# Licence : GPL-3.0-or-later
set -u
[ "$(id -u)" = 0 ] || { echo "à lancer en root (nft, systemd-run)" >&2; exit 2; }
OUT=${1:?dossier}; mkdir -p "$OUT"
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger   # P19 : EXIT, INT, TERM ; faux DNS et tcpdump tués à la sortie
B=$(cd "$(dirname "$0")" && pwd)/batterie.sh
TS=$(date +%H%M%S); U=preuve-dns-$TS; Z=ianpf-piege.example
P1=glibc-$TS.$Z; P2=dig-udp-$TS.$Z; P3=python-$TS.$Z; P4=dig-tcp-$TS.$Z; P5=direct-$TS.$Z
GO=$OUT/preuve-dns.go; rm -f "$GO"
FAUX_LOCAL=127.0.0.35; : > "$OUT/faux-dns-requetes.txt"
printf 'nameserver %s\noptions timeout:2 attempts:1\n' "$FAUX_LOCAL" > "$OUT/resolv-faux.conf"
python3 -I "$(dirname "$B")/faux-dns.py" --ecoute "$FAUX_LOCAL" --journal "$OUT/faux-dns-requetes.txt" > "$OUT/faux-dns-local.log" 2>&1 </dev/null & FL=$!
sleep 1
cat > "$OUT/preuve-dns-unite.sh" <<EOF
while [ ! -e '$GO' ]; do sleep 0.2; done
echo "nsswitch : \$(grep ^hosts: /etc/nsswitch.conf)"
timeout 8 getent ahosts $P1; echo "getent rc=\$?"
timeout 8 dig +tries=1 +time=2 @127.0.0.53 $P2 >/dev/null; echo "dig udp rc=\$?"
timeout 8 dig +tries=1 +time=2 @127.0.0.53 $P2 >/dev/null; echo "dig udp (2e fois) rc=\$?"
timeout 8 python3 -I -c 'import socket; socket.getaddrinfo("$P3", 80)'; echo "python rc=\$?"
timeout 8 dig +tcp +tries=1 +time=2 @127.0.0.53 $P4 >/dev/null; echo "dig tcp rc=\$?"
timeout 8 dig +tries=1 +time=2 @9.9.9.9 $P5 >/dev/null; echo "dig direct 9.9.9.9 rc=\$?"
echo "--- partie B : espace de montage privé, /etc/resolv.conf -> faux DNS local (comme install.sh dans batterie.sh)"
unshare -m --propagation private bash -c 'mount --bind "\$1" /etc/resolv.conf && exec bash "\$2"' _ '$OUT/resolv-faux.conf' '$OUT/preuve-dns-b.sh'
EOF
cat > "$OUT/preuve-dns-b.sh" <<'EOF'
head -1 /etc/resolv.conf
W=$(mktemp -d)
timeout 30 suricata-update -q -D "$W" -o "$W/r" --no-test; echo "suricata-update rc=$?"
for n in current.cvd.clamav.net database.clamav.net raw.githubusercontent.com feodotracker.abuse.ch; do
  timeout 8 getent ahosts "$n" >/dev/null; echo "getent $n rc=$?"
done
garder_journaux "$W"; rm -rf "$W"
EOF
systemd-run --quiet --unit="$U" --collect -p Type=exec /bin/bash -c "exec bash '$OUT/preuve-dns-unite.sh' > '$OUT/preuve-dns-unite.txt' 2>&1"
for i in $(seq 1 50); do [ -d "/sys/fs/cgroup/system.slice/$U.service" ] && break; sleep 0.1; done
nft delete table inet preuve_dns 2>/dev/null
nft -f - <<NFT || { echo "garde non posée : ARRÊT"; systemctl stop "$U"; exit 1; }
table inet preuve_dns {
  counter jete { }
  counter amont { }
  counter dns_internet { }
  set dnsint4 { type ipv4_addr . ipv4_addr; flags dynamic; size 256; }
  set dnsint6 { type ipv6_addr . ipv6_addr; flags dynamic; size 256; }
  chain sortie { type filter hook output priority -400; policy accept;
    socket cgroupv2 level 2 "system.slice/$U.service" ip daddr != $FAUX_LOCAL meta l4proto { tcp, udp } th dport 53 log group 7
    socket cgroupv2 level 2 "system.slice/$U.service" meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 log group 7
    socket cgroupv2 level 2 "system.slice/$U.service" oifname != "lo" counter name jete drop
    socket cgroupv2 level 2 "system.slice/systemd-resolved.service" oifname != "lo" meta l4proto { tcp, udp } th dport { 53, 853 } counter name amont drop
  }
  chain controle { type filter hook postrouting priority 400; policy accept;
    ip daddr { 10.0.0.0/8, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return
    ip6 daddr { ::1, fc00::/7, fe80::/10 } return
    meta l4proto { tcp, udp } th dport { 53, 853 } counter name dns_internet log group 9
    meta nfproto ipv4 meta l4proto { tcp, udp } th dport { 53, 853 } add @dnsint4 { ip saddr . ip daddr }
    meta nfproto ipv6 meta l4proto { tcp, udp } th dport { 53, 853 } add @dnsint6 { ip6 saddr . ip6 daddr }
  }
}
NFT
tcpdump -i nflog:7 -n -l > "$OUT/dns-preuve.txt" 2>/dev/null </dev/null & TD=$!
tcpdump -i nflog:9 -n -l > "$OUT/dns-internet.txt" 2>/dev/null </dev/null & TI=$!   # tout le serveur (box du banc comprise)
sleep 1; touch "$GO"
while systemctl is-active --quiet "$U" 2>/dev/null || systemctl is-activating --quiet "$U" 2>/dev/null; do sleep 0.5; done
sleep 1; kill $TD $TI $FL 2>/dev/null; wait $TD $TI $FL 2>/dev/null
cj=$(nft list counter inet preuve_dns jete | awk '/packets/{print $2}')
ca=$(nft list counter inet preuve_dns amont | awk '/packets/{print $2}')
ci=$(nft list counter inet preuve_dns dns_internet | awk '/packets/{print $2}')
di=$(nft list set inet preuve_dns dnsint4 2>/dev/null | tr -d '\n' | grep -o 'elements = {[^}]*}'; nft list set inet preuve_dns dnsint6 2>/dev/null | tr -d '\n' | grep -o 'elements = {[^}]*}')
nft delete table inet preuve_dns
# analyse avec la fonction de batterie.sh (même lecture des noms, même liste blanche)
eval "$(awk '/^DNS_PID=""$/{f=1} f{print} f&&/^dns_fin\(\) \{/{g=1} g&&/^}$/{exit}' "$B")"
DEPOTS="packagecloud.io d3fo0g5hm7lbuv.cloudfront.net keyserver.ubuntu.com ppa.launchpadcontent.net rspamd.com version.crowdsec.net cdn-hub.crowdsec.net"
D=$OUT; BLANC=0; DNS_PID=""; DNS_AVEUGLE=""; FJ0=0; : > "$OUT/sortie-internet.txt"
cp "$OUT/dns-preuve.txt" "$OUT/dns-installation.txt"
nh=$(dns_fin preuve); cp "$OUT/sortie-internet.txt" "$OUT/sortie-internet-preuve.txt"
: > "$OUT/sortie-internet.txt"; ni=$(dns_fin installation)
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; fi; }
{
  echo "# $(date '+%F %T %z') preuve-dns-nom, unité $U"
  cat "$OUT/preuve-dns-unite.txt"
  echo "--- relevé analysé comme une série quelconque (dns_fin de batterie.sh)"; cat "$OUT/sortie-internet-preuve.txt"
  echo "--- même relevé analysé comme la série « installation » (noms attendus de l'installation)"; cat "$OUT/sortie-internet.txt"
  echo "--- compteurs : unité jetée hors machine=$cj ; relais systemd-resolved jeté=$ca ; DNS vers Internet (tout le serveur, y compris transit)=$ci ${di:+(source . destination : $di)}"
  for n in $P1 $P2 $P3 $P4 $P5; do
    grep -q "NOM HORS LISTE (.*) $n\$" "$OUT/sortie-internet-preuve.txt"; v "nom piège vu par le relevé : $n" $?
  done
  [ "$(grep -c " A? $P2\\. " "$OUT/dns-preuve.txt")" -ge 2 ]; v "requête répétée (cache de resolved) vue 2 fois" $?
  [ "${nh:-0}" -ge 5 ]; v "dns_fin compte les noms hors liste (série en échec dans batterie.sh) : $nh" $?
  grep -q 'Failed to fetch https://rules.emergingthreats.net' "$OUT/preuve-dns-unite.txt"; rc_b=$?   # lu AVANT les $(…) de v
  v "B : vrai suricata-update : ET Open introuvable, erreur écrite ($(grep -o 'suricata-update rc=[0-9]*' "$OUT/preuve-dns-unite.txt") : code 0, d'où la lecture de l'erreur par ianpf-signatures)" $rc_b
  for n in rules.emergingthreats.net current.cvd.clamav.net database.clamav.net raw.githubusercontent.com feodotracker.abuse.ch; do
    grep -q " $n [A-Z]* NXDOMAIN\$" "$OUT/faux-dns-requetes.txt" && ! grep -q "? $n\. " "$OUT/dns-preuve.txt"
    v "B : $n servi par le faux DNS local (NXDOMAIN), absent du relevé direct" $?
    grep -q "attendu via faux DNS : $n " "$OUT/sortie-internet.txt"; v "B : $n classé « attendu via faux DNS » pour l'installation" $?
  done
  echo "--- DNS du serveur vers Internet pendant la preuve (hors unité : Unbound de la box du banc, NAT) :"
  grep -oE '(A|AAAA|ANY|CNAME|MX|TXT|SRV|PTR|NS|SOA|HTTPS|SVCB)\? [^ ]+' "$OUT/dns-internet.txt" | sort | uniq -c | sed 's/^/    /'
  ! grep -q "$Z" "$OUT/dns-internet.txt" && [ "$(wc -l < "$OUT/dns-internet.txt")" -ge "${ci:-0}" ]
  v "aucun nom piège n'est sorti vers Internet (relevé nflog:9 de tout le serveur : $ci paquet(s))" $?
  echo "== preuve-dns-nom : $ok OK, $ko échec(s)"
} | tee "$OUT/preuve-dns-nom.txt"
[ $ko = 0 ]
