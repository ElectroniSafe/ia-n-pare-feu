#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (aucun réseau, aucun service, rien d'installé) : P15B-SORTIE (10/12/2026).
# Au passage 15 bis, la porte M1 (lancée en root sur l'hôte du banc) a joué bin/ianpf-listes avec une configuration
# d'essai : 21 noms réels, dont le portail, résolus par le résolveur de l'HÔTE (systemd-resolved -> routeur du
# bureau -> Internet). La batterie l'a relevé (NOMS-DNS-HORS-LISTE=21, PORTAIL RÉEL CONTACTÉ=3) mais a CONTINUÉ :
# la série avait déjà rc=1 et « [ "$rc" = 0 ] && rc=97 » gardait 1.
#   N1  ianpf_listes_protegees actualiser-noms SANS IANPF_NOMS_RESOUDRE=1 : getent JAMAIS appelé (faux getent)
#   N2  AVEC IANPF_NOMS_RESOUDRE=1 (unité ianpf-listes.service) : getent appelé, cache écrit
#   N3  box non reliée : aucun nom ElectroniSafe demandé, même avec IANPF_NOMS_RESOUDRE=1 ; reliée : le portail l'est
#   N4  MODE=banc : aucun appel, même avec IANPF_NOMS_RESOUDRE=1 (inchangé)
#   N5  install.sh : IANPF_NOMS_RESOUDRE=1 posé dans ianpf-listes.service SEULEMENT
#   C1  capture : DNS vers le routeur du réseau LOCAL = sortie ; Internet = sortie ; LAN = rien
#   C2  capture : un nom présent seulement dans un TEXTE (journal, charge utile vers le LAN) n'est PAS compté
#   C3  capture : NTP (liste fixe) et adresse permise non comptés ; paquet antérieur à « depuis » non compté
#   C4  capture absente, illisible ou format inconnu = sortie=1, code 1 (jamais « 0 » par défaut)
#   C5  capture : IPv6 hors du préfixe local = sortie ; lien local et multidiffusion = rien ; dernier paquet tronqué ignoré
#   C6  poser/retirer : tcpdump -Q out -s 96 lié (BindsTo) à l'unité de la batterie, sha256 rangé ; refus des chemins
#   B1  batterie : toute sortie l'emporte sur un autre échec (rc=1 -> 97, code d'avant noté) et ARRÊT IMMÉDIAT
#   B2  batterie : plus aucun « [ "$rc" = 0 ] && rc=97 », capture posée/relevée/retirée, DNS de l'hôte compté
#   M1  portes lancées sur le banc (preuve-resilience, preuve-maj) dans un espace réseau VIDE (unshare -n)
#   bash banc/essai-sortie-p15b.sh          (Linux / WSL ; python3 ; ni tcpdump ni root requis)
# Licence : GPL-3.0-or-later
set -u
RACINE=$(cd "$(dirname "$0")/.." && pwd -P)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
PY=$(command -v python3)

# ------------------------------------------------------------------ N : résolution des noms protégés
mkdir -p "$T/fbin" "$T/etc"
printf '#!/bin/sh\necho "$*" >> "%s/getent.log"\necho "1.2.3.4 STREAM $3"\n' "$T" > "$T/fbin/getent"
chmod 755 "$T/fbin/getent"
noms() {   # noms <conf> [env…] : lance actualiser-noms avec le faux getent ; nombre d'appels
  local conf=$1; shift; : > "$T/getent.log"; rm -f "$T/noms.json"
  env PATH="$T/fbin:$PATH" IANPF_CONF="$conf" IANPF_NOMS_PROTEGES="$T/noms.json" ESSAI_PORTAIL="$T/portail.json" \
      IANPF_AGENT_DIR="$RACINE/agent" "$@" "$PY" -B -c '
import os, sys; sys.path.insert(0, os.environ["IANPF_AGENT_DIR"])
import ianpf_pays; ianpf_pays.PORTAIL_JSON = os.environ["ESSAI_PORTAIL"]   # jamais /etc/ianpf/portail.json de la machine
import ianpf_listes_protegees as L; sys.exit(L.actualiser_noms())' >/dev/null 2>&1
  grep -c . "$T/getent.log"
}
printf 'MODE="production"\n' > "$T/etc/prod.conf"; printf 'MODE="banc"\n' > "$T/etc/banc.conf"
printf 'MODE="production"\nPORTAIL_URL="https://portail.electronisafe.cloud"\n' > "$T/etc/relie.conf"
rm -f "$T/portail.json"
n=$(noms "$T/etc/prod.conf")
v "N1 sans IANPF_NOMS_RESOUDRE=1 : aucun appel à getent (aucune requête DNS)" "$([ "$n" = 0 ]; echo $?)" "$n appel(s)"
n=$(noms "$T/etc/prod.conf" IANPF_NOMS_RESOUDRE=1)
v "N2 avec IANPF_NOMS_RESOUDRE=1 : getent appelé, cache écrit (témoin : le faux getent voit bien les appels)" \
  "$([ "$n" -ge 10 ] && grep -q 1.2.3.4 "$T/noms.json"; echo $?)" "$n appel(s)"
es=$(grep -ci electronisafe "$T/getent.log")
printf '{"url": "https://portail.electronisafe.cloud", "site": "site-essai", "jeton": "%s"}\n' "$(printf 'a%.0s' $(seq 1 40))" > "$T/portail.json"
noms "$T/etc/relie.conf" IANPF_NOMS_RESOUDRE=1 >/dev/null; es2=$(grep -c '^ahosts portail.electronisafe.cloud$' "$T/getent.log")
v "N3 box non reliée : 0 nom ElectroniSafe ; reliée (portail.json complet + PORTAIL_URL) : le portail est demandé" \
  "$([ "$es" = 0 ] && [ "$es2" = 1 ]; echo $?)" "non reliée=$es reliée=$es2"
rm -f "$T/portail.json"
n=$(noms "$T/etc/banc.conf" IANPF_NOMS_RESOUDRE=1)
v "N4 MODE=banc : aucun appel, même avec IANPF_NOMS_RESOUDRE=1" "$([ "$n" = 0 ]; echo $?)" "$n appel(s)"
u=$(awk '/ianpf-listes.service <</,/^EOF/' "$RACINE/install.sh" | grep -c '^Environment=IANPF_NOMS_RESOUDRE=1$')
a=$(grep -c 'IANPF_NOMS_RESOUDRE=1' "$RACINE/install.sh")
v "N5 install.sh : IANPF_NOMS_RESOUDRE=1 dans ianpf-listes.service seulement" "$([ "$u" = 1 ] && [ "$a" = 1 ]; echo $?)" "unité=$u total=$a"

# ------------------------------------------------------------------ C : relevé de la capture
"$PY" - "$T" <<'PY'
import struct, sys, os
T = sys.argv[1]
def eth(t, charge): return b"\x00" * 12 + struct.pack("!H", t) + charge
def ip4(dst, proto, l4):
    d = bytes(int(x) for x in dst.split("."))
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, bytes([192, 168, 2, 233]), d) + l4
def ip6(dst, proto, l4):
    import ipaddress
    return struct.pack("!IHBB16s16s", 0x60000000, len(l4), proto, 64, ipaddress.ip_address("2001:db8::1").packed,
                       ipaddress.ip_address(dst).packed) + l4
def udp(dp, charge=b""): return struct.pack("!HHHH", 40000, dp, 8 + len(charge), 0) + charge
def tcp(dp): return struct.pack("!HHIIBBHHH", 40001, dp, 1, 0, 0x50, 2, 1024, 0, 0)
def pcap(nom, paquets, tronque=False, magie=0xa1b2c3d4):
    b = struct.pack("<IHHiIII", magie, 2, 4, 0, 0, 96, 1)
    for ts, p in paquets:
        p = p[:96]
        b += struct.pack("<IIII", int(ts), 0, len(p), len(p)) + p
    if tronque:
        b += struct.pack("<IIII", 2000000000, 0, 80, 80) + b"\x00" * 20
    open(os.path.join(T, nom), "wb").write(b)
dnsq = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07portail\x0celectronisafe\x05cloud\x00\x00\x01\x00\x01"
os.makedirs(os.path.join(T, "c1")); os.makedirs(os.path.join(T, "c2")); os.makedirs(os.path.join(T, "c3"))
os.makedirs(os.path.join(T, "c5")); os.makedirs(os.path.join(T, "vide"))
pcap("c1/capture-eno2.pcap", [(1900000000, eth(0x0800, ip4("192.168.2.254", 17, udp(53, dnsq)))),   # DNS au routeur
                              (1900000001, eth(0x0800, ip4("76.13.37.242", 6, tcp(443)))),          # Internet
                              (1900000002, eth(0x0800, ip4("192.168.2.10", 6, tcp(9000))))])        # LAN
# C2 : le nom du portail figure dans une charge utile vers le LAN (non DNS) et dans un journal texte : rien n'est sorti
pcap("c2/capture-eno2.pcap", [(1900000000, eth(0x0800, ip4("192.168.2.10", 17, udp(5000, b"portail.electronisafe.cloud"))))])
open(os.path.join(T, "c2", "journal.txt"), "w").write("résolution de portail.electronisafe.cloud (dns_fin : nom vu)\n")
pcap("c3/capture-eno2.pcap", [(1900000000, eth(0x0800, ip4("162.159.200.1", 17, udp(123)))),      # NTP
                              (1900000001, eth(0x0800, ip4("91.189.91.81", 6, tcp(80)))),          # permis (dépôt)
                              (1800000000, eth(0x0800, ip4("8.8.8.8", 17, udp(53))))])              # avant « depuis »
pcap("c5/capture-eno2.pcap", [(1900000000, eth(0x86dd, ip6("2a00:1450:4007::1", 6, tcp(443)))),   # IPv6 Internet
                              (1900000001, eth(0x86dd, ip6("fe80::1", 17, udp(5353)))),             # lien local
                              (1900000002, eth(0x86dd, ip6("ff02::fb", 17, udp(5353)))),            # multidiffusion
                              (1900000003, eth(0x86dd, ip6("2001:db8::99", 6, tcp(22)))),           # préfixe local
                              (1900000004, eth(0x0806, b"\x00" * 28))], tronque=True)               # ARP + tronqué
open(os.path.join(T, "vide", "capture-eno2.pcap"), "wb").write(b"pas un pcap")
PY
CS="$RACINE/banc/capture-sortie.sh"
an() { CS_RESEAUX="192.168.2.0/24 2001:db8::/64" bash "$CS" analyser "$@" 2>&1; }
r=$(an "$T/c1" 1890000000); rc=$?
v "C1 DNS vers le routeur LOCAL = sortie, Internet = sortie, LAN = rien (2 paquets, code 1)" \
  "$([ $rc = 1 ] && [ "$(tail -1 <<<"$r")" = sortie=2 ] && grep -q '192.168.2.254:53 (DNS)' <<<"$r" && grep -q '76.13.37.242:443' <<<"$r"; echo $?)" "$(tr '\n' ' ' <<<"$r")"
r=$(an "$T/c2" 1890000000); rc=$?
v "C2 nom présent seulement dans un texte (journal, charge utile vers le LAN) : non compté" \
  "$([ $rc = 0 ] && [ "$(tail -1 <<<"$r")" = sortie=0 ]; echo $?)" "$(tr '\n' ' ' <<<"$r")"
r=$(CS_NTP_VERROU=0 an "$T/c3" 1890000000 91.189.91.81); rc=$?
v "C3b SANS le verrou NTP de la garde (MINUTERIES-BANC, D-CAPTURE-NTP (a)) : l'UDP 123 EST une sortie" \
  "$([ $rc = 1 ] && [ "$(tail -1 <<<"$r")" = sortie=1 ]; echo $?)" "$(tr '\n' ' ' <<<"$r")"
r=$(CS_NTP_VERROU=1 an "$T/c3" 1890000000 91.189.91.81); rc=$?
r2=$(CS_NTP_VERROU=1 an "$T/c3" 1890000000); rc2=$?
v "C3 NTP de chrony (sous le verrou de la garde) et dépôt permis non comptés, paquet antérieur ignoré ; sans permis le dépôt EST compté" \
  "$([ $rc = 0 ] && grep -q 'D-CAPTURE-NTP : 1' <<<"$r" && [ $rc2 = 1 ] && [ "$(tail -1 <<<"$r2")" = sortie=1 ]; echo $?)" "$(echo "$r $r2" | tr '\n' ' ')"
r=$(an "$T/vide" 0); rc=$?; mkdir -p "$T/absent"; r2=$(an "$T/absent" 0); rc2=$?
v "C4 capture illisible ou absente : sortie=1, code 1" \
  "$([ $rc = 1 ] && [ "$(tail -1 <<<"$r")" = sortie=1 ] && [ $rc2 = 1 ] && [ "$(tail -1 <<<"$r2")" = sortie=1 ]; echo $?)" "$(echo "$r $r2" | tr '\n' ' ')"
r=$(an "$T/c5" 1890000000); rc=$?
v "C5 IPv6 Internet = sortie ; lien local, multidiffusion, préfixe local, ARP = rien ; dernier paquet tronqué ignoré" \
  "$([ $rc = 1 ] && [ "$(tail -1 <<<"$r")" = sortie=1 ] && grep -q '2a00:1450:4007::1:443' <<<"$r"; echo $?)" "$(tr '\n' ' ' <<<"$r")"
# C6 poser/retirer avec systemd-run / systemctl / tcpdump simulés
mkdir -p "$T/sim" "$T/d6"
printf '#!/bin/sh\necho "$*" >> "%s/sr.log"\nfor a; do case $a in -w) n=1;; *) [ "${n:-}" = 1 ] && { : > "$a"; n=; };; esac; done\nexit 0\n' "$T" > "$T/sim/systemd-run"
printf '#!/bin/sh\necho "$*" >> "%s/sc.log"\nexit 0\n' "$T" > "$T/sim/systemctl"; chmod 755 "$T/sim/"*
s() { CS_RESEAUX="192.168.2.0/24" CS_SYSTEMD_RUN="$T/sim/systemd-run" CS_SYSTEMCTL="$T/sim/systemctl" bash "$CS" "$@" 2>&1; }
p=$(s poser "$T/d6" batterie-20261210.service); prc=$?
q=$(s retirer "$T/d6"); qrc=$?
r1=$(s poser "" x); c1=$?; r2=$(s poser / x); c2=$?; r3=$(s poser "$RACINE" x); c3=$?
grep -q -- '-p BindsTo=batterie-20261210.service' "$T/sr.log" && grep -q -- '-Q out -s 96' "$T/sr.log" \
  && grep -q 'not ((tcp port 22 or tcp src port 9443) and (dst net 192.168.2.0/24))' "$T/sr.log" \
  && [ $prc = 0 ] && [ $qrc = 0 ] && [ -s "$T/d6/capture-eno2.pcap.sha256" ] && grep -q 'stop batterie-capture-d6' "$T/sc.log" \
  && [ $c1 = 2 ] && [ $c2 = 2 ] && [ $c3 = 2 ] && head -1 "$CS" | grep -q bash && grep -q '^set -euo pipefail$' "$CS"
v "C6 poser : tcpdump -Q out -s 96 lié à l'unité de la batterie (filet), SSH/9443 exclus vers le LAN seulement ; retirer : sha256 ; chemins vides, / et sources refusés" $? \
  "poser=$prc retirer=$qrc refus=$c1/$c2/$c3 $(tail -1 "$T/sr.log" 2>/dev/null)"

# ------------------------------------------------------------------ B : batterie
B0="$RACINE/banc/batterie.sh"
f=$(sed -n '/^sortie_97() {/,/^}/p' "$B0")
r=$(bash -c "$f"'
rc=1; res=" ECHEC autre"; ARRET_SORTIE=0; SORTIE_CAUSE=""
sortie_97 "NOMS-DNS-HORS-LISTE=21"; sortie_97 "PORTAIL RÉEL CONTACTÉ=3"
echo "$rc|$ARRET_SORTIE|$SORTIE_CAUSE|$res"
rc=0; res=""; ARRET_SORTIE=0; SORTIE_CAUSE=""; sortie_97 "CAPTURE-ENO2=1"; echo "$rc|$ARRET_SORTIE|$res"' 2>&1)
l1=$(sed -n 1p <<<"$r"); l2=$(sed -n 2p <<<"$r")
[ -n "$f" ] && [ "${l1%%|*}" = 97 ] && grep -q '|1|NOMS-DNS-HORS-LISTE=21 ; PORTAIL RÉEL CONTACTÉ=3|' <<<"$l1" \
  && grep -q 'code de la série avant la sortie : 1' <<<"$l1" && [ "$l2" = "97|1|" ]
v "B1 sortie après un autre échec (rc=1) : rc=97, code d'avant noté, ARRÊT demandé ; sortie seule : 97" $? "$(tr '\n' ' ' <<<"$r")"
! grep -q '\[ "\$rc" = 0 \] && rc=97' "$B0" \
  && grep -q 'if \[ "\$ARRET_SORTIE" = 1 \]; then arret sortie-internet "ARRÊT IMMÉDIAT 97' "$B0" \
  && grep -q 'bash banc/capture-sortie.sh poser "\$D"' "$B0" && grep -q 'bash banc/capture-sortie.sh analyser "\$D" "\$t0"' "$B0" \
  && grep -q 'sortie_97 "CAPTURE-ENO2=\$ncap"' "$B0" && grep -q 'bash banc/capture-sortie.sh retirer "\$D"' "$B0" \
  && [ "$(grep -n 'capture_retirer$' "$B0" | head -1 | cut -d: -f1)" -lt "$(grep -n '^  arret "\$1" "\$2"$' "$B0" | head -1 | cut -d: -f1)" ]
v "B2 batterie : plus de « rc=0 && rc=97 », ARRÊT IMMÉDIAT 97 sur sortie, capture posée/relevée/retirée (arrêt compris)" $?
# B3 garde DNS de la SLICE : règle nft réellement produite par garde_poser (extraite et jouée avec un faux « nft »)
mkdir -p "$T/b3"; printf '#!/bin/sh\ncat >> "%s/b3/nft.txt"\nexit 0\n' "$T" > "$T/b3/nft"; chmod 755 "$T/b3/nft"
fg=$(sed -n '/^garde_poser() {/,/^}/p' "$B0"; awk '/^garde_charger\(\) \{/{on=1} on{print} on&&/^NFT$/{h=1} on&&h&&/^}/{exit}' "$B0")
for cg in /ianpf.slice/ianpf-banc.slice/batterie-1.service /user.slice/session-1.scope; do
  : > "$T/b3/nft.txt"
  PATH="$T/b3:$PATH" bash -c 'x() { "$@"; }; SANS_GARDE=0; FAUX_LOCAL=127.0.0.2; CG=$1; NIV=3; CG_SLICE=ianpf.slice/ianpf-banc.slice
'"$fg"'
garde_poser' _ "$cg" </dev/null >/dev/null 2>&1
  cp "$T/b3/nft.txt" "$T/b3/$(basename "$cg").txt"
done
S1="$T/b3/batterie-1.service.txt"; S2="$T/b3/session-1.scope.txt"
grep -q 'socket cgroupv2 level 2 "ianpf.slice/ianpf-banc.slice" ip daddr != 127.0.0.2 meta l4proto { tcp, udp } th dport { 53, 853 } counter name dns_cg log group 7 drop' "$S1" \
  && grep -q 'socket cgroupv2 level 2 "ianpf.slice/ianpf-banc.slice" meta nfproto ipv6 meta l4proto { tcp, udp } th dport { 53, 853 } counter name dns_cg log group 7 drop' "$S1" \
  && grep -q 'ip daddr @dns_permis4 meta l4proto { tcp, udp } th dport 53 counter name dns_depots accept' "$S1" \
  && grep -q 'counter name dns_depots accept; socket cgroupv2 level 2 "ianpf.slice/ianpf-banc.slice" ip daddr != 127.0.0.2' "$S1" \
  && ! grep -q 'oifname "eno2" meta l4proto' "$S1" \
  && ! grep -q 'dns_cg log group 7 drop' "$S2"
v "B3 garde de la slice ianpf-banc.slice : 53/853 (v4, v6) hors faux DNS jetés et comptés, dépôts seuls permis ; hors slice : pas de règle (et refus de démarrer)" $? "$(grep -c . "$S1" 2>/dev/null) ligne(s)"
grep -q 'arret_sortir slice-banc "batterie hors de \$SLICE_BANC' "$B0" && grep -q 'arret_sortir garde-dns "garde DNS de la slice NON posée' "$B0" \
  && grep -q 'systemd-run --unit="\$U" --slice="\$SLICE_BANC"' "$B0" && grep -q '^SLICE_BANC=ianpf-banc.slice; SLICE_BANC_CG=ianpf.slice/ianpf-banc.slice$' "$B0" \
  && ! grep -q 'nft add element inet batterie_garde dns_permis4' "$B0" && grep -q 'for e in depots4 depots6 dns_permis4; do' "$B0" \
  && ! sed -n '/^garde_depots() {/,/^}/p' "$B0" | grep -qE 'getent +ahosts' && ! grep -qE 'set dns_lan4|@dns_lan4' "$B0" \
  && grep -q 'n=\$(( n + dc - \${DNS_VOLONTAIRE:-0} ))' "$B0" && grep -q 'sortie_97 "DNS-ENTRE-SÉRIES=\$DNS_ENTRE"' "$B0" \
  && ! sed -n '/^portail_adresses() {/,/^}/p' "$B0" | grep -q getent
v "B4 batterie : lancée dans la slice, refus hors slice ou sans garde DNS, dépôts résolus avant la garde (P18 : aucun résolveur permis) puis refermés, jetés = ARRÊT 97 (entre séries compris), portail jamais résolu" $?
# B5 systemd-run de la batterie : unité passagère placée d'office dans la slice ; slice explicite, --scope, --user intacts
printf '#!/bin/sh\necho "$*"\n' > "$T/b3/vrai-sr"; chmod 755 "$T/b3/vrai-sr"
sr() { SYSTEMD_RUN_VRAI="$T/b3/vrai-sr" SYSTEMD_RUN_BANC_SLICE=ianpf-banc.slice bash "$RACINE/banc/systemd-run-banc" "$@"; }
[ "$(sr --wait --collect getent ahosts github.com)" = "--slice=ianpf-banc.slice --wait --collect getent ahosts github.com" ] \
  && [ "$(sr --slice=autre.slice true)" = "--slice=autre.slice true" ] && [ "$(sr --scope true)" = "--scope true" ] \
  && [ "$(sr --user true)" = "--user true" ] && grep -q 'export PATH="\$D/.banc-bin:\$PATH"' "$B0"
v "B5 systemd-run de la batterie : unités passagères dans la slice d'office (slice explicite, --scope, --user intacts)" $?
f=$(sed -n '/^essai_garde_dns() {/,/^}/p' "$B0")
grep -q '^    essai-garde-dns-hote)' "$B0" && grep -qE '^LISTE=\$\{LISTE:-installation essai-durcissement-unites essai-garde-dns-hote ' "$B0" \
  && grep -q 'getent ahosts "\$DNS_ESSAI_NOM"' <<<"$f" && grep -q 'sys.argv\[1\],53' <<<"$f" \
  && grep -q 'systemd-run --quiet --wait' <<<"$f" && grep -q 'capture-sortie.sh analyser "\$D" "\$t0"' <<<"$f" \
  && grep -q 'if \[ "\$ko" = 0 \]; then DNS_VOLONTAIRE=\$k; DNS_NOMS_VOLONTAIRES=\$DNS_ESSAI_NOM; fi' <<<"$f" \
  && grep -q '\[ "\$1" = essai-garde-dns-hote \] && printf' "$B0"
v "B6 série volontaire essai-garde-dns-hote (juste après l'installation) : 127.0.0.53, routeur direct, unité passagère ; non propagée seulement si le blocage est prouvé" $?
grep -q "unshare -n sh -c 'ip link set lo up 2>/dev/null; exec \"\$@\"' sans-reseau bash \"\$T/src/outils/construire-version.sh\"" "$RACINE/banc/preuve-resilience.sh" \
  && grep -q 'sn=(unshare -n sh -c' "$RACINE/banc/preuve-maj.sh" && grep -q '"\${sn\[@\]}" bash "\$1/outils/construire-version.sh"' "$RACINE/banc/preuve-maj.sh"
v "M1 portes lancées sur le banc (preuve-resilience M1, preuve-maj) dans un espace réseau vide" $?

echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
