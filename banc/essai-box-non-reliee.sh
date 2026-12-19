#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE : une box NON RELIÉE au portail ne demande AUCUN nom ElectroniSafe quand elle
# recompile ses règles (ianpf-pare-feu + blocage par pays + filtrage par catégories + listes de menaces).
# Promesse : rien ne part vers ElectroniSafe tant que la box n'est pas reliée. Avant le 09/12, ianpf_pays.proteges()
# demandait portail.electronisafe.cloud au DNS à CHAQUE recompilation, même sans liaison (HOTES_BOX par défaut).
#
#   sudo bash banc/essai-box-non-reliee.sh
#
# Tout se passe dans des espaces de montage ET réseau PRIVÉS et vides (unshare -m -n) : /etc en surcouche, /etc/ianpf,
# /var/lib/ianpf, /var/log/ianpf et /run vides (tmpfs), /opt/ianpf = les sources. Un FAUX DNS (127.0.0.1:53, seul
# résolveur de /etc/resolv.conf) note chaque nom demandé et répond REFUSED. Rien ne sort, rien n'est chargé.
#   phase 1  MODE de production, box non reliée (ni portail.json, ni PORTAIL_URL) : 0 nom *electronisafe*
#   phase 2  idem avec un portail.json INCOMPLET (sans jeton) et PORTAIL_URL : 0 nom *electronisafe*
#   témoin   box reliée (portail.json complet + PORTAIL_URL) : le nom du portail EST demandé (le faux DNS voit bien
#            les demandes ; sans ce témoin, « 0 nom » ne prouverait rien)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "root requis (espaces de montage et réseau privés)"; exit 2; }
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }

if [ "${1:-}" != --dedans ]; then
  D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
  # P29 (15/12) : les points de montage /etc/ianpf, /var/lib/ianpf, /var/log/ianpf sont créés sur le VRAI disque
  # (mkdir avant le tmpfs) : sur une machine sans IA-N, on les retire après l'essai s'ils n'existaient pas et sont vides
  absents=""; for m in /etc/ianpf /var/lib/ianpf /var/log/ianpf; do [ -e "$m" ] || absents="$absents $m"; done
  unshare -m -n bash "$0" --dedans "$D"
  for m in $absents; do rmdir "$m" 2>/dev/null; done
  read -r ok ko < "$D/compte" 2>/dev/null || { ok=0; ko=1; echo "ECHEC : aucun compte rendu de l'espace privé"; }
  echo "== essai-box-non-reliee : $ok OK, $ko échec(s)"
  [ "$ko" = 0 ]; exit
fi

# ---------------------------------------------------------------- dans les espaces privés
D=$2
fin() { echo "$ok $ko" > "$D/compte"; kill "${DNS_PID:-0}" 2>/dev/null; }
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués
mount --make-rprivate / 2>/dev/null
ip link set lo up
mount -t tmpfs essai-opt /opt && mkdir -p /opt/ianpf/bin /opt/ianpf/agent || { v "montage /opt" 1; exit 2; }
mount --bind "$ICI/bin" /opt/ianpf/bin && mount --bind "$ICI/agent" /opt/ianpf/agent || { v "montage des sources" 1; exit 2; }
mkdir -p "$D/etc-haut" "$D/etc-travail"
mount -t overlay essai-etc -o lowerdir=/etc,upperdir="$D/etc-haut",workdir="$D/etc-travail" /etc || { v "surcouche /etc" 1; exit 2; }
mkdir -p /etc/ianpf /var/lib/ianpf /var/log/ianpf
for m in /etc/ianpf /var/lib/ianpf /var/log/ianpf /run; do mount -t tmpfs essai "$m" || { v "tmpfs $m" 1; exit 2; }; done
rm -f /etc/resolv.conf; printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1\n' > /etc/resolv.conf
printf 'hosts: files dns\n' > /etc/nsswitch.conf.essai && sed -i 's/^hosts:.*/hosts: files dns/' /etc/nsswitch.conf 2>/dev/null
cp "$ICI/etc/doh-ip.txt" /etc/ianpf/ 2>/dev/null || printf '9.9.9.9\n' > /etc/ianpf/doh-ip.txt
[ -f "$ICI/etc/pays.json" ] && cp "$ICI/etc/pays.json" /etc/ianpf/pays.json
[ -f "$ICI/etc/categories.json" ] && cp "$ICI/etc/categories.json" /etc/ianpf/categories.json

# faux DNS : note le nom de chaque question (UDP et TCP), répond REFUSED
JOURNAL=$D/dns.txt; : > "$JOURNAL"
python3 -I - "$JOURNAL" <<'PY' >/dev/null 2>&1 &
import socket, struct, sys, threading
J = sys.argv[1]
def nom(q):
    i, parts = 12, []
    while i < len(q) and q[i]:
        parts.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace")); i += 1 + q[i]
    return ".".join(parts).lower()
def rep(q):
    return q[:2] + struct.pack(">H", 0x8185) + q[4:6] + b"\0\0\0\0\0\0" + q[12:]
def note(q):
    with open(J, "a") as f:
        f.write(nom(q) + "\n")
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 53))
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind(("127.0.0.1", 53)); t.listen(8)
def tcp():
    while True:
        c, _ = t.accept()
        try:
            n = struct.unpack(">H", c.recv(2))[0]; q = c.recv(n); note(q); r = rep(q); c.sendall(struct.pack(">H", len(r)) + r)
        except Exception:
            pass
        c.close()
threading.Thread(target=tcp, daemon=True).start()
while True:
    q, a = u.recvfrom(4096)
    if len(q) > 12:
        note(q); u.sendto(rep(q), a)
PY
DNS_PID=$!
for _ in $(seq 1 20); do python3 -I -c "import socket;socket.getaddrinfo('pret.essai.test',53)" 2>/dev/null; grep -q pret.essai.test "$JOURNAL" && break; sleep 0.2; done
grep -q pret.essai.test "$JOURNAL"; v "faux DNS joignable (seul résolveur de l'espace privé)" $?

BASE='MODE="pont"
PONT="br0"
PORT_WAN="eth0"
PORT_LAN="eth1"
BOX_IP="10.99.0.1"
BOX_RESEAU="10.99.0.0/24"
PASSERELLE="10.99.0.254"
UI_PORT="8443"
DOH_IP_BLOQUE="oui"'
export IANPF_CONF=/etc/ianpf/ianpf.conf IANPF_ETAT_DIR="$D/etat" IANPF_RESEAU="$D/absent.json" IANPF_VPN_JSON="$D/absent" \
  IANPF_DRAPEAU_IPSEC="$D/absent" IANPF_SWITCHS="$D/absent" IANPF_SWITCH_ETAT="$D/absent" IANPF_UNITE_DNS=essai-absente

recompiler() {   # recompiler <phase> : ianpf-pare-feu (à blanc) + pays (zones protégées) + catégories + listes
  local ph=$1
  IANPF_PF_SEC="$D/$ph.nft" timeout 120 bash /opt/ianpf/bin/ianpf-pare-feu > "$D/$ph-pf.out" 2>&1
  timeout 60 python3 -I -B -c "
import sys; sys.path.insert(0, '/opt/ianpf/agent')
import ianpf_pays as P
P.proteges({})
" > "$D/$ph-pays.out" 2>&1
  timeout 120 python3 -I -B /opt/ianpf/agent/ianpf_pays.py compiler > "$D/$ph-pays2.out" 2>&1
  timeout 120 python3 -I -B /opt/ianpf/agent/ianpf_categories.py appliquer > "$D/$ph-cat.out" 2>&1
  # P15B-SORTIE : comme l'unité ianpf-listes.service (IANPF_NOMS_RESOUDRE=1) : la résolution des noms protégés
  # (LISTES-PROTÉGÉES) est jouée ici, dans l'espace réseau privé, et ne doit demander aucun nom ElectroniSafe
  IANPF_NOMS_RESOUDRE=1 timeout 180 bash /opt/ianpf/bin/ianpf-listes > "$D/$ph-listes.out" 2>&1
  true
}
noms_es() { grep -ci electronisafe "$JOURNAL"; }

# phase 1 : non reliée
printf '%s\n' "$BASE" > /etc/ianpf/ianpf.conf; rm -f /etc/ianpf/portail.json
: > "$JOURNAL"; recompiler non-reliee; n=$(noms_es); tot=$(sort -u "$JOURNAL" | wc -l)
v "box non reliée : recompilation (pare-feu + pays + catégories + listes) sans aucun nom ElectroniSafe" \
  "$([ "$n" = 0 ]; echo $?)" "$n demande(s) : $(grep -i electronisafe "$JOURNAL" | sort -u | tr '\n' ' ')"
echo "      ($tot nom(s) distinct(s) demandé(s) au faux DNS : $(sort -u "$JOURNAL" | head -8 | tr '\n' ' '))"

# phase 2 : PORTAIL_URL écrit mais liaison incomplète (pas de jeton)
printf '%s\nPORTAIL_URL="https://portail.electronisafe.cloud"\n' "$BASE" > /etc/ianpf/ianpf.conf
printf '{"url": "https://portail.electronisafe.cloud", "site": "site-essai"}\n' > /etc/ianpf/portail.json
: > "$JOURNAL"; recompiler incomplete; n=$(noms_es)
v "PORTAIL_URL sans liaison complète (pas de jeton) : aucun nom ElectroniSafe" "$([ "$n" = 0 ]; echo $?)" \
  "$(grep -i electronisafe "$JOURNAL" | sort -u | tr '\n' ' ')"

# témoin : box reliée -> le portail est demandé (protégé du blocage par pays)
printf '{"url": "https://portail.electronisafe.cloud", "site": "site-essai", "licence": "x", "jeton": "%s"}\n' \
  "$(printf 'a%.0s' $(seq 1 40))" > /etc/ianpf/portail.json
: > "$JOURNAL"; recompiler reliee; n=$(noms_es)
v "témoin, box reliée : le nom du portail EST demandé (le faux DNS voit les demandes)" "$([ "$n" -ge 1 ]; echo $?)" \
  "$(sort -u "$JOURNAL" | head -5 | tr '\n' ' ')"
exit 0
