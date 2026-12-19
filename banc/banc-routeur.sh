#!/bin/bash
# IA-N Pare-feu — banc d'essai du MODE ROUTEUR (espaces de noms réseau « rt-* »), SÉPARÉ du banc « pont ».
# Ne touche ni au banc pont (rp-*, services ianpf-*), ni à eno2, ni à aucune carte physique : aucune
# interface n'est créée dans l'espace réseau du serveur lui-même.
#
#   rt-net   « Internet » simulé : site 203.0.113.80 (répond « client=<adresse vue> »), sonde 203.0.113.53
#   rt-fai1  accès Internet n° 1 : 192.0.2.1/29 côté box   (liaison 100.64.10.0/30 vers rt-net)
#   rt-fai2  accès Internet n° 2 : 192.0.2.9/29 côté box   (liaison 100.64.20.0/30 vers rt-net)
#   rt-box   LA BOX en mode routeur : rt-w1 (wan1 192.0.2.2), rt-w2 (wan2 192.0.2.10), rt-p1 (zone pc),
#            rt-p2 (zone cam), rt-p3 (lien étiqueté : VLAN 30 zone srv, VLAN 40 zone inv)
#   rt-z1    PC        10.71.1.10/24  (zone pc,  Internet oui)          serveur web 8080
#   rt-z2    caméra    10.71.2.20/24  (zone cam, Internet NON)          serveur web 8080
#   rt-sw3   commutateur administrable (pont à VLAN) : rt-p3 étiqueté 30+40, rt-z3 accès VLAN 30, rt-z4 accès VLAN 40
#   rt-z3    serveur   10.71.3.30/24  (zone srv, VLAN 30)               serveur web 80, 554, 5000
#   rt-z4    invité    10.71.4.40/24  (zone inv, VLAN 40)
# Adresses DHCP : brique séparée ; ici adresses fixes côté clients.
#
# La box du banc est pilotée par les VRAIS scripts (/opt/ianpf/bin/ianpf-reseau, ianpf-pare-feu,
# ianpf-dns-interception) avec ses propres fichiers : /etc/ianpf/banc-routeur/{ianpf.conf,reseau.json},
# état /var/lib/ianpf/banc-routeur (jamais etat.json ni le journal de la box du banc pont), préfixe de
# journal noyau « rtbanc- » (l'agent du banc pont ne le lit pas). Processus d'essai (pidfiles dans
# /run/ianpf-banc-routeur) : surveillance double WAN, DNS d'essai de la box, Suricata d'essai (file 0 de
# rt-box), serveurs web des machines.
#
#   up      monte tout ; banc déjà monté : rien n'est recréé, la configuration est réappliquée et les
#           processus manquants relancés (idempotent)
#   down    arrête les processus d'essai et supprime les espaces rt-* (rien d'autre)
#   status  état
# Adresses 192.0.2.0/24 et 203.0.113.0/24 : plages réservées à la documentation (RFC 5737).
# Licence : GPL-3.0-or-later
set -u
grep -Eq '^MODE="?banc"?$' /etc/ianpf/ianpf.conf 2>/dev/null || { echo "Refusé : banc seulement (MODE=banc dans /etc/ianpf/ianpf.conf)." >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer en root." >&2; exit 1; }
NS="rt-net rt-fai1 rt-fai2 rt-box rt-z1 rt-z2 rt-sw3 rt-z3 rt-z4"
D=/etc/ianpf/banc-routeur
V=/var/lib/ianpf/banc-routeur
P=/run/ianpf-banc-routeur
JOURNAL=/var/log/ianpf/banc-routeur.log
export IANPF_CONF=$D/ianpf.conf IANPF_RESEAU=$D/reseau.json IANPF_SERVICES=/opt/ianpf/etc-modeles/services.json \
       IANPF_ETAT_DIR=$V IANPF_INVENTAIRE=$V/inventaire.json IANPF_LOG_PREFIXE=rtbanc- \
       IANPF_UNITE_DNS=ianpf-banc-routeur-dns-essai

ns_present() { ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "$1"; }
vivant() { [ -s "$P/$1.pid" ] && kill -0 "$(cat "$P/$1.pid")" 2>/dev/null; }
lancer() {   # lancer <nom> <espace|-> <commande…> : processus détaché, une seule fois
  local nom=$1 ns=$2; shift 2
  vivant "$nom" && return 0
  if [ "$ns" = - ]; then setsid "$@" >>"$JOURNAL" 2>&1 < /dev/null &
  else setsid ip netns exec "$ns" "$@" >>"$JOURNAL" 2>&1 < /dev/null &
  fi
  echo $! > "$P/$nom.pid"
}

fichiers() {
  mkdir -p "$D" "$V" "$P" /var/log/ianpf
  chmod 750 "$D" "$V"
  cat > "$D/ianpf.conf" <<'EOF'
# IA-N Pare-feu — box du BANC ROUTEUR (espace rt-box) ; jamais la configuration de la box du banc pont
MODE=banc
NETNS=rt-box
PONT=
PORT_WAN=
PORT_LAN=
BOX_IP=10.71.1.1
BOX_RESEAU=10.71.1.0/24
PASSERELLE=
ZONES_STRICTES=oui
ISOLEMENT_AUTO=oui
ALERTE_COURRIEL=
ALERTE_NTFY=
DNS_INTERNES=
LISTE_BLANCHE=
MAIL_PASSERELLE=non
UI_ECOUTE=10.71.1.1
UI_PORT=8443
LANGUE=fr
DOH_IP_BLOQUE=oui
EOF
  cat > "$D/reseau.json" <<'EOF'
{
  "version": 1,
  "mode": "routeur",
  "wan": [
    {"id": "wan1", "port": "rt-w1", "type": "statique", "adresse": "192.0.2.2/29", "passerelle": "192.0.2.1",
     "dns": [], "priorite": 1, "sonde": "203.0.113.53"},
    {"id": "wan2", "port": "rt-w2", "type": "statique", "adresse": "192.0.2.10/29", "passerelle": "192.0.2.9",
     "dns": [], "priorite": 2, "sonde": "203.0.113.53"}
  ],
  "zones": [
    {"id": "pc",  "nom": "PC",       "couleur": "#2563eb", "port": "rt-p1", "vlan": null, "adresse": "10.71.1.1/24",
     "dhcp": {"actif": false}, "internet": true,  "type": "lan"},
    {"id": "cam", "nom": "Caméras",  "couleur": "#d97706", "port": "rt-p2", "vlan": null, "adresse": "10.71.2.1/24",
     "dhcp": {"actif": false}, "internet": false, "type": "cameras"},
    {"id": "srv", "nom": "Serveurs", "couleur": "#059669", "port": "rt-p3", "vlan": 30,   "adresse": "10.71.3.1/24",
     "dhcp": {"actif": false}, "internet": true,  "type": "serveurs"},
    {"id": "inv", "nom": "Invités",  "couleur": "#7c3aed", "port": "rt-p3", "vlan": 40,   "adresse": "10.71.4.1/24",
     "dhcp": {"actif": false}, "internet": true,  "type": "invites"}
  ],
  "matrice": {
    "pc>srv": ["fichiers", "web"],
    "pc>cam": "autorise",
    "cam>srv": ["enregistreur"],
    "srv>pc": "bloque"
  }
}
EOF
  chmod 640 "$D/ianpf.conf" "$D/reseau.json"
  # serveur web d'essai : répond l'adresse source VUE (preuve de la traduction d'adresse et de la bascule)
  cat > "$P/web.py" <<'EOF'
import http.server, socketserver, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = f"client={self.client_address[0]}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a):
        pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
srv = [S((sys.argv[1], int(p)), H) for p in sys.argv[2:]]
for s in srv[1:]:
    threading.Thread(target=s.serve_forever, daemon=True).start()
srv[0].serve_forever()
EOF
  # DNS d'essai de la box (le vrai Unbound reste celui du banc pont) : sain.ianpf.test -> 203.0.113.80
  cat > "$P/dns.py" <<'EOF'
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 53))
while True:
    q, a = s.recvfrom(512)
    try:
        if len(q) < 17:
            continue
        tid = struct.unpack("!H", q[:2])[0]
        i, mots = 12, []
        while q[i]:
            mots.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace").lower()); i += q[i] + 1
        qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
        question = q[12:i + 5]
        if ".".join(mots) == "sain.ianpf.test" and qtype == 1:
            r = struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0) + question + \
                struct.pack("!HHHLH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("203.0.113.80")
        else:
            r = struct.pack("!HHHHHH", tid, 0x8183, 1, 0, 0, 0) + question
        s.sendto(r, a)
    except (IndexError, struct.error):
        pass
EOF
  cat > "$V/essai.rules" <<'EOF'
alert http any any -> any any (msg:"IA-N banc routeur : essai d'inspection du trafic route"; flow:established,to_server; http.uri; content:"/ianpf-routeur-essai"; sid:9990101; rev:1;)
EOF
}

down() {
  local n
  for n in wan dns suricata web-net web-z1 web-z2 web-z3; do
    vivant "$n" && kill "$(cat "$P/$n.pid")" 2>/dev/null
    rm -f "$P/$n.pid"
  done
  sleep 1
  for n in $NS; do ip netns del "$n" 2>/dev/null; rm -rf "/etc/netns/$n"; done
  rm -f "$V/reseau-interfaces.json" "$V/reseau-en-cours.json" "$V/reseau-confirme" "$V/wan-etat.json"
  return 0
}

reseaux() {
  local n
  modprobe 8021q 2>/dev/null; modprobe nfnetlink_queue 2>/dev/null
  for n in $NS; do ip netns add "$n"; ip -n "$n" link set lo up; done
  for n in rt-net rt-fai1 rt-fai2 rt-z1 rt-z2 rt-sw3 rt-z3 rt-z4; do
    ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
  done
  # Internet : site et sonde
  ip -n rt-net addr add 203.0.113.80/32 dev lo
  ip -n rt-net addr add 203.0.113.53/32 dev lo
  ip link add n-f1 netns rt-net type veth peer name f1-n netns rt-fai1
  ip link add n-f2 netns rt-net type veth peer name f2-n netns rt-fai2
  ip -n rt-net addr add 100.64.10.2/30 dev n-f1; ip -n rt-fai1 addr add 100.64.10.1/30 dev f1-n
  ip -n rt-net addr add 100.64.20.2/30 dev n-f2; ip -n rt-fai2 addr add 100.64.20.1/30 dev f2-n
  ip -n rt-net link set n-f1 up; ip -n rt-net link set n-f2 up
  ip -n rt-fai1 link set f1-n up; ip -n rt-fai2 link set f2-n up
  ip -n rt-net route add 192.0.2.0/29 via 100.64.10.1
  ip -n rt-net route add 192.0.2.8/29 via 100.64.20.1
  ip -n rt-fai1 route add default via 100.64.10.2
  ip -n rt-fai2 route add default via 100.64.20.2
  ip netns exec rt-fai1 sysctl -qw net.ipv4.ip_forward=1
  ip netns exec rt-fai2 sysctl -qw net.ipv4.ip_forward=1
  # accès Internet de la box
  ip link add rt-w1 netns rt-box type veth peer name f1-b netns rt-fai1
  ip link add rt-w2 netns rt-box type veth peer name f2-b netns rt-fai2
  ip -n rt-fai1 addr add 192.0.2.1/29 dev f1-b; ip -n rt-fai1 link set f1-b up
  ip -n rt-fai2 addr add 192.0.2.9/29 dev f2-b; ip -n rt-fai2 link set f2-b up
  # zones : PC et caméra en direct, serveur et invité derrière un commutateur à VLAN
  ip link add rt-p1 netns rt-box type veth peer name eth0 netns rt-z1
  ip link add rt-p2 netns rt-box type veth peer name eth0 netns rt-z2
  ip link add rt-p3 netns rt-box type veth peer name s3-box netns rt-sw3
  ip link add s3-srv netns rt-sw3 type veth peer name eth0 netns rt-z3
  ip link add s3-inv netns rt-sw3 type veth peer name eth0 netns rt-z4
  ip -n rt-sw3 link add br-sw3 type bridge vlan_filtering 1
  for p in s3-box s3-srv s3-inv; do ip -n rt-sw3 link set "$p" master br-sw3; ip -n rt-sw3 link set "$p" up; done
  ip -n rt-sw3 link set br-sw3 up
  ip netns exec rt-sw3 bridge vlan del dev s3-box vid 1
  ip netns exec rt-sw3 bridge vlan add dev s3-box vid 30
  ip netns exec rt-sw3 bridge vlan add dev s3-box vid 40
  ip netns exec rt-sw3 bridge vlan del dev s3-srv vid 1
  ip netns exec rt-sw3 bridge vlan add dev s3-srv vid 30 pvid untagged
  ip netns exec rt-sw3 bridge vlan del dev s3-inv vid 1
  ip netns exec rt-sw3 bridge vlan add dev s3-inv vid 40 pvid untagged
  local spec ns ip gw
  for spec in rt-z1:10.71.1.10:10.71.1.1 rt-z2:10.71.2.20:10.71.2.1 rt-z3:10.71.3.30:10.71.3.1 rt-z4:10.71.4.40:10.71.4.1; do
    IFS=: read -r ns ip gw <<<"$spec"
    ip -n "$ns" addr add "$ip/24" dev eth0
    ip -n "$ns" link set eth0 up
    ip -n "$ns" route add default via "$gw"
  done
}

processus() {
  lancer wan - /opt/ianpf/bin/ianpf-reseau surveiller
  lancer dns rt-box python3 -I "$P/dns.py"
  lancer web-net rt-net python3 -I "$P/web.py" 203.0.113.80 80
  lancer web-z1 rt-z1 python3 -I "$P/web.py" 10.71.1.10 8080
  lancer web-z2 rt-z2 python3 -I "$P/web.py" 10.71.2.20 8080
  lancer web-z3 rt-z3 python3 -I "$P/web.py" 10.71.3.30 80 554 5000
  sleep 1
  /opt/ianpf/bin/ianpf-dns-interception on || echo "  !! interception DNS non posée" >&2
  if ! vivant suricata; then
    mkdir -p "$V/suricata"
    # autant de files que la règle nft produite par ianpf-reseau (source unique : ianpf-suricata-files)
    # shellcheck disable=SC2046
    ip netns exec rt-box suricata -c /etc/ianpf/suricata.yaml $(/opt/ianpf/bin/ianpf-suricata-files --q) -D --pidfile "$P/suricata.pid" -l "$V/suricata" \
      -S "$V/essai.rules" --set unix-command.enabled=no \
      --set "vars.address-groups.HOME_NET=[10.71.0.0/16]" >>"$JOURNAL" 2>&1 || echo "  !! Suricata d'essai non lancé" >&2
  fi
}

up() {
  local n present=0 absent=0
  fichiers
  for n in $NS; do if ns_present "$n"; then present=$((present+1)); else absent=$((absent+1)); fi; done
  if [ "$present" != 0 ] && [ "$absent" != 0 ]; then
    echo "Banc routeur partiellement monté : démontage avant reconstruction."
    down
  fi
  if [ "$absent" != 0 ]; then reseaux; else echo "Banc routeur déjà monté : configuration réappliquée, processus manquants relancés."; fi
  /opt/ianpf/bin/ianpf-reseau appliquer || { echo "ÉCHEC : configuration routeur non appliquée (voir $JOURNAL)" >&2; return 1; }
  # référence pour la preuve du retour automatique (fichier tel qu'écrit par ianpf-reseau, interfaces comprises)
  cp "$D/reseau.json" "$V/reseau-reference.json"
  processus
  echo "Banc routeur monté (box rt-box ; zones pc 10.71.1.0/24, cam 10.71.2.0/24, srv VLAN 30 10.71.3.0/24, inv VLAN 40 10.71.4.0/24)."
}

status() {
  local n
  for n in $NS; do printf '%-8s ' "$n"; ip -n "$n" -br addr 2>/dev/null | grep -v '^lo' | tr '\n' ' '; echo; done
  for n in wan dns suricata web-net web-z1 web-z2 web-z3; do printf '%-9s %s\n' "$n" "$(vivant "$n" && echo actif || echo arrêté)"; done
  /opt/ianpf/bin/ianpf-reseau etat
}

case "${1:-}" in
  up) up ;;
  down) down && echo "Banc routeur démonté." ;;
  status) status ;;
  *) echo "usage: $0 up|down|status"; exit 1 ;;
esac
