#!/bin/bash
# IA-N Pare-feu — preuves de l'inventaire automatique sur le banc isolé :
#  - les 4 machines du banc sont inventoriées dans la bonne zone ;
#  - un nouvel appareil (adresse matérielle d'un fabricant de caméras) est détecté et signalé ;
#  - la zone objets coupe son Internet sans couper sa consultation depuis le PC ;
#  - la vérification du mot de passe d'usine trouve le mot de passe sans l'écrire nulle part ;
#  - des trames ARP/DHCP malformées ou hostiles ne font pas tomber le démon ;
#  - une avalanche de 200 fausses adresses est plafonnée (64 par port), signalée, et n'aveugle pas l'inventaire.
# Toutes les cibles sont dans le banc (plage 198.51.100.0/24 réservée à la documentation).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
[ -n "${NETNS:-}" ] && ip netns list | grep -q "^$NETNS\b" || { echo "Banc non monté (ianpf-banc.sh up)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-inventaire.md}
AG=/opt/ianpf/agent/ianpf_inventaire.py
INV=/var/lib/ianpf/inventaire.json
EVTS=/var/lib/ianpf/evenements.jsonl
BOX="ip netns exec $NETNS"; PC="ip netns exec rp-pc"; OBJ="ip netns exec rp-obj"
IPOBJ=10.99.0.40
OK=0; KO=0; PID_LANCE=""; PID_WEB=""
hexa() { printf '%02x:%02x:%02x' $((RANDOM % 256)) $((RANDOM % 256)) $((RANDOM % 256)); }
MACN="44:19:b6:$(hexa)"     # préfixe IEEE d'un fabricant de caméras (Hikvision)
MACV="44:19:b6:$(hexa)"     # appareil « valide » envoyé après les trames hostiles
MACR="44:19:b6:$(hexa)"     # vrai nouvel appareil envoyé après l'avalanche
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }

nettoyer() {
  [ -n "$PID_WEB" ] && kill "$PID_WEB" 2>/dev/null
  python3 "$AG" --objets "$MACN" non >/dev/null 2>&1
  ip netns del rp-obj 2>/dev/null; rm -rf /etc/netns/rp-obj
  [ -n "$PID_LANCE" ] && kill "$PID_LANCE" 2>/dev/null
  return 0
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger nettoyer   # P19 : EXIT, INT, TERM ; descendants tués

# champ MAC CLE  -> valeur dans inventaire.json (vide si absent) ; CLE peut être « mdp.resultat »
champ() { python3 - "$1" "$2" <<'EOF'
import json, sys
try:
    a = json.load(open("/var/lib/ianpf/inventaire.json"))["appareils"].get(sys.argv[1], {})
except Exception:
    a = {}
for k in sys.argv[2].split("."):
    a = a.get(k, "") if isinstance(a, dict) else ""
print(a)
EOF
}
attendre() { for _i in $(seq 1 ${4:-40}); do [ "$(champ "$1" "$2")" = "$3" ] && return 0; sleep 0.5; done; return 1; }
# evt TYPE MAC GRAVITE -> nombre d'événements correspondants
evt() { python3 - "$1" "$2" "$3" <<'EOF'
import json, sys
n = 0
for l in open("/var/lib/ianpf/evenements.jsonl", encoding="utf-8", errors="replace"):
    try:
        e = json.loads(l)
    except ValueError:
        continue
    if e.get("type") == sys.argv[1] and e.get("params", {}).get("mac") == sys.argv[2] and e.get("gravite") == sys.argv[3]:
        n += 1
print(n)
EOF
}
mac_de() { ip -n "$1" -o link show "$2" | grep -o 'link/ether [0-9a-f:]*' | cut -d' ' -f2; }

# --- démon : celui de systemd s'il tourne, sinon lancé pour l'essai
if systemctl is-active -q ianpf-inventaire 2>/dev/null; then
  PID=$(systemctl show -p MainPID --value ianpf-inventaire)
else
  python3 "$AG" > /var/log/ianpf/inventaire-preuve.log 2>&1 </dev/null & PID=$!; PID_LANCE=$PID; sleep 3
fi
kill -0 "$PID" 2>/dev/null; r I0 "Démon d'inventaire démarré" "en marche" "PID $PID" $?

# --- I1-I4 : les 4 machines du banc, chacune dans sa zone (ARP vu sur le port d'entrée)
for spec in "rp-pc eth0 10.99.0.10 pc PC" "rp-cam eth0 10.99.0.20 cameras Caméra" \
            "rp-srv eth0 10.99.0.30 serveurs Serveur" "rp-fai fai-in 10.99.0.254 internet Freebox"; do
  set -- $spec
  ip -n "$1" neigh flush all 2>/dev/null
  ip netns exec "$1" ping -c1 -W1 "$BOX_IP" >/dev/null 2>&1
done
n=1
for spec in "rp-pc eth0 10.99.0.10 pc PC" "rp-cam eth0 10.99.0.20 cameras Caméra" \
            "rp-srv eth0 10.99.0.30 serveurs Serveur" "rp-fai fai-in 10.99.0.254 internet Freebox"; do
  set -- $spec
  m=$(mac_de "$1" "$2")
  # un appareil déjà connu n'est réécrit qu'au plus toutes les 30 s (usure du disque) : on attend jusqu'à 40 s
  attendre "$m" zone "$4" 80; attendre "$m" ip "$3" 80
  z=$(champ "$m" zone); i=$(champ "$m" ip)
  r "I$n" "$5 $3 inventorié(e)" "zone $4, IP $3" "zone ${z:-absente}, IP ${i:-?}" $([ "$z" = "$4" ] && [ "$i" = "$3" ]; echo $?)
  n=$((n+1))
done

# --- I5-I7 : un nouvel appareil (veth ajoutée au pont, adresse d'un fabricant de caméras)
ip netns add rp-obj; ip -n rp-obj link set lo up
ip link add rp-nouv netns "$NETNS" type veth peer name eth0 netns rp-obj
ip -n rp-obj link set eth0 address "$MACN"
ip -n "$NETNS" link set rp-nouv master "$PONT"; ip -n "$NETNS" link set rp-nouv up
ip -n rp-obj addr add $IPOBJ/24 dev eth0; ip -n rp-obj link set eth0 up
ip -n rp-obj route add default via "$PASSERELLE"
mkdir -p /etc/netns/rp-obj; echo "nameserver $BOX_IP" > /etc/netns/rp-obj/resolv.conf
sleep 1
$OBJ ping -c1 -W1 "$PASSERELLE" >/dev/null 2>&1
attendre "$MACN" ip $IPOBJ 40
c=$(champ "$MACN" categorie); f=$(champ "$MACN" fabricant)
r I5 "Nouvel appareil $MACN détecté" "inventorié, catégorie caméra" "IP $(champ "$MACN" ip), ${c:-absent} (${f:-?})" $([ "$c" = camera ]; echo $?)
e=$(evt inventaire "$MACN" important)
r I6 "Nouvel appareil signalé" "événement « important »" "$e événement(s)" $([ "$e" -ge 1 ]; echo $?)
e=$(evt inventaire-conseil "$MACN" info)
r I7 "Caméra hors du port caméras" "conseil" "$e conseil(s)" $([ "$e" -ge 1 ]; echo $?)

# fausse caméra : page « / » libre, page /ISAPI protégée (admin / 12345 en HTTP Basic)
$OBJ python3 -c '
import base64, http.server
BON = "Basic " + base64.b64encode(b"admin:12345").decode()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/ISAPI/") and self.headers.get("Authorization") != BON:
            self.send_response(401); self.send_header("WWW-Authenticate", "Basic realm=\"cam\"")
        else:
            self.send_response(200)
        self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("'$IPOBJ'", 80), H).serve_forever()' </dev/null >/dev/null 2>&1 & PID_WEB=$!
sleep 1

# --- I8-I13 : zone objets
c=$($OBJ curl -s -m 5 -o /dev/null -w '%{http_code}' http://198.51.100.80/)
r I8 "Avant : appareil → Internet" "passe" "HTTP $c" $([ "$c" = 200 ]; echo $?)
o=$(python3 "$AG" --objets "$MACN" oui 2>&1 | tail -1)
r I9 "Mise en zone objets (même code que le bouton)" "ok" "$o" $([ "$o" = ok ]; echo $?)
c=$($OBJ curl -s -m 5 -o /dev/null -w '%{http_code}' http://198.51.100.80/)
r I10 "Zone objets : appareil → Internet" "bloqué" "HTTP $c" $([ "$c" != 200 ]; echo $?)
c=$($PC curl -s -m 5 -o /dev/null -w '%{http_code}' http://$IPOBJ/)
r I11 "Zone objets : PC → appareil (consultation)" "autorisé" "HTTP $c" $([ "$c" = 200 ]; echo $?)
p=$($OBJ ping -c2 -W1 10.99.0.10 >/dev/null 2>&1; echo $?)
r I12 "Zone objets : appareil → PC (nouvelle connexion)" "bloqué" "$([ $p = 0 ] && echo passe || echo bloqué)" $([ $p != 0 ]; echo $?)
a=$($OBJ dig +short +time=3 sain.ianpf.test @"$BOX_IP" 2>/dev/null | head -1)
r I13 "Zone objets : DNS vers la box" "répond" "${a:-rien}" $([ -n "$a" ]; echo $?)

# --- I14-I15 : mot de passe d'usine (opt-in), jamais écrit
res=$($BOX python3 "$AG" --verifier-mdp $IPOBJ "$MACN" 2>&1 | tail -1)
r I14 "Vérification du mot de passe d'usine" "trouvé (compte admin)" "$res, compte $(champ "$MACN" mdp.compte)" \
  $([ "$res" = trouve ] && [ "$(champ "$MACN" mdp.compte)" = admin ]; echo $?)
fuite=$(python3 - "$MACN" <<'EOF'
import json, sys
mac, n = sys.argv[1], 0
for l in open("/var/lib/ianpf/evenements.jsonl", encoding="utf-8", errors="replace"):
    try:
        e = json.loads(l)
    except ValueError:
        continue
    if e.get("params", {}).get("mac") == mac and "12345" in json.dumps([e.get("params"), e.get("texte")]):
        n += 1
a = json.load(open("/var/lib/ianpf/inventaire.json"))["appareils"].get(mac, {})
n += "12345" in json.dumps({k: v for k, v in a.items() if k not in ("premiere", "derniere")})
print(n)
EOF
)
r I15 "Mot de passe absent du journal et de l'inventaire" "0 trace" "$fuite trace(s)" $([ "$fuite" = 0 ]; echo $?)

python3 "$AG" --objets "$MACN" non >/dev/null 2>&1
c=$($OBJ curl -s -m 5 -o /dev/null -w '%{http_code}' http://198.51.100.80/)
r I16 "Retrait de la zone objets : appareil → Internet" "passe de nouveau" "HTTP $c" $([ "$c" = 200 ]; echo $?)

# --- I17-I19 : trames ARP / DHCP malformées et hostiles, puis une trame valide
$OBJ python3 - "$MACN" "$MACV" <<'EOF'
import os, random, socket, struct, sys
src, valide = (bytes.fromhex(m.replace(":", "")) for m in sys.argv[1:3])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("eth0", 0))
BC = b"\xff" * 6
def eth(t, p, de=src):
    return BC + de + struct.pack("!H", t) + p
def dhcp(chaddr, opts, ihl=5, total=None, ulen=None, de=src):
    b = bytes([1, 1, 6, 0]) + os.urandom(4) + b"\0" * 20 + chaddr + b"\0" * 202 + b"\x63\x82\x53\x63" + opts
    u = struct.pack("!HHHH", 68, 67, 8 + len(b) if ulen is None else ulen, 0) + b
    ip = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + len(u) if total is None else total, 0, 0, 64, 17, 0,
                     b"\0" * 4, b"\xff" * 4) + b"\0" * (ihl * 4 - 20)
    return eth(0x0800, ip + u, de)
arp = lambda op, sha, spa: struct.pack("!HHBBH", 1, 0x800, 6, 4, op) + sha + bytes(spa) + b"\0" * 6 + bytes([10, 99, 0, 1])
hostiles = [
    eth(0x0806, b""),                                                    # en-tête seul
    eth(0x0806, struct.pack("!HHBBH", 1, 0x800, 255, 4, 1) + os.urandom(20)),   # longueur d'adresse absurde
    eth(0x0806, arp(1, src, [10, 99, 0, 41])[:12]),                      # ARP tronquée
    eth(0x0806, arp(1, b"\x01\x00\x5e\x00\x00\x01", [10, 99, 0, 42]), de=b"\x01\x00\x5e\x00\x00\x01"),  # multidiffusion
    eth(0x0806, arp(7, src, [10, 99, 0, 43])),                           # opération inconnue
    dhcp(src, b"\x0c\xc8" + b"x" * 10 + b"\xff"),                        # option 12 qui déborde
    dhcp(src, b"\x0c\x19<script>alert(1)</script>\xff"),                 # nom hostile
    dhcp(src, b"\x0c\xff" + b"A" * 255 + b"\xff"),                       # nom trop long
    dhcp(src, b"\x0c\x07\x1b[31mXY\x3c\xff"),                            # caractères de contrôle
    dhcp(src, b"\x3c\x40" + bytes(range(64)) + b"\xff"),                 # classe binaire
    dhcp(src, b"\xff", ihl=15, total=40),                                # en-tête IP incohérent
    dhcp(src, b"\xff", total=65535),                                     # longueur IP mensongère
    dhcp(src, b"\xff", ulen=9000),                                       # longueur UDP mensongère
    dhcp(os.urandom(6), b"\x0c\x05pirat\xff"),                           # adresse client ≠ émetteur
]
for _ in range(2000):                                                    # bruit aléatoire qui passe le filtre noyau
    if random.random() < 0.5:
        hostiles.append(eth(0x0806, os.urandom(random.randint(0, 120))))
    else:
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, random.randint(0, 1500), 0, 0, 64, 17, 0, os.urandom(4), os.urandom(4))
        hostiles.append(eth(0x0800, ip + struct.pack("!HH", 68, 67) + os.urandom(random.randint(0, 600))))
import time
for i, t in enumerate(hostiles):
    try:
        s.send(t)
    except OSError:
        pass
    if i % 200 == 199:
        time.sleep(0.05)   # rafale découpée : on éprouve l'analyse des trames, pas la taille du tampon noyau
time.sleep(1)
# puis une demande DHCP parfaitement valide d'un autre appareil
s.send(dhcp(valide, b"\x35\x01\x01\x0c\x0cessai-valide\x3c\x0audhcp 1.36\xff", de=valide))
EOF
sleep 3
kill -0 "$PID" 2>/dev/null; vivant=$?
if [ -z "$PID_LANCE" ]; then [ "$(systemctl show -p MainPID --value ianpf-inventaire)" = "$PID" ] || vivant=1; fi
r I17 "~2000 trames ARP/DHCP malformées ou hostiles" "démon toujours en marche (même processus)" \
  "$([ $vivant = 0 ] && echo "en marche, PID $PID" || echo tombé)" $vivant
mauvais=$(python3 - <<'EOF'
import json, re
a = json.load(open("/var/lib/ianpf/inventaire.json"))["appareils"]
ok = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,62})?$")
print(sum(1 for v in a.values() if not ok.match(v.get("nom", "")) or len(v.get("classe", "")) > 64))
EOF
)
r I18 "Noms hostiles (balise, contrôle, 255 car.) refusés" "0 nom invalide" "$mauvais nom(s) invalide(s), nom de $MACN : « $(champ "$MACN" nom) »" \
  $([ "$mauvais" = 0 ] && [ -z "$(champ "$MACN" nom)" ]; echo $?)
attendre "$MACV" nom essai-valide 20
nv=$(champ "$MACV" nom)
r I19 "Trame DHCP valide après l'attaque (option 12 + 60)" "appareil inventorié « essai-valide »" "« ${nv:-absent} », classe « $(champ "$MACV" classe) »" \
  $([ "$nv" = essai-valide ]; echo $?)

# --- I20-I22 : avalanche de 200 fausses adresses sur un port dédié (rp-sat), puis un vrai nouvel appareil
T0SAT=$(date +%s)
ip link add rp-sat netns "$NETNS" type veth peer name eth1 netns rp-obj
ip -n "$NETNS" link set rp-sat master "$PONT"; ip -n "$NETNS" link set rp-sat up; ip -n rp-obj link set eth1 up
sleep 6   # le démon relit la liste des ports au plus toutes les 5 s
$OBJ python3 - <<'EOF'
import os, socket, struct
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("eth1", 0))
BC, ETH_ARP = bytes.fromhex("ffffffffffff"), bytes.fromhex("0806")
for i in range(200):
    m = bytes([0x02]) + os.urandom(5)
    arp = struct.pack("!HHBBH", 1, 0x800, 6, 4, 1) + m + bytes([10, 99, 0, 100 + i % 100]) + b"\0" * 6 + bytes([10, 99, 0, 1])
    s.send(BC + m + ETH_ARP + arp)
EOF
sleep 5
enr=$(python3 - "$T0SAT" <<'EOF'
import json, sys
a = json.load(open("/var/lib/ianpf/inventaire.json"))["appareils"]
t0 = float(sys.argv[1])   # seulement les adresses de CET essai (celles des essais précédents restent 1 h)
print(sum(1 for v in a.values() if v.get("port") == "rp-sat" and v.get("premiere", 0) >= t0))
EOF
)
# passage 10 : « 0 enregistrée » passait (≤ 64) alors que le démon ne voyait plus AUCUN port ajouté : au moins 1 exigé
r I20 "Avalanche de 200 fausses adresses ARP (port rp-sat)" "entre 1 et 64 enregistrées (port vu, plafond tenu)" "$enr enregistrée(s)" $([ "$enr" -ge 1 ] && [ "$enr" -le 64 ]; echo $?)
crit=$(python3 - <<'EOF'
import json
n = 0
for l in open("/var/lib/ianpf/evenements.jsonl", encoding="utf-8", errors="replace"):
    try:
        e = json.loads(l)
    except ValueError:
        continue
    n += e.get("type") == "inventaire-saturation" and e.get("gravite") == "critique" and e.get("params", {}).get("port") == "rp-sat"
print(n)
EOF
)
r I21 "Avalanche signalée" "événement critique" "$crit événement(s) critique(s)" $([ "$crit" -ge 1 ]; echo $?)
$OBJ python3 - "$MACR" <<'EOF'
import socket, struct, sys
m = bytes.fromhex(sys.argv[1].replace(":", ""))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("eth0", 0))
BC, ETH_ARP = bytes.fromhex("ffffffffffff"), bytes.fromhex("0806")
arp =struct.pack("!HHBBH", 1, 0x800, 6, 4, 1) + m + bytes([10, 99, 0, 46]) + b"\0" * 6 + bytes([10, 99, 0, 1])
s.send(BC + m + ETH_ARP + arp)
EOF
attendre "$MACR" ip 10.99.0.46 20
r I22 "Vrai nouvel appareil après l'avalanche" "vu" "IP $(champ "$MACR" ip), zone $(champ "$MACR" zone)" $([ "$(champ "$MACR" ip)" = 10.99.0.46 ]; echo $?)

echo >> "$OUT"
echo "**$OK réussis, $KO échoués** — $(date '+%Y-%m-%d %H:%M:%S')" >> "$OUT"
echo; echo "$OK réussis, $KO échoués. Tableau : $OUT"
[ "$KO" = 0 ]
