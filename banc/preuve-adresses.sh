#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves de la page « Adresses IP » sur le banc isolé (mode pont) :
#  - sonde : aucun autre serveur DHCP sur le banc ; DHCP de la box activé (dnsmasq, DHCP seul) ;
#  - un client neuf (espace de noms relié au commutateur des PC) obtient un bail DANS la plage,
#    avec la box Internet comme passerelle et la box comme DNS ;
#  - réservation respectée : même adresse matérielle = même adresse IP, deux fois de suite ;
#  - noms locaux : <nom>.lan résolu par Unbound (dig @box) ;
#  - serveur DHCP pirate lancé sur rp-pc2 : détecté et alerté AVEC le nom donné à rp-pc2 ;
#  - activation refusée par la sonde tant qu'un autre serveur répond ; ExecStartPre refuse aussi ;
#  - conflit d'adresse (deux adresses matérielles, même IP) : détecté et alerté ;
#  - export CSV, effacement, import, export : identiques ; formule de tableur refusée.
# Tout est remis en état à la fin (DHCP coupé, fichiers rendus, espaces de noms d'essai supprimés).
# Les appels passent par agent/ianpf_adresses.py (même code que le service d'actions, sans la socket).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
[ -n "${NETNS:-}" ] && ip netns list | grep -q "^$NETNS\b" || { echo "Banc non monté (ianpf-banc.sh up)."; exit 1; }
ip netns list | grep -q '^rp-sw1\b' || { echo "Commutateur des PC absent (ianpf-banc.sh switch)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-adresses.md}
AG=/opt/ianpf/agent/ianpf_adresses.py
BOX="ip netns exec $NETNS"; PC="ip netns exec rp-pc"
TMPD=$(mktemp -d /run/ianpf-preuve-adr.XXXXXX)
SAUV=$TMPD/sauvegarde
DHCPD=/var/lib/ianpf-dhcp
UNITE=/run/systemd/system/ianpf-dhcp.service
AA=/etc/apparmor.d/local/usr.sbin.unbound
MODELE_UB=/opt/ianpf/etc-modeles/unbound-ianpf.conf
INCLUDE='  include: "/etc/ianpf/unbound-noms-locaux*.conf"'
OK=0; KO=0; PID_VEILLE=""; PID_PIRATE=""; CREE_USER=""; CREE_DIR=""; CREE_UNITE=""; AA_TOUCHE=""; UB_TOUCHE=""
MAC1=02:a0:00:00:00:01; MAC2=02:a0:00:00:00:02; MAC3=02:a0:00:00:00:03
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }

# --- sauvegarde de tout ce que l'essai peut toucher
mkdir -p "$SAUV"
for f in /var/lib/ianpf/adresses.json /var/lib/ianpf/noms.json /var/lib/ianpf/adresses-detections.json \
         /etc/ianpf/dnsmasq-ianpf.conf /etc/ianpf/unbound-noms-locaux.conf $DHCPD/baux $DHCPD/hotes $DHCPD/actif; do
  [ -e "$f" ] && cp -a "$f" "$SAUV/$(tr / _ <<<"$f")"
done
DHCP_AVANT=$(systemctl is-active ianpf-dhcp 2>/dev/null)

nettoyer() {
  echo "Remise en état…"
  [ -n "$PID_PIRATE" ] && kill "$PID_PIRATE" 2>/dev/null
  [ -n "$PID_VEILLE" ] && kill "$PID_VEILLE" 2>/dev/null
  systemctl stop ianpf-dhcp 2>/dev/null
  for n in 1 2 3; do ip netns del rp-dc$n 2>/dev/null; ip -n rp-sw1 link del sw-dc$n 2>/dev/null; done
  for f in /var/lib/ianpf/adresses.json /var/lib/ianpf/noms.json /var/lib/ianpf/adresses-detections.json \
           /etc/ianpf/dnsmasq-ianpf.conf /etc/ianpf/unbound-noms-locaux.conf $DHCPD/baux $DHCPD/hotes $DHCPD/actif; do
    s="$SAUV/$(tr / _ <<<"$f")"
    if [ -e "$s" ]; then cp -a "$s" "$f"; else rm -f "$f"; fi
  done
  [ -n "$UB_TOUCHE" ] && cp -a "$SAUV/modele-unbound" "$MODELE_UB"
  [ -n "$AA_TOUCHE" ] && { if [ -e "$SAUV/aa" ]; then cp -a "$SAUV/aa" "$AA"; else rm -f "$AA"; fi; apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound 2>/dev/null; }
  [ -n "$CREE_UNITE" ] && { rm -f "$UNITE"; systemctl daemon-reload; }
  [ -n "$CREE_DIR" ] && rm -rf "$DHCPD"
  [ -n "$CREE_USER" ] && userdel ianpf-dhcp 2>/dev/null
  [ "$DHCP_AVANT" = active ] && systemctl start ianpf-dhcp 2>/dev/null
  systemctl try-restart ianpf-unbound
  garder_journaux "$TMPD"; rm -rf "$TMPD"
  echo "Résultat : $OK réussi(s), $KO échec(s) — $OUT"
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger nettoyer   # P19 : EXIT, INT, TERM ; descendants tués

# op OPÉRATION 'JSON' -> réponse JSON (ou {"refus": code})
op() { { python3 -I - "$1" "$2" <<'PY'
import json, sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_adresses as A
A.charger_textes()
try:
    print(json.dumps(A.action(sys.argv[1], json.loads(sys.argv[2])), ensure_ascii=False))
except A.Refus as e:
    print(json.dumps({"refus": e.code}))
PY
} | tail -n 1; }   # ianpf_commun.evenement écrit aussi « [gravité] … » sur stdout : la réponse JSON est la dernière ligne
jq_() { python3 -c 'import json,sys; v=json.loads(sys.argv[1])
for k in sys.argv[2].split("."):
    v = v.get(k, "") if isinstance(v, dict) else (v[int(k)] if isinstance(v, list) and k.isdigit() and int(k) < len(v) else "")
print(v if not isinstance(v, (list, dict)) else json.dumps(v, ensure_ascii=False))' "$1" "$2"; }
# evt CLÉ TEXTE -> nombre d'événements de clé CLÉ (depuis le début de l'essai) contenant TEXTE
DEBUT=$(date +%s)
evt() { python3 - "$1" "$2" "$DEBUT" <<'PY'
import json, sys
n = 0
for l in open("/var/lib/ianpf/evenements.jsonl", encoding="utf-8", errors="replace"):
    try:
        e = json.loads(l)
    except ValueError:
        continue
    if e.get("cle") == sys.argv[1] and sys.argv[2] in e.get("texte", "") and e.get("ts", 0) >= float(sys.argv[3]):
        n += 1
print(n)
PY
}

# client DHCP d'essai (DISCOVER -> OFFER -> REQUEST -> ACK), lancé dans l'espace de noms du client
cat > "$TMPD/client.py" <<'PY'
import json, os, socket, struct, sys, time
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_adresses as A
iface, attente = sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 8
mac = open(f"/sys/class/net/{iface}/address").read().strip()
ec = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); ec.bind((iface, 0)); ec.settimeout(0.3)
tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)); tx.bind((iface, 0x0800))
xid = int.from_bytes(os.urandom(4), "big")
def attendre(types, fin):
    while time.monotonic() < fin:
        try:
            t, adr = ec.recvfrom(4096)
        except socket.timeout:
            continue
        if adr[2] == 4:
            continue
        r = A.analyser_reponse(t)
        if r and r["xid"] == xid and r["type"] in types:
            return r
    return None
fin = time.monotonic() + attente
offre = None
while offre is None and time.monotonic() < fin:
    tx.send(A.trame_discover(mac, xid))
    offre = attendre(("offer",), min(fin, time.monotonic() + 2))
if not offre:
    print(json.dumps({"ip": "", "etape": "offer"})); sys.exit(1)
opts = b"\x32\x04" + socket.inet_aton(offre["yiaddr"]) + b"\x36\x04" + socket.inet_aton(offre["serveur"])
tx.send(A.trame_discover(mac, xid, 3, opts))
ack = attendre(("ack", "nak"), time.monotonic() + 4)
print(json.dumps({"ip": ack["yiaddr"] if ack and ack["type"] == "ack" else "", "serveur": offre["serveur"],
                  "routeur": (ack or offre).get("routeur", ""), "dns": (ack or offre).get("dns", ""),
                  "etape": ack["type"] if ack else "ack"}))
PY
client() { ip netns exec "rp-dc$1" python3 -I "$TMPD/client.py" eth0 "${2:-8}"; }
nouveau_client() {   # nouveau_client N MAC : espace de noms rp-dcN relié au commutateur des PC
  ip netns add "rp-dc$1"; ip -n "rp-dc$1" link set lo up
  ip link add "sw-dc$1" netns rp-sw1 type veth peer name eth0 netns "rp-dc$1"
  ip -n "rp-dc$1" link set eth0 address "$2"
  ip -n rp-sw1 link set "sw-dc$1" master br-sw1; ip -n rp-sw1 link set "sw-dc$1" up
  ip -n "rp-dc$1" link set eth0 up
}

# --- D0 : prérequis (dnsmasq, utilisateur, dossier, unité ; include Unbound + AppArmor de l'essai)
command -v dnsmasq >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends dnsmasq-base >/dev/null 2>&1
id ianpf-dhcp >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-dhcp; CREE_USER=1; }
[ -d $DHCPD ] || { install -d -o ianpf-dhcp -g ianpf-dhcp -m 0750 $DHCPD; CREE_DIR=1; }
if ! systemctl cat ianpf-dhcp >/dev/null 2>&1; then
  CREE_UNITE=1
  cat > "$UNITE" <<EOF
[Unit]
Description=IA-N Pare-feu - serveur DHCP de la box (unité d'essai du banc)
ConditionPathExists=$DHCPD/actif
[Service]
NetworkNamespacePath=/run/netns/$NETNS
ExecStartPre=/usr/bin/python3 -I -B $AG --avant-demarrage
ExecStartPre=/usr/sbin/dnsmasq --test --conf-file=/etc/ianpf/dnsmasq-ianpf.conf
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/ianpf/dnsmasq-ianpf.conf
ExecReload=/bin/kill -HUP \$MAINPID
RuntimeDirectory=ianpf-dhcp
EOF
  systemctl daemon-reload
fi
if ! grep -q 'unbound-noms-locaux' "$MODELE_UB" 2>/dev/null; then
  cp -a "$MODELE_UB" "$SAUV/modele-unbound"; UB_TOUCHE=1
  sed -i "/^rpz:/i $INCLUDE" "$MODELE_UB"
fi
if ! grep -q 'unbound-noms-locaux' "$AA" 2>/dev/null; then
  [ -e "$AA" ] && cp -a "$AA" "$SAUV/aa"; AA_TOUCHE=1
  echo '  /etc/ianpf/unbound-noms-locaux.conf r,' >> "$AA"; apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound 2>/dev/null
fi
v=$(command -v dnsmasq >/dev/null && dnsmasq --version | head -1 | cut -c1-40)
r D0 "Prérequis : dnsmasq, utilisateur ianpf-dhcp, unité" "présents" "${v:-dnsmasq absent}" $([ -n "$v" ] && id ianpf-dhcp >/dev/null 2>&1; echo $?)

# --- veille (détections) : celle de systemd si elle tourne, sinon lancée pour l'essai
if systemctl is-active -q ianpf-adresses 2>/dev/null; then
  systemctl restart ianpf-adresses
else
  $BOX python3 -I "$AG" --veille > /var/log/ianpf/adresses-preuve.log 2>&1 </dev/null & PID_VEILLE=$!
fi
sleep 3

# --- D1-D2 : sonde puis activation
s=$(op sonder '{}')
r D1 "Sonde DHCPDISCOVER (banc sans autre serveur)" "aucun serveur" "$(jq_ "$s" serveurs)" $([ "$(jq_ "$s" serveurs)" = "[]" ]; echo $?)
op dhcp_regler '{"debut":"10.99.0.100","fin":"10.99.0.199","bail_h":1}' >/dev/null
a=$(op dhcp_activer '{"attendre":false,"reprendre":false}')
sleep 1
st=$(systemctl is-active ianpf-dhcp)
r D2 "Activation du DHCP de la box (dnsmasq, port=0)" "actif" "état $(jq_ "$a" etat), service $st" $([ "$(jq_ "$a" etat)" = oui ] && [ "$st" = active ]; echo $?)
p=$($BOX ss -lntup 2>/dev/null | grep dnsmasq | grep -c ':53 ')
r D2b "dnsmasq ne sert AUCUN DNS" "rien sur le port 53" "$p écoute(s)" $([ "$p" = 0 ]; echo $?)

# --- D3 : un client neuf obtient un bail dans la plage
nouveau_client 1 $MAC1; sleep 1
c=$(client 1); ip1=$(jq_ "$c" ip)
dedans=$(python3 -c 'import ipaddress,sys; a=sys.argv[1]; print(1 if a and ipaddress.ip_address("10.99.0.100")<=ipaddress.ip_address(a)<=ipaddress.ip_address("10.99.0.199") else 0)' "$ip1")
r D3 "Client neuf → bail DHCP" "adresse dans 10.99.0.100-199" "${ip1:-aucune} ($(jq_ "$c" etape))" $([ "$dedans" = 1 ]; echo $?)
r D3b "Options du bail" "passerelle $PASSERELLE, DNS $BOX_IP" "passerelle $(jq_ "$c" routeur), DNS $(jq_ "$c" dns)" $([ "$(jq_ "$c" routeur)" = "$PASSERELLE" ] && [ "$(jq_ "$c" dns)" = "$BOX_IP" ]; echo $?)

# --- D4 : réservation (même adresse matérielle = même IP)
x=$(op reserver "{\"mac\":\"$MAC2\",\"ip\":\"10.99.0.60\",\"nom\":\"Poste Essai\"}")
nouveau_client 2 $MAC2; sleep 1
c1=$(client 2); c2=$(client 2)
r D4 "Réservation 10.99.0.60 pour $MAC2, deux demandes" "10.99.0.60 les deux fois" "$(jq_ "$c1" ip) puis $(jq_ "$c2" ip)" $([ "$(jq_ "$c1" ip)" = 10.99.0.60 ] && [ "$(jq_ "$c2" ip)" = 10.99.0.60 ]; echo $?)

# --- D5-D6 : noms locaux résolus par Unbound
sleep 3
a=$($PC dig +short +time=3 poste-essai.lan @"$BOX_IP")
r D5 "dig poste-essai.lan @box" "10.99.0.60" "${a:-rien}" $([ "$a" = 10.99.0.60 ]; echo $?)
op renommer "{\"mac\":\"$MAC1\",\"nom\":\"Imprimante Banc\"}" >/dev/null; sleep 3
a=$($PC dig +short +time=3 imprimante-banc.lan @"$BOX_IP")
r D6 "Machine nommée (bail) → imprimante-banc.lan" "$ip1" "${a:-rien}" $([ -n "$ip1" ] && [ "$a" = "$ip1" ]; echo $?)
a=$($PC dig +short +time=3 -x 10.99.0.60 @"$BOX_IP")
r D6b "Résolution inverse de 10.99.0.60" "poste-essai.lan." "${a:-rien}" $([ "$a" = poste-essai.lan. ]; echo $?)

# --- D7 : serveur DHCP pirate sur rp-pc2 (nommé « PC2 Banc ») : détecté et alerté avec son nom
MACP=$(ip -n rp-pc2 -o link show eth0 | grep -o 'link/ether [0-9a-f:]*' | cut -d' ' -f2)
op renommer "{\"mac\":\"$MACP\",\"nom\":\"PC2 Banc\"}" >/dev/null
ip netns exec rp-pc2 dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --interface=eth0 --bind-interfaces \
  --dhcp-range=10.99.0.150,10.99.0.160,5m --dhcp-leasefile="$TMPD/pirate.baux" --pid-file="$TMPD/pirate.pid" \
  --user=root --dhcp-authoritative >/dev/null 2>&1 </dev/null & PID_PIRATE=$!
sleep 2
nouveau_client 3 $MAC3; sleep 1
client 3 6 >/dev/null
for _i in $(seq 1 20); do [ "$(evt adr.msg.dhcp_pirate 'PC2 Banc')" -ge 1 ] && break; sleep 0.5; done
n=$(evt adr.msg.dhcp_pirate 'PC2 Banc')
r D7 "DHCP pirate lancé sur rp-pc2 (« PC2 Banc »)" "alerte critique avec le nom" "$n alerte(s)" $([ "$n" -ge 1 ]; echo $?)
pi=$(python3 -c 'import json,sys; print(1 if sys.argv[1] in json.load(open("/var/lib/ianpf/adresses-detections.json")).get("pirates",{}) else 0)' "$MACP")
r D7b "Pirate listé dans les détections (page)" "présent" "$([ $pi = 1 ] && echo présent || echo absent)" $([ "$pi" = 1 ]; echo $?)

# --- D8 : activation refusée tant qu'un autre serveur répond
op dhcp_desactiver '{}' >/dev/null; sleep 1
a=$(op dhcp_activer '{"attendre":true,"reprendre":false}')
st=$(systemctl is-active ianpf-dhcp)
r D8 "Activation avec un pirate interne qui répond" "refus (jamais armé), service arrêté" "état $(jq_ "$a" etat), service $st" $([ "$(jq_ "$a" etat)" = refuse ] && [ "$st" != active ]; echo $?)
python3 - <<'PY'
import json; p = "/var/lib/ianpf/adresses.json"; c = json.load(open(p)); c["dhcp"]["etat"] = "oui"; json.dump(c, open(p, "w"))
PY
$BOX python3 -I -B "$AG" --appliquer >/dev/null 2>&1
systemctl start ianpf-dhcp 2>/dev/null; st=$(systemctl is-active ianpf-dhcp)
r D8b "Démarrage forcé (systemctl start) avec le pirate" "refusé par ExecStartPre" "service $st" $([ "$st" != active ]; echo $?)
kill "$PID_PIRATE" 2>/dev/null; wait "$PID_PIRATE" 2>/dev/null; PID_PIRATE=""
op dhcp_desactiver '{}' >/dev/null

# --- D9 : conflit d'adresse (deux adresses matérielles, même IP)
for n in 1 2; do ip -n rp-dc$n addr replace 10.99.0.77/24 dev eth0; done
for n in 1 2; do ip netns exec rp-dc$n ping -c1 -W1 "$BOX_IP" >/dev/null 2>&1; done
for _i in $(seq 1 20); do [ "$(evt adr.msg.conflit 10.99.0.77)" -ge 1 ] && break; sleep 0.5; done
n=$(evt adr.msg.conflit 10.99.0.77)
t=$(python3 -c 'import json; e=[json.loads(l) for l in open("/var/lib/ianpf/evenements.jsonl")]; print([x["texte"] for x in e if x.get("cle")=="adr.msg.conflit"][-1][:110])' 2>/dev/null | tr '|' '/')
r D9 "Deux machines prennent 10.99.0.77" "alerte « conflit » avec les noms" "$n alerte(s) : ${t:-?}" $([ "$n" -ge 1 ] && grep -q 'Imprimante Banc' <<<"$t"; echo $?)

# --- D10 : export CSV, effacement, import, export : identiques
op exporter '{}' | python3 -c 'import json,sys; open(sys.argv[1],"w",encoding="utf-8").write(json.load(sys.stdin)["csv"])' "$TMPD/e1.csv"
op supprimer "{\"mac\":\"$MAC2\"}" >/dev/null
for m in $MAC1 $MAC2 $MACP; do op renommer "{\"mac\":\"$m\",\"nom\":\"\"}" >/dev/null; done
i=$(python3 -c 'import json,sys; print(json.dumps({"csv": open(sys.argv[1], encoding="utf-8").read(), "remplacer": False}))' "$TMPD/e1.csv")
i=$(op importer "$i")
op exporter '{}' | python3 -c 'import json,sys; open(sys.argv[1],"w",encoding="utf-8").write(json.load(sys.stdin)["csv"])' "$TMPD/e2.csv"
cmp -s "$TMPD/e1.csv" "$TMPD/e2.csv"; d=$?
r D10 "Export → effacement → import → export" "fichiers identiques" "import $(jq_ "$i" applique), $(wc -l < "$TMPD/e1.csv") ligne(s), $([ $d = 0 ] && echo identiques || echo différents)" $d
f=$(python3 -c 'import json; print(json.dumps({"csv": "adresse_materielle;adresse_ip;nom\n02:a0:00:00:00:09;10.99.0.61;=HYPERLINK(\"http://x\")\n"}))')
f=$(op importer "$f")
r D11 "Import d'une formule de tableur (=HYPERLINK)" "refusé, rien appliqué" "appliqué : $(jq_ "$f" applique), erreur : $(jq_ "$f" erreurs.0.code)" $([ "$(jq_ "$f" applique)" = False ]; echo $?)
r D11b "Aucune cellule exportée ne commence par =+-@" "aucune" "$(grep -c '^[=+@-]\|;[=+@-]' "$TMPD/e1.csv")" $([ "$(grep -c '^[=+@-]\|;[=+@-]' "$TMPD/e1.csv")" = 0 ]; echo $?)
# passage 8 (09/12) : code de sortie = échecs comptés (une série ne finit JAMAIS à 0 avec un essai en échec)
[ "${KO:-1}" = 0 ]
