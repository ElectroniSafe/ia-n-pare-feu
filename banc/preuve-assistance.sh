#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves de l'assistance à distance ElectroniSafe, sur le banc isolé UNIQUEMENT.
#   sudo banc/preuve-assistance.sh [fichier-resultat.md]
# Monte un NOUVEL espace réseau « rp-es » (serveur d'assistance d'ElectroniSafe simulé, 198.51.100.95),
# joignable depuis le pare-feu par l'« Internet » simulé rp-net ; y lance le bastion de référence
# (assistance/bastion/bastion.py : écoute clients 198.51.100.95:8443, écoute techniciens 127.0.0.1:9443 DANS rp-es).
# Le faux portail (banc/faux-portail.py, rp-net 198.51.100.90:8090) signe les tickets « service payant ».
# Côté pare-feu : les opérations root sont lancées à la main (IANPF_ASSISTANCE_SANS_UNITES, déterministe) ;
# le démon réseau tourne VRAIMENT sous l'utilisateur sans droits ianpf-assistance, dans rp-box, avec les
# mêmes restrictions d'adresses que l'unité (IPAddressDeny=any + IPAddressAllow=<bastion>).
# Prouve : autorisation → session ; paquet sans donnée personnelle ; liste fermée exécutée et journalisée ;
# hors liste refusé ; accord du client ; expiration (horloge simulée, des deux côtés) ; révocation immédiate ;
# faux client malveillant (file d'un autre client, interface technicien, paquet géant, HTML piégé, tickets
# forgés / rejoués, certificat expiré ou révoqué) ; aucun port ouvert ; journaux chaînés ; purge à 30 jours.
# Remise en état complète à la fin (trap).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
for n in rp-box rp-net; do ip netns list | grep -qw "$n" || { echo "Refusé : espace réseau $n absent (banc non monté)."; exit 1; }; done
ip netns list | grep -qw rp-es && { echo "Refusé : rp-es existe déjà (essai précédent interrompu ? ip netns del rp-es)."; exit 1; }
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
AG=$SRC/agent/ianpf_assistance.py
BA=$SRC/assistance/bastion/bastion.py
TE=$SRC/assistance/bastion/technicien.py
FC=$SRC/banc/faux-client-assistance.py
FP=$SRC/banc/faux-portail.py
PO=$SRC/agent/ianpf_portail.py
for f in "$AG" "$BA" "$TE" "$FC" "$FP" "$PO"; do [ -f "$f" ] || { echo "introuvable : $f"; exit 1; }; done
python3 -c "import cryptography" 2>/dev/null || { echo "python3-cryptography absent."; exit 1; }
[ ! -e /etc/ianpf/portail.json ] || { echo "Refusé : le pare-feu est relié à un portail (délier d'abord)."; exit 1; }
[ ! -e /var/lib/ianpf/assistance/session.json ] || { echo "Refusé : une session d'assistance existe déjà."; exit 1; }
# un « client simulé » orphelin d'une autre preuve (root, boucle sur les demandes en attente) déciderait À LA PLACE de
# cet essai : c'est ce qui donnait le faux « ACCEPTÉ » de C6 (08/12/2026). On refuse de démarrer s'il en reste un.
ORPH=$(pgrep -f 'client-simule-assistance|/reponses (oui|non)$' | tr -s '[:space:]' ' ')
[ -z "$ORPH" ] || { echo "Refusé : client simulé d'un essai précédent encore actif (PID $ORPH) : l'arrêter d'abord (kill <PID>)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-assistance.md}
URL=http://198.51.100.90:8090; LICENCE=ESSAI-BANC-2026-0001; ES=198.51.100.95
D=$(mktemp -d /var/lib/ianpf/faux-portail-assist.XXXXXX); B=$(mktemp -d /var/lib/ianpf-preuve-bastion.XXXXXX); T=$(mktemp -d)
chmod 700 "$D" "$B" "$T"
AGC=/run/ianpf-preuve-assistance; RELAIS=/run/ianpf-assistance/preuve-relais.sock
DOS=/var/lib/ianpf/assistance; JBOX=$DOS/journal.jsonl
MDP_TECH=$(openssl rand -hex 16); FPID=""; BPID=""; RPID=""; USER_CREE=0; AJOUT_90=0
CONF=/etc/ianpf/ianpf.conf; AC=/etc/ianpf/assistance/ac-serveur.crt
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-220) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
asr() { env IANPF_ASSISTANCE_SANS_UNITES=1 IANPF_ASSISTANCE_RELAIS=$RELAIS python3 -I "$AG" "$@"; }
asn() { ip netns exec rp-box env IANPF_ASSISTANCE_SANS_UNITES=1 IANPF_ASSISTANCE_RELAIS=$RELAIS python3 -I "$AG" "$@"; }
box() { ip netns exec rp-box env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$PO" "$@"; }
TECH() { ip netns exec rp-es env IANPF_TECH_MDP="$MDP_TECH" python3 -I "$TE" --url https://127.0.0.1:9443 --ac "$B/ac-serveur.crt" --jeton-fichier "$T/jeton" "$@"; }
FAUX() { ip netns exec rp-box python3 -I "$FC" "$@"; }
jq1() { python3 -c "import json,sys;d=json.load(sys.stdin);print($1)" 2>/dev/null; }
statut_box() { python3 -c "import json,sys;print(next((x.get('statut','') for x in json.load(open('$DOS/demandes.json'))['liste'] if x['id']==sys.argv[1]),''))" "$1" 2>/dev/null; }
attendre_box() { for _ in $(seq 1 60); do [[ "$(statut_box "$1")" =~ ^($2)$ ]] && return 0; sleep 1; done; return 1; }
resultat_es() { TECH resultats "$1" --brut 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);print(next((x['statut'] for x in reversed(d['resultats']) if x['id']==sys.argv[1]),''))" "$2" 2>/dev/null; }
attendre_es() { for _ in $(seq 1 60); do [[ "$(resultat_es "$1" "$2")" =~ ^($3)$ ]] && return 0; sleep 1; done; return 1; }
demon_lancer() {   # le VRAI démon, utilisateur sans droits, mêmes restrictions d'adresses que l'unité livrée
  local ip; ip=$(sed -n 's/^IPAddressAllow=//p' "$DOS/dropin-essai.conf")
  systemd-run --quiet --collect --unit=ianpf-assistance-preuve -p User=ianpf-assistance -p Group=ianpf-assistance \
    -p NetworkNamespacePath=/run/netns/rp-box -p IPAddressDeny=any -p "IPAddressAllow=$ip" -p NoNewPrivileges=yes \
    --setenv=IANPF_ASSISTANCE_RELAIS=$RELAIS /usr/bin/python3 -I -B "$AGC/ianpf_assistance.py" demon
}
demon_actif() { systemctl is-active -q ianpf-assistance-preuve; }
conf_avant() { grep -E "^$1=" "$CONF" | head -1; }
A_URL=$(conf_avant ASSISTANCE_URL); A_AC=$(conf_avant ASSISTANCE_AC)

fin() {
  systemctl stop ianpf-assistance-preuve 2>/dev/null
  [ -n "$RPID" ] && kill "$RPID" 2>/dev/null; [ -n "$BPID" ] && kill "$BPID" 2>/dev/null; [ -n "$FPID" ] && kill "$FPID" 2>/dev/null
  wait 2>/dev/null
  [ -e /etc/ianpf/portail.json ] && box delier >/dev/null 2>&1
  rm -rf -- "$DOS/client"/* "$DOS"/session.json "$DOS"/demandes.json "$DOS"/apercu.json "$DOS"/cle-pseudo* "$DOS"/horloge-banc "$DOS"/dropin-essai.conf
  # journal, rapports et envois de l'essai : gardés à côté du résultat, puis retirés du pare-feu
  mkdir -p "${OUT%.md}.traces" && cp -a "$JBOX" "$DOS"/rapports "$DOS"/envoyes.jsonl "$B/journal.jsonl" "${OUT%.md}.traces/" 2>/dev/null
  rm -rf -- "$DOS"/rapports "$DOS"/envoyes.jsonl "$JBOX"
  sed -i '/^ASSISTANCE_URL=/d;/^ASSISTANCE_AC=/d' "$CONF"; [ -n "$A_URL" ] && echo "$A_URL" >> "$CONF"; [ -n "$A_AC" ] && echo "$A_AC" >> "$CONF"
  [ -f "$T/ac.avant" ] && cp -a "$T/ac.avant" "$AC" || rm -f "$AC"
  [ -f "$T/noms.avant" ] && cp -a "$T/noms.avant" /var/lib/ianpf/noms.json
  [ -f "$T/noms.absent" ] && rm -f /var/lib/ianpf/noms.json
  ip netns del rp-es 2>/dev/null
  ip -n rp-net route del $ES/32 2>/dev/null
  [ -n "${FWD0:-}" ] && ip netns exec rp-net sysctl -qw net.ipv4.ip_forward=$FWD0
  [ -n "${PA0:-}" ] && ip netns exec rp-net sysctl -qw net.ipv4.conf.net0.proxy_arp=$PA0
  [ $AJOUT_90 = 1 ] && ip -n rp-net addr del 198.51.100.90/24 dev net0 2>/dev/null
  [ $USER_CREE = 1 ] && userdel ianpf-assistance 2>/dev/null
  garder_journaux "$T" "$D" "$B"; rm -rf -- "$AGC" "$RELAIS" "$T" "$D" "$B" /tmp/ianpf-assistance-pirate
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués

# ---------------------------------------------------------------- préparation
S0=$(/opt/ianpf/bin/ianpf-maj sante 2>&1); c=$?
r P0 "Pare-feu sain avant l'essai" "sain" "$S0" $c
id ianpf-assistance >/dev/null 2>&1 || { useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-assistance; USER_CREE=1; }
install -d -m 750 -o root -g ianpf-assistance "$DOS" "$DOS/client"; chmod o+x /var/lib/ianpf
mkdir -p "$AGC"; cp "$SRC"/agent/*.py "$AGC"/; chmod 755 "$AGC"; chmod 644 "$AGC"/*.py
[ -f "$AC" ] && cp -a "$AC" "$T/ac.avant"
[ -f /var/lib/ianpf/noms.json ] && cp -a /var/lib/ianpf/noms.json "$T/noms.avant" || touch "$T/noms.absent"
# « Internet » : le serveur d'ElectroniSafe simulé dans rp-es
ip netns add rp-es
ip link add es-lien netns rp-net type veth peer name es0 netns rp-es
ip -n rp-net addr add 192.0.2.1/30 dev es-lien; ip -n rp-net link set es-lien up
ip -n rp-es link set lo up; ip -n rp-es addr add 192.0.2.2/30 dev es0; ip -n rp-es link set es0 up
ip -n rp-es addr add $ES/32 dev lo; ip -n rp-es route add default via 192.0.2.1
ip -n rp-net route add $ES/32 via 192.0.2.2
FWD0=$(ip netns exec rp-net sysctl -n net.ipv4.ip_forward); PA0=$(ip netns exec rp-net sysctl -n net.ipv4.conf.net0.proxy_arp)
ip netns exec rp-net sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.net0.proxy_arp=1
# faux portail + clé de signature des tickets ; bastion de référence
ip -n rp-net -br addr show dev net0 | grep -q '198\.51\.100\.90/' || { ip -n rp-net addr add 198.51.100.90/24 dev net0; AJOUT_90=1; }
python3 -I - "$D" <<'PY'
import os, sys
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization as s
k = ed25519.Ed25519PrivateKey.generate(); d = sys.argv[1]
open(os.path.join(d, "assistance-portail.key"), "wb").write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
open(os.path.join(d, "assistance-portail-pub.pem"), "wb").write(k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
PY
ip netns exec rp-net python3 -I "$FP" --ecoute 198.51.100.90 --port 8090 --dossier "$D" >/dev/null 2>&1 </dev/null & FPID=$!
python3 -I "$BA" init --dossier "$B" --nom $ES --portail-pub "$D/assistance-portail-pub.pem" >/dev/null
SECRET=$(IANPF_TECH_MDP_NOUVEAU=$MDP_TECH python3 -I "$BA" technicien-ajouter --dossier "$B" --id t-01 | sed -n 's/^SECRET=//p')
echo 0 > "$B/horloge"
ip netns exec rp-es python3 -I "$BA" serveur --dossier "$B" --ecoute $ES --port 8443 --admin-ecoute 127.0.0.1 --admin-port 9443 \
  --horloge-fichier "$B/horloge" --essai-sans-integrite >/dev/null 2>&1 </dev/null & BPID=$!   # le pare-feu du banc vient d'install.sh (pas de manifeste signé)
env IANPF_ASSISTANCE_RELAIS=$RELAIS python3 -I "$AG" relais-banc >/dev/null 2>&1 </dev/null & RPID=$!
for _ in $(seq 1 30); do ip netns exec rp-box bash -c "echo > /dev/tcp/$ES/8443" 2>/dev/null && [ -S "$RELAIS" ] && break; sleep 0.5; done
install -d -m 755 /etc/ianpf/assistance; install -m 644 "$B/ac-serveur.crt" "$AC"
sed -i '/^ASSISTANCE_URL=/d;/^ASSISTANCE_AC=/d' "$CONF"; echo "ASSISTANCE_URL=\"https://$ES:8443\"" >> "$CONF"
printf '%s\n' "$LICENCE" "$URL" | box relier >/dev/null 2>&1
CODE_T=$(python3 -c "import base64,hmac,hashlib,struct,time;k=base64.b32decode('$SECRET');h=hmac.new(k,struct.pack('>Q',int(time.time()//30)),hashlib.sha1).digest();o=h[-1]&15;print('%06d'%((struct.unpack('>I',h[o:o+4])[0]&0x7fffffff)%1000000))")
IANPF_TECH_CODE=$CODE_T TECH connexion --id t-01 >/dev/null 2>&1; c=$?
r P1 "Banc : bastion dans rp-es joignable par rp-net, faux portail relié, technicien connecté (2FA)" "prêt" "technicien rc=$c" $c

# ---------------------------------------------------------------- A. aucun accès sans le client
pre=$(ls -A "$DOS/client" 2>/dev/null | tr '\n' ' '); fic=$(ls -A /etc/ianpf/assistance | tr '\n' ' ')
cles=$(grep -rlE -- '-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----' /etc/ianpf/assistance "$DOS" 2>/dev/null | tr '\n' ' ')
r A1 "Avant toute autorisation : aucune clé, aucun compte ES" "client/ vide ; /etc/ianpf/assistance = AC publique seule ; aucune clé privée" \
  "client=[$pre] etc=[$fic] clés=[$cles]" $([ -z "$pre" ] && [ "$fic" = "ac-serveur.crt " ] && [ -z "$cles" ]; echo $?)
timeout 20 runuser -u ianpf-assistance -- env IANPF_ASSISTANCE_RELAIS=$RELAIS python3 -I -B "$AGC/ianpf_assistance.py" demon; c=$?
r A2 "Démon lancé sans autorisation" "s'arrête seul (0), aucune connexion" "rc=$c" $([ $c = 0 ]; echo $?)
SS0=$(ip netns exec rp-box ss -Hltnu | awk '{print $1,$5}' | sort); NFT0=$(ip netns exec rp-box nft -s list chain inet ianpf box 2>/dev/null | sha256sum)

# ---------------------------------------------------------------- B. autorisation, paquet minimisé
NOM=PC-COMPTA-07
python3 - <<PY
import json; p="/var/lib/ianpf/noms.json"
try: n=json.load(open(p))
except Exception: n={}
n["02:00:5e:10:20:30"]="$NOM"; json.dump(n,open(p,"w"))
PY
JETON=$(python3 -c "import json;print(json.load(open('/etc/ianpf/portail.json'))['jeton'])")
HOTE=$(hostname)
systemd-run --quiet --wait --collect --unit=ianpf-maj-operation /bin/echo \
  "connexion de 10.99.0.10 vers 10.99.0.30:445 par $NOM (02:00:5e:10:20:30) fe80::1234:5678:9abc user=jdupont password=Sup3rS3cret! fichier '/srv/partage/compta/facture client.docx' mail jean.dupont@exemple-interne.test hote $HOTE jeton $JETON licence $LICENCE" >/dev/null 2>&1
SORTIE=$(asr autoriser --niveau 2 --duree 3600 --accord chaque 2>&1); c=$?
S1=$(python3 -c "import json;print(json.load(open('$DOS/session.json'))['id'])" 2>/dev/null)
r B1 "Autorisation du client (niveau 2, 1 h, accord à chaque fois)" "session créée, paquet montré AVANT" "rc=$c session=$S1 paquet_montré=$(grep -c '\"paquet_initial\"' <<<"$SORTIE")" \
  $([ $c = 0 ] && [ -n "$S1" ] && grep -q '"paquet_initial"' <<<"$SORTIE"; echo $?)
asn inscrire >/dev/null 2>&1; c=$?
FIN_CERT=$(openssl x509 -in "$DOS/client/cert.pem" -noout -enddate 2>/dev/null | cut -d= -f2)
r B2 "Inscription : ticket du portail (service payant) + certificat court" "session active, certificat jusqu'à +1 h" "rc=$c fin du certificat=$FIN_CERT tickets=$(wc -l < "$D/tickets.jsonl" 2>/dev/null)" \
  $([ $c = 0 ] && [ "$(python3 -c "import json;print(json.load(open('$DOS/session.json'))['etat'])")" = active ] && [ -n "$FIN_CERT" ]; echo $?)
cp -a "$DOS/client" "$T/s1-client"
demon_lancer; sleep 1
attendre_es "$S1" initial fait; c=$?
r B3 "Le démon (utilisateur sans droits) envoie le paquet initial" "reçu par le bastion" "rc=$c démon=$(systemctl is-active ianpf-assistance-preuve)" $c
TECH resultats "$S1" --brut > "$T/res1.json" 2>/dev/null
scan() {   # recherche AUTOMATIQUE dans ce que le bastion a reçu
  python3 - "$1" "$NOM" "$HOTE" "$JETON" "$LICENCE" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1])); s = json.dumps([x["donnees"] for x in d["resultats"]], ensure_ascii=False)
pb = [n for n, rx in [("ipv4", r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])"), ("mac", r"(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b"),
      ("ipv6", r"(?i)fe80::"), ("courriel", r"@exemple"), ("chemin", r"/srv/|/etc/|/var/|/home/"), ("fichier", r"(?i)\.docx|facture"),
      ("secret", r"Sup3rS3cret|jdupont"), ("cle", r"PRIVATE KEY")] if re.search(rx, s)]
pb += [f"interdit:{x[:6]}…" for x in sys.argv[2:] if x and x.lower() in s.lower()]
print("aucun" if not pb else ",".join(pb), len(s))
PY
}
SC=$(scan "$T/res1.json")
r B4 "Paquet reçu par le bastion : recherche d'IP internes, MAC, IPv6, courriel, chemins, fichiers, secrets, nom de machine, nom d'hôte, jeton, licence" \
  "aucun" "$SC" $([ "${SC%% *}" = aucun ]; echo $?)
AP=$(python3 -c "import json;d=json.load(open('$T/res1.json'));import hashlib;x=[r for r in d['resultats'] if r['id']=='initial'][0];print(x['sha256'])")
EMP=$(grep -o '"paquet_initial": "[0-9a-f]*"' "$JBOX" | head -1 | grep -o '[0-9a-f]\{64\}')
r B5 "Le paquet envoyé est EXACTEMENT celui montré au client (empreinte notée au journal à l'autorisation)" "même empreinte SHA-256" "bastion=${AP:0:16}… journal=${EMP:0:16}…" $([ -n "$AP" ] && [ "$AP" = "$EMP" ]; echo $?)

# ---------------------------------------------------------------- C. liste fermée
DI=$(TECH demander "$S1" diagnostic | jq1 'd["id"]')
attendre_box "$DI" attente_accord; c=$?
r C1 "Diagnostic demandé (accord « à chaque fois »)" "attend le clic du client" "rc=$c statut=$(statut_box "$DI")" $c
asr accorder "$DI" >/dev/null 2>&1; attendre_es "$S1" "$DI" fait; c=$?
TECH resultats "$S1" --brut > "$T/res2.json" 2>/dev/null; SC=$(scan "$T/res2.json")
r C2 "Accord du client → diagnostic envoyé, contrôlé" "fait ; aucun élément interdit" "rc=$c contrôle=$SC" $([ $c = 0 ] && [ "${SC%% *}" = aucun ]; echo $?)
AT=$(TECH demander "$S1" autotests | jq1 'd["id"]'); attendre_es "$S1" "$AT" fait; c1=$?
# audit IA-12 : en mode « chaque », le redémarrage attend le clic du client (comme le diagnostic)
RS=$(TECH demander "$S1" redemarrer_service service=ianpf-agent | jq1 'd["id"]'); attendre_box "$RS" attente_accord
asr accorder "$RS" >/dev/null 2>&1; attendre_es "$S1" "$RS" fait; c2=$?
nj=$(grep -c '"quoi": "demande"' "$JBOX")
r C3 "Actions de la liste exécutées : auto-tests, redémarrage d'ianpf-agent" "faites et journalisées" "autotests rc=$c1 redémarrage rc=$c2 entrées « demande »=$nj agent=$(systemctl is-active ianpf-agent)" \
  $([ $c1 = 0 ] && [ $c2 = 0 ] && [ "$nj" -ge 3 ]; echo $?)
H1=$(TECH demander "$S1" executer cmd="touch /tmp/ianpf-assistance-pirate" 2>&1)
H2=$(TECH demander "$S1" redemarrer_service service="ianpf-agent; reboot" 2>&1)
r C4 "Technicien : commande libre et paramètre piégé" "refusés par le bastion" "$(jq1 'd.get("erreur")' <<<"$H1") / $(jq1 'd.get("erreur")' <<<"$H2")" \
  $(grep -q hors_liste <<<"$H1" && grep -q parametre <<<"$H2"; echo $?)
python3 - "$AG" <<'PY'   # bastion COMPROMIS simulé : la demande arrive quand même au pare-feu
import os, sys; os.environ["IANPF_ASSISTANCE_SANS_UNITES"] = "1"
sys.path.insert(0, os.path.dirname(sys.argv[1])); import ianpf_assistance as A
A.traiter_demandes([{"id": "d-zzzzzzzzzzzzzzzz", "action": "executer", "p": {"cmd": "touch /tmp/ianpf-assistance-pirate"}, "technicien": "t-01"},
                    {"id": "d-yyyyyyyyyyyyyyyy", "action": "redemarrer_service", "p": {"service": "ssh"}, "technicien": "t-01"}])
PY
r C5 "Bastion compromis : commande hors liste et service hors liste arrivent au pare-feu" "refusées par le pare-feu, rien exécuté" \
  "$(statut_box d-zzzzzzzzzzzzzzzz)/$(statut_box d-yyyyyyyyyyyyyyyy) pirate=$([ -e /tmp/ianpf-assistance-pirate ] && echo CRÉÉ || echo absent)" \
  $([ "$(statut_box d-zzzzzzzzzzzzzzzz)" = refusee ] && [ "$(statut_box d-yyyyyyyyyyyyyyyy)" = refusee ] && [ ! -e /tmp/ianpf-assistance-pirate ]; echo $?)
V0=$(/opt/ianpf/bin/ianpf-maj etat 2>/dev/null | head -2)
RV=$(TECH demander "$S1" retour_version | jq1 'd["id"]'); attendre_box "$RV" attente_accord
asr refuser "$RV" >/dev/null 2>&1; attendre_es "$S1" "$RV" refusee_client; c=$?
dj=$(grep "\"$RV\"" "$JBOX" | grep '"quoi": "decision_client"' | grep -o '"accepte": [a-z]*' | tr '
' ' ')
aj=$(grep "\"$RV\"" "$JBOX" | grep -c '"quoi": "accord_client"')
r C6 "Retour de version demandé puis REFUSÉ par le client" "refusee_client, journal « accepte: false », aucun accord tracé, version inchangée"   "rc=$c statut=$(statut_box "$RV") journal=[$dj] accords=$aj"   $([ $c = 0 ] && [ "$(statut_box "$RV")" = refusee_client ] && [ "$dj" = '"accepte": false ' ] && [ "$aj" = 0 ]     && [ "$V0" = "$(/opt/ianpf/bin/ianpf-maj etat 2>/dev/null | head -2)" ]; echo $?)
# C7 : refus par défaut sur le VRAI pare-feu (session active, journal réel) : valeurs inconnues, vides, opérations
# inconnues, double décision contradictoire, valeur « accord » de session abîmée → AUCUNE exécution.
C7=$(python3 - "$AG" <<'PY'
import json, os, sys; os.environ["IANPF_ASSISTANCE_SANS_UNITES"] = "1"
sys.path.insert(0, os.path.dirname(sys.argv[1])); import ianpf_assistance as A
pb, ids = [], []
def dem(i, action="retour_version"):
    ident = "d-c7" + "abcdefghijklmn"[i] * 14; ids.append(ident)
    A.traiter_demandes([{"id": ident, "action": action, "p": {}, "technicien": "t-01"}]); return ident
def st(i): return next((x.get("statut") for x in A.lire_demandes()["liste"] if x["id"] == i), None)
def essai(f):
    try: f(); return "passee"
    except A.Refus as e: return e.code
for n, v in enumerate(["oui", "ACCEPTER", "accepter ", "", None, True, 1]):
    d = dem(n); A.decision_client(d, v, "console")
    if st(d) != "refusee_client": pb.append(f"valeur {v!r}:{st(d)}")
d = dem(7)
for op in ("accepter", "ACCORDER", "", None):
    if essai(lambda: A.action_interface({"op": op, "id": d})) != "parametre": pb.append(f"op {op!r}")
if essai(lambda: A.decision_client(d, "accepter", "pirate")) != "parametre": pb.append("origine")
if st(d) != "attente_accord": pb.append(f"op inconnues:{st(d)}")
A.action_interface({"op": "refuser", "id": d})
if essai(lambda: A.action_interface({"op": "accorder", "id": d})) != "absente" or st(d) != "refusee_client": pb.append(f"double:{st(d)}")
with A.Verrou():   # valeur « accord » de session abîmée : l'accord du client reste exigé
    s = A.session(); acc = s.get("accord"); s["accord"] = "AUTO"; A.ecrire_json(A.SESSION, s, 0o640)
d2 = dem(8, "reappliquer_configuration")
with A.Verrou():
    s = A.session(); s["accord"] = acc; A.ecrire_json(A.SESSION, s, 0o640)
if st(d2) != "attente_accord": pb.append(f"session accord AUTO:{st(d2)}")
A.decision_client(d2, "refuser", "console")
j = [json.loads(l) for l in open(A.JOURNAL, encoding="utf-8") if l.strip()]
acc = [e for e in j if e["quoi"] == "accord_client" and e["d"].get("id") in ids]
oui = [e for e in j if e["quoi"] == "decision_client" and e["d"].get("id") in ids and e["d"].get("accepte") is not False]
if acc or oui: pb.append(f"journal: {len(acc)} accords, {len(oui)} décisions non refusées")
print("aucun" if not pb else ";".join(pb), len(ids))
PY
)
r C7 "Refus par défaut : 7 valeurs inconnues/vides, 4 opérations inconnues, origine inconnue, refus puis accord, accord de session abîmé"   "toutes refusées, aucune exécution, aucun accord au journal" "$C7 ; version $([ "$V0" = "$(/opt/ianpf/bin/ianpf-maj etat 2>/dev/null | head -2)" ] && echo inchangée || echo CHANGÉE)"   $([ "${C7%% *}" = aucun ] && [ "$V0" = "$(/opt/ianpf/bin/ianpf-maj etat 2>/dev/null | head -2)" ]; echo $?)
LOC_TOUT=$(python3 -I "$SRC/banc/essai-refus-par-defaut.py" 2>&1)   # RÈGLE BATTERIE : sortie complète gardée
printf '===== sortie complète : essai-refus-par-defaut.py =====\n%s\n===== fin =====\n' "$LOC_TOUT" >&2
LOC=$(tail -1 <<<"$LOC_TOUT")
r C8 "Essai local refus par défaut (dossier temporaire, exécution comptée)" "0 raté" "$LOC" $(grep -q ', 0 ratés' <<<"$LOC"; echo $?)

# ---------------------------------------------------------------- D. aucun port, aucune ouverture, démon cantonné
SS1=$(ip netns exec rp-box ss -Hltnu | awk '{print $1,$5}' | sort); NFT1=$(ip netns exec rp-box nft -s list chain inet ianpf box 2>/dev/null | sha256sum)
rg=$(ip netns exec rp-box nft list ruleset 2>/dev/null | grep -c "$ES")
r D1 "Session active : ports à l'écoute et règles d'entrée du pare-feu" "identiques à avant ; aucune règle vers le bastion" \
  "écoutes $([ "$SS0" = "$SS1" ] && echo identiques || echo DIFFÉRENTES) ; chaîne box $([ "$NFT0" = "$NFT1" ] && echo identique || echo CHANGÉE) ; règles=$rg" \
  $([ "$SS0" = "$SS1" ] && [ "$NFT0" = "$NFT1" ] && [ "$rg" = 0 ]; echo $?)
sonde() { systemd-run --quiet --wait --pipe --collect -p User=ianpf-assistance -p NetworkNamespacePath=/run/netns/rp-box \
  -p IPAddressDeny=any -p "IPAddressAllow=$ES" /usr/bin/python3 -I -c \
  "import socket,sys
try: socket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close(); print('joint')
except OSError: print('bloque')" "$1" "$2" 2>/dev/null; }
r D2 "Démon cantonné : bastion / serveur interne / interface du pare-feu / boucle locale" "joint / bloqué / bloqué / bloqué" \
  "$(sonde $ES 8443) / $(sonde 10.99.0.30 445) / $(sonde "${BOX_IP:-10.99.0.1}" 8443) / $(sonde 127.0.0.1 8443)" \
  $([ "$(sonde $ES 8443)" = joint ] && [ "$(sonde 10.99.0.30 445)" = bloque ] && [ "$(sonde "${BOX_IP:-10.99.0.1}" 8443)" = bloque ] && [ "$(sonde 127.0.0.1 8443)" = bloque ]; echo $?)

# ---------------------------------------------------------------- E. faux client malveillant
SM=s-$(python3 -c "import secrets,base64;print(base64.b32encode(secrets.token_bytes(15)).decode().lower()[:20])")
EM=$(FAUX csr "$T/m" "$SM")
signer() {   # le « portail » signe un ticket (clé du faux portail ; site-banc-02 = un AUTRE client)
  python3 - "$D/assistance-portail.key" "$1" "$2" "$3" "$4" "$5" > "$6" <<'PY'
import base64, json, sys, time
from cryptography.hazmat.primitives import serialization
k = serialization.load_pem_private_key(open(sys.argv[1], "rb").read(), None)
t = int(time.time()); tk = {"v": 1, "site": sys.argv[2], "session": sys.argv[3], "csr_sha256": sys.argv[4], "niveau": 2, "fin": t + int(sys.argv[5]), "emis": t}
print(json.dumps({"ticket": tk, "sig": base64.b64encode(k.sign(json.dumps(tk, sort_keys=True, separators=(",", ":")).encode())).decode()}))
PY
}
signer site-banc-02 "$SM" "$EM" 3600 x "$T/tm.json"
python3 - "$T/tm.json" "$T/tm-faux.json" <<'PY'
import json, sys
from cryptography.hazmat.primitives.asymmetric import ed25519; import base64
t = json.load(open(sys.argv[1])); k = ed25519.Ed25519PrivateKey.generate()
t["sig"] = base64.b64encode(k.sign(json.dumps(t["ticket"], sort_keys=True, separators=(",", ":")).encode())).decode()
json.dump(t, open(sys.argv[2], "w"))
PY
f1=$(FAUX inscrire "$T/m" "$T/tm-faux.json" "$AC" $ES 8443 2>&1 | tail -1)
FAUX inscrire "$T/m" "$T/tm.json" "$AC" $ES 8443 >/dev/null 2>&1; c=$?
f2=$(FAUX inscrire "$T/m" "$T/tm.json" "$AC" $ES 8443 2>&1 | tail -1)
signer site-banc-02 "s-$(printf 'q%.0s' $(seq 20))" "$EM" 172800 x "$T/t48.json"; f3=$(FAUX inscrire "$T/m2" "$T/t48.json" "$AC" $ES 8443 2>&1 | tail -1)
r E1 "Tickets : signé par une autre clé / légitime / rejoué / 48 h" "403 / 200 / 409 / refusé" "$f1 / rc=$c / $f2 / $f3" \
  $([ "$f1" = 403 ] && [ $c = 0 ] && [ "$f2" = 409 ] && [ "$f3" != 200 ]; echo $?)
systemctl stop ianpf-assistance-preuve; sleep 1
DV=$(TECH demander "$S1" diagnostic | jq1 'd["id"]')
FAUX attaques "$T/m" "$AC" $ES 8443 "$S1" "$DV" > "$T/attaques.jsonl" 2>&1
na=$(grep -c '"bloque": true' "$T/attaques.jsonl"); nt=$(grep -c '"essai"' "$T/attaques.jsonl")
r E2 "Faux client : file d'un autre client (4 formes), résultat sur sa demande, interface technicien (3 chemins + port 9443), 50 Mo, chunked, JSON 5000 niveaux" \
  "tout bloqué" "$na/$nt bloqués : $(grep -v '"bloque": true' "$T/attaques.jsonl" | head -2 | tr '\n' ' ')" $([ "$nt" -ge 12 ] && [ "$na" = "$nt" ]; echo $?)
demon_lancer
DH=$(TECH demander "$SM" diagnostic | jq1 'd["id"]'); FAUX html "$T/m" "$AC" $ES 8443 >/dev/null 2>&1
TECH resultats "$SM" --brut > "$T/html.bin" 2>/dev/null; TECH resultats "$SM" > "$T/html.txt" 2>/dev/null
ent=$(ip netns exec rp-es curl -sk -D - -o /dev/null -X POST -H "Authorization: Bearer $(cat "$T/jeton")" -H 'Content-Type: application/json' \
  --data "{\"session\":\"$SM\"}" https://127.0.0.1:9443/admin/resultats | tr -d '\r' | grep -iE '^(content-type|x-content-type-options|content-security-policy|content-disposition):' | tr '\n' ' ')
r E3 "HTML et séquences de terminal piégés dans un résultat" "aucun « <script » / « <img » brut, nosniff + CSP sandbox + pièce jointe, aucun ESC à l'écran du technicien" \
  "brut=$(grep -cE '<script|<img' "$T/html.bin") esc=$(grep -c $'\x1b' "$T/html.txt") ; $ent" \
  $(! grep -qE '<script|<img' "$T/html.bin" && ! grep -q $'\x1b' "$T/html.txt" && grep -qi nosniff <<<"$ent" && grep -qi sandbox <<<"$ent" && grep -qi attachment <<<"$ent"; echo $?)
python3 -I "$BA" emettre-test --dossier "$B" --session "$S1" --sortie "$T/exp" --expire --je-sais-que-cest-un-essai
x=$(FAUX rejouer "$T/exp/cert.pem" "$T/exp/cle.pem" "$AC" $ES 8443)
r E4 "Rejeu d'un certificat EXPIRÉ (signé par la vraie AC)" "refusé à la poignée de main" "$x" $(grep -q '"bloque": true' <<<"$x"; echo $?)
kill -0 "$BPID" 2>/dev/null; ok=$?; TECH sessions >/dev/null 2>&1; c=$?
r E5 "Bastion toujours en service après les attaques" "oui" "processus=$ok technicien=$c" $([ $ok = 0 ] && [ $c = 0 ]; echo $?)

# ---------------------------------------------------------------- F. révocation immédiate
asr revoquer >/dev/null 2>&1
etat=$(python3 -c "import json;print(json.load(open('$DOS/session.json'))['etat'])" 2>/dev/null)
asn cloturer >/dev/null 2>&1
for _ in $(seq 1 45); do demon_actif || break; sleep 1; done
x=$(FAUX rejouer "$T/s1-client/cert.pem" "$T/s1-client/cle.pem" "$AC" $ES 8443)
RAP=$(ls "$DOS/rapports" 2>/dev/null | tail -1)
r F1 "Révocation par le client" "fin immédiate, démon arrêté, clé détruite, rapport avec la partie ES, ancien certificat refusé" \
  "état=$etat démon=$(systemctl is-active ianpf-assistance-preuve) clé=$([ -e "$DOS/client/cle.pem" ] && echo PRÉSENTE || echo détruite) rapport=$RAP bastion_reçu=$(python3 -c "import json;print(json.load(open('$DOS/rapports/$RAP'))['bastion']['recu'])" 2>/dev/null) ; $x" \
  $([ "$etat" = cloture ] && ! demon_actif && [ ! -e "$DOS/client/cle.pem" ] && grep -q '"bloque": true' <<<"$x" && [ -n "$RAP" ]; echo $?)

# ---------------------------------------------------------------- G. expiration automatique (horloges simulées)
asr autoriser --niveau 1 --duree 3600 --accord auto >/dev/null 2>&1; asn inscrire >/dev/null 2>&1
S2=$(python3 -c "import json;print(json.load(open('$DOS/session.json'))['id'])" 2>/dev/null); cp -a "$DOS/client" "$T/s2-client"; demon_lancer
h=$(TECH demander "$S2" autotests 2>&1)
python3 - "$AG" <<'PY'
import os, sys; os.environ["IANPF_ASSISTANCE_SANS_UNITES"] = "1"
sys.path.insert(0, os.path.dirname(sys.argv[1])); import ianpf_assistance as A
A.traiter_demandes([{"id": "d-xxxxxxxxxxxxxxxx", "action": "redemarrer_service", "p": {"service": "ianpf-agent"}, "technicien": "t-01"}])
PY
r G1 "Session niveau 1 : action de niveau 2 (bastion puis pare-feu)" "refusée des deux côtés" "bastion=$(jq1 'd.get("erreur")' <<<"$h") pc=$(statut_box d-xxxxxxxxxxxxxxxx)" \
  $(grep -q niveau <<<"$h" && [ "$(statut_box d-xxxxxxxxxxxxxxxx)" = refusee ]; echo $?)
echo 7200 > "$B/horloge"; x=$(FAUX rejouer "$T/s2-client/cert.pem" "$T/s2-client/cle.pem" "$AC" $ES 8443); echo 0 > "$B/horloge"
r G2 "Horloge du bastion +2 h : certificat encore valide en TLS, session échue" "refusé (403)" "$x" $(grep -q '"bloque": true' <<<"$x"; echo $?)
# le démon de la box a lui aussi parlé au bastion « +2 h » pendant G2 : 403, il a donc (à juste titre) clos la
# session (« fin_bastion »). G3 prouve l'échéance CÔTÉ pare-feu : sur une session neuve, encore ouverte.
asn cloturer >/dev/null 2>&1; for _ in $(seq 1 45); do demon_actif || break; sleep 1; done
asr autoriser --niveau 1 --duree 3600 --accord auto >/dev/null 2>&1; asn inscrire >/dev/null 2>&1; demon_lancer
echo 3700 > "$DOS/horloge-banc"; asr echeance; etat=$(python3 -c "import json;print(json.load(open('$DOS/session.json'))['etat'])" 2>/dev/null)
asn cloturer >/dev/null 2>&1; rm -f "$DOS/horloge-banc"
for _ in $(seq 1 45); do demon_actif || break; sleep 1; done
r G3 "Horloge du pare-feu +1 h 01 : expiration automatique" "session close, démon arrêté, rapport « expiree »" \
  "état=$etat démon=$(systemctl is-active ianpf-assistance-preuve) raison=$(python3 -c "import json,glob;print(json.load(open(sorted(glob.glob('$DOS/rapports/*'))[-1]))['raison'])")" \
  $([ "$etat" = cloture ] && ! demon_actif && [ ! -e "$DOS/session.json" ]; echo $?)

# ---------------------------------------------------------------- H. journaux chaînés, ancrage, purge
vb=$(asr verifier-journal); ve=$(python3 -I "$BA" verifier-journal --dossier "$B")
cp "$JBOX" "$T/jb"; sed -i '3s/"quoi": "/"quoi": "X/' "$T/jb"; fb=$(asr verifier-journal "$T/jb")
cp "$B/journal.jsonl" "$T/je"; sed -i '5s/t-01/t-99/;5s/"quoi": "/"quoi": "X/' "$T/je"; fe=$(python3 -I "$BA" verifier-journal --dossier "$B" --fichier "$T/je")
r H1 "Journaux chaînés (pare-feu, bastion) puis une entrée modifiée" "intègres ; falsification détectée" "box=$vb es=$ve | falsifiés : box=$fb es=$fe" \
  $(grep -q '"ok": true' <<<"$vb" && grep -q '"ok": true' <<<"$ve" && grep -q '"ok": false' <<<"$fb" && grep -q '"ok": false' <<<"$fe"; echo $?)
anc=$(python3 - "$JBOX" "$B/journal.jsonl" <<'PY'
import json, sys
box = {json.loads(l)["h"] for l in open(sys.argv[1]) if l.strip()}
es = [json.loads(l)["d"].get("tete_client", "") for l in open(sys.argv[2]) if l.strip()]
print(sum(1 for t in es if t in box))
PY
)
r H2 "Ancrage croisé : têtes du journal du pare-feu présentes dans le journal du bastion" "≥ 1" "$anc" $([ "${anc:-0}" -ge 1 ]; echo $?)
echo $((32 * 86400)) > "$B/horloge"; p=$(python3 -I "$BA" purger --dossier "$B" --horloge-fichier "$B/horloge"); echo 0 > "$B/horloge"
r H3 "RGPD : purge des données reçues après 30 jours (horloge +32 j)" "sessions effacées" "$p ; reste=$(ls "$B/sessions" | wc -l)" $([ "$(ls "$B/sessions" | wc -l)" = 0 ]; echo $?)

# ---------------------------------------------------------------- remise en état
trap - EXIT; fin
S1=$(/opt/ianpf/bin/ianpf-maj sante 2>&1); c=$?
r Z1 "Remise en état : rp-es retiré, portail délié, réglages et noms rendus ; pare-feu sain" "sain" \
  "rp-es=$(ip netns list | grep -cw rp-es) portail=$([ -e /etc/ianpf/portail.json ] && echo relié || echo délié) ; $S1" \
  $([ $c = 0 ] && ! ip netns list | grep -qw rp-es && [ ! -e /etc/ianpf/portail.json ]; echo $?)
echo; echo "Résultat : $OK réussis, $KO ratés — tableau dans $OUT (traces : ${OUT%.md}.traces/)"
[ $KO = 0 ]
