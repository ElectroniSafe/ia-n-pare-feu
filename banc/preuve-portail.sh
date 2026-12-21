#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves du connecteur portail, sur le banc isolé UNIQUEMENT.
#   sudo banc/preuve-portail.sh [fichier-resultat.md]
# Le faux portail tourne dans l'« Internet » simulé (rp-net, 198.51.100.90:8090) ; le connecteur tourne
# dans l'espace réseau de la box (rp-box), comme en production où il tourne sur la box elle-même.
# Revue du 17/12 : la restauration se fait en deux temps (ouvrir et montrer, puis appliquer) ; les correctifs côté
# pare-feu de cette revue sont prouvés hors ligne par banc/essai-portail-revue-171226.py (porte).
# Prouve : sans licence rien ne part ; avec licence le rapport arrive SANS adresse IP, adresse matérielle,
# nom de domaine ni nom de fichier ; commande inconnue, redirection et réponse géante ignorées ;
# sauvegarde illisible sans le code et restauration identique avec ; portail arrêté = box saine ;
# « Délier » efface les secrets ; journal de transparence complet et sans secret.
# Le service ianpf-portail n'est PAS démarré pendant l'essai (cycles lancés à la main, déterministes) ;
# les redémarrages de services après restauration sont sautés (IANPF_PORTAIL_SANS_SYSTEMCTL).
# Des événements de TEST (type « rancon », auteur « preuve-portail ») sont ajoutés au journal du banc.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
for n in rp-box rp-net; do ip netns list | grep -qw "$n" || { echo "Refusé : espace réseau $n absent (banc non monté)."; exit 1; }; done
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
AGENT=$SRC/agent/ianpf_portail.py
FAUX=$SRC/banc/faux-portail.py
[ -f "$AGENT" ] && [ -f "$FAUX" ] || { echo "agent/ianpf_portail.py ou banc/faux-portail.py introuvable."; exit 1; }
python3 -c "import cryptography" 2>/dev/null || { echo "Paquet python3-cryptography absent (apt install python3-cryptography)."; exit 1; }
[ ! -e /etc/ianpf/portail.json ] || { echo "Refusé : la box est déjà reliée à un portail (délier d'abord)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-portail.md}
URL=http://198.51.100.90:8090
LICENCE=ESSAI-BANC-2026-0001
D=$(mktemp -d /var/lib/ianpf/faux-portail.XXXXXX); chmod 700 "$D"
T=$(mktemp -d); chmod 700 "$T"
JOURNAL=/var/lib/ianpf/portail/envoyes.jsonl
# p32n1 (18/12) : depuis 732d921 (V-B, sauvegarde en LISTE POSITIVE), un nom hors liste (preuve-portail-temoin*.conf)
# n'est plus sauvegardé : P11, P13a et P13 échouaient sur un produit juste. Les témoins sont désormais deux fichiers
# RESTAURABLES (listes de texte, adresses de documentation 192.0.2.x sans effet réel) ; leur contenu d'avant la
# preuve est gardé et remis à la fin (fin), absents d'avant = retirés.
TEMOIN=/etc/ianpf/menaces-locales.txt
TEMOIN2=/etc/ianpf/doh-ip.txt
NOM_T1=${TEMOIN##*/}; NOM_T2=${TEMOIN2##*/}
for _t in "$TEMOIN" "$TEMOIN2"; do [ -e "$_t" ] && cp -p -- "$_t" "$T/avant.${_t##*/}"; done
temoins_remettre() { local t; for t in "$TEMOIN" "$TEMOIN2"; do
  if [ -e "$T/avant.${t##*/}" ]; then cp -p -- "$T/avant.${t##*/}" "$t"; else rm -f -- "$t"; fi; done; }
MARQUE=temoin-$(openssl rand -hex 12)
AJOUT_90=0; FP=""
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-200) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
box() { ip netns exec rp-box env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT" "$@"; }
# compteur SYN arrivant de la box par net0 (le contrôle de vie du script passe par lo : non compté).
# « nft reset counters » ne remet pas à zéro un compteur anonyme de règle : on mesure un écart à une base.
syn_brut() { ip netns exec rp-net nft list chain inet preuve_portail entree 2>/dev/null | grep -o 'packets [0-9]*' | head -1 | cut -d' ' -f2; }
SYN_BASE=0
syn() { local n; n=$(syn_brut); echo $(( ${n:-0} - SYN_BASE )); }
syn_zero() { local n; n=$(syn_brut); SYN_BASE=${n:-0}; }
faux_demarrer() {
  ip netns exec rp-net python3 -I "$FAUX" --ecoute 198.51.100.90 --port 8090 --dossier "$D" >/dev/null 2>&1 </dev/null &
  FP=$!
  for _ in $(seq 1 20); do ip netns exec rp-net bash -c 'echo > /dev/tcp/198.51.100.90/8090' 2>/dev/null && break; sleep 0.3; done
  syn_zero
}
faux_arreter() { [ -n "$FP" ] && kill "$FP" 2>/dev/null; wait "$FP" 2>/dev/null; FP=""; }
mode() { printf '%s' "$1" > "$D/mode.json"; }
etat() { python3 -c "import json,sys;e=json.load(open('/var/lib/ianpf/portail/etat.json'));print(e.get(sys.argv[1]) or '')" "$1" 2>/dev/null; }
ACC=/etc/ianpf/portail-accords.json; ACC_SAUVE=""
[ -e "$ACC" ] && { ACC_SAUVE=$(mktemp); cp -p "$ACC" "$ACC_SAUVE"; }
fin() {
  faux_arreter
  [ -e /etc/ianpf/portail.json ] && box delier >/dev/null 2>&1
  # accords locaux de l'administrateur remis exactement comme avant l'essai (P6) ; APRÈS « delier », qui les efface
  if [ -n "$ACC_SAUVE" ]; then cp -p "$ACC_SAUVE" "$ACC"; rm -f "$ACC_SAUVE"; else rm -f "$ACC"; fi
  ip netns exec rp-net nft delete table inet preuve_portail 2>/dev/null
  [ $AJOUT_90 = 1 ] && ip -n rp-net addr del 198.51.100.90/24 dev net0 2>/dev/null
  temoins_remettre; rm -f -- /tmp/ianpf-portail-pirate
  garder_journaux "$T" "$D"; rm -rf -- "$T" "$D"
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués
# P13-FORME (19/12) : ianpf.conf est RÉÉCRIT par la restauration (B7 du 17/12 : une ligne par réglage, K="v", la
# ligne d'origine jamais recopiée) ; le modèle d'une box installée de neuf porte des commentaires en fin de ligne
# (« PORT_WAN=rp-wan  # vers la Freebox ») : mêmes réglages, octets différents. Batterie du 19/12 sur 175f574 (box
# désinstallée avant, donc ianpf.conf neuf) : P13 en échec sur un produit juste (57 réglages identiques avant/après,
# 9 commentaires de fin de ligne retirés) ; le 18/12, le ianpf.conf gardé d'une installation précédente était déjà
# normalisé. ianpf.conf est donc comparé RÉGLAGE PAR RÉGLAGE (lecture indépendante du produit : shlex, commentaires
# retirés) ; les autres fichiers restent comparés octet par octet.
empreinte_conf() {   # empreinte de /etc/ianpf telle que la sauvegarde la couvre (hors tls/ et exclusions)
  python3 -I - <<'PY'
import hashlib, os, shlex, sys
sys.path.insert(0, os.environ["AGENT_DIR"]); import ianpf_portail as P
def reglages(b):
    d = {}
    for l in b.decode("utf-8", "replace").split("\n"):
        t = shlex.split(l, comments=True)
        if t and "=" in t[0]:
            k, v = t[0].split("=", 1); d[k] = v
    return "\n".join("%s=%s" % kv for kv in sorted(d.items())).encode()
h = hashlib.sha256()
for rel in P.fichiers_conf():
    if not rel.startswith("tls/"):
        b = open(os.path.join(P.ETC, rel), "rb").read()
        h.update(rel.encode() + b"\0" + hashlib.sha256(reglages(b) if rel == "ianpf.conf" else b).digest())
print(h.hexdigest())
PY
}
export AGENT_DIR=$SRC/agent

# --- préparation : faux portail dans rp-net, compteur des connexions entrantes (SYN) vers :8090
ip -n rp-net -br addr show dev net0 | grep -q '198\.51\.100\.90/' || { ip -n rp-net addr add 198.51.100.90/24 dev net0; AJOUT_90=1; }
ip netns exec rp-net nft -f - <<'NFT'
table inet preuve_portail {
  chain entree { type filter hook input priority -10; policy accept;
    iifname "net0" tcp dport 8090 tcp flags & (syn | ack) == syn counter
  }
}
NFT
faux_demarrer
mode '{"options":{"maj_auto":false,"sauvegarde":false,"alertes":true}}'

# --- P0 box saine au départ
S0=$(/opt/ianpf/bin/ianpf-maj sante 2>&1); c=$?
r P0 "Box saine avant l'essai" "sain" "$S0" $c

# --- P1 sans licence : rien ne part
box cycle >/dev/null 2>&1
timeout 8 ip netns exec rp-box env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT" demon >/dev/null 2>&1; cd=$?
sleep 1
n=$(syn); q=$(cat "$D/requetes.jsonl" 2>/dev/null | wc -l)
r P1 "Sans licence : cycle + démon (s'arrête seul)" "0 connexion vers le faux portail" "SYN=$n requêtes=$q démon rc=$cd" $([ "${n:-0}" = 0 ] && [ "$q" = 0 ] && [ $cd = 0 ]; echo $?)
if systemctl cat ianpf-portail.service >/dev/null 2>&1; then
  systemctl start ianpf-portail.service 2>/dev/null; sleep 1
  a=$(systemctl is-active ianpf-portail.service)
  r P1b "Service sans licence (ConditionPathExists)" "inactif" "$a" $([ "$a" != active ]; echo $?)
fi

# --- P2 adresse en clair autre que le faux portail : refusée sans connexion
syn_zero
m=$(printf '%s\nhttp://198.51.100.90:8091\n' "$LICENCE" | box relier 2>&1); c=$?
r P2 "Adresse http:// autre que le faux portail" "refusée, 0 connexion" "rc=$c ${m} SYN=$(syn)" $([ $c != 0 ] && [ "$(syn)" = 0 ]; echo $?)
m=$(printf 'FAUSSE-LICE-0000-0000\n%s\n' "$URL" | box relier 2>&1); c=$?
r P2b "Licence inconnue du portail" "refusée, rien d'enregistré" "rc=$c ${m}" $([ $c != 0 ] && [ ! -e /etc/ianpf/portail.json ]; echo $?)

# --- P3 liaison
m=$(printf '%s\n%s\n' "$LICENCE" "$URL" | box relier 2>&1); c=$?
CODE=$(sed -n 's/^CODE=//p' <<<"$m")
droits=$(stat -c %a /etc/ianpf/portail.json 2>/dev/null)
r P3 "Liaison avec la licence d'essai" "relié, portail.json en 600, code affiché" "rc=$c droits=$droits code=${CODE:+présent}" $([ $c = 0 ] && [ "$droits" = 600 ] && [ -n "$CODE" ]; echo $?)

# --- P4 rapport minimisé (événements de test truffés d'adresses, de noms et de fichiers)
python3 -I - <<PY
import sys; sys.path.insert(0, "$SRC/agent"); import ianpf_commun as C
C.evenement("critique", "rancon", "10.99.0.10", "msg.preuve_portail", auteur="preuve-portail",
            raison="facture-client.docx sur srv.exemple-interne.test 02:00:5e:10:20:30 fe80::1234:5678:9abc 10.99.0.30")
C.evenement("important", "dns", "10.99.0.20", "msg.preuve_portail", auteur="preuve-portail", nom="c2-test.banc-ianpf.example")
PY
box cycle >/dev/null 2>&1
RECU=$(cat "$D/rapports.jsonl" "$D/alertes.jsonl" 2>/dev/null)
nr=$(wc -l < "$D/rapports.jsonl" 2>/dev/null || echo 0)
r P4 "Rapport reçu par le faux portail" "≥ 1 rapport avec version, feu, compteurs" "rapports=$nr $(head -c 120 "$D/rapports.jsonl" 2>/dev/null)" \
  $([ "$nr" -ge 1 ] && grep -q '"feu"' "$D/rapports.jsonl" && grep -q '"evenements_24h"' "$D/rapports.jsonl"; echo $?)
ip4=$(printf '%s' "$RECU" | grep -Eo '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | head -3 | tr '\n' ' ')
mac=$(printf '%s' "$RECU" | grep -Eio '\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b' | head -3 | tr '\n' ' ')
ip6=$(printf '%s' "$RECU" | grep -Eio '\b([0-9a-f]{0,4}:){3,7}[0-9a-f]{1,4}\b' | head -3 | tr '\n' ' ')
dom=$(printf '%s' "$RECU" | grep -Eio '\b[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*\.[a-z]{2,24}\b' | head -3 | tr '\n' ' ')
r P5 "Rapports + alertes reçus : recherche d'IPv4, IPv6, adresse matérielle, domaine/fichier" "aucune occurrence" \
  "ipv4=[${ip4}] ipv6=[${ip6}] mac=[${mac}] domaine/fichier=[${dom}]" $([ -z "$ip4$ip6$mac$dom" ]; echo $?)
# Audit SYS-11 : une option n'agit que si le portail la PROPOSE (faux portail : alertes=true) ET que l'administrateur
# l'a ACCEPTÉE sur la box. Le 09/12/2026, l'essai n'acceptait jamais l'option, d'où « alertes=0 ». Désormais :
#   P6a  sans accord local : l'alerte critique de P4 n'est PAS transmise (refus SYS-11 prouvé, plus fort qu'avant) ;
#   puis accord donné par le MÊME code que le bouton de l'interface (ianpf_action.a_portail, op « accord ») ;
#   P6   nouvelle alerte critique : transmise, champs fermés.
na0=$(wc -l < "$D/alertes.jsonl" 2>/dev/null || echo 0)
r P6a "Option « alertes » proposée par le portail mais NON acceptée sur la box" "aucune alerte transmise" "alertes=$na0"   $([ "$na0" = 0 ]; echo $?)
acc=$(python3 -I - <<PY 2>&1 | tail -1
import sys; sys.path.insert(0, "$SRC/agent"); import ianpf_action as A
A.a_portail({"op": "accord", "option": "alertes", "accepter": True}); print("ok")
PY
)
r P6b "Accord local de l'administrateur (même code que le bouton)" "ok" "$acc" $([ "$acc" = ok ]; echo $?)
python3 -I - <<PY
import sys; sys.path.insert(0, "$SRC/agent"); import ianpf_commun as C
C.evenement("critique", "rancon", "10.99.0.10", "msg.preuve_portail", auteur="preuve-portail", raison="apres-accord")
PY
box cycle >/dev/null 2>&1
na=$(wc -l < "$D/alertes.jsonl" 2>/dev/null || echo 0)
r P6 "Alerte critique transmise (type, heure, gravité seulement)" "≥ 1, champs fermés" "alertes=$na $(head -c 140 "$D/alertes.jsonl" 2>/dev/null)" \
  $([ "$na" -ge 1 ] && python3 -c "import json,sys;[sys.exit(1) for l in open('$D/alertes.jsonl') if set(json.loads(l))!={'protocole','site','type','heure','gravite'}]"; echo $?)

# --- P7 réponses piégées
mode '{"piege":"commande","options":{"maj_auto":false,"sauvegarde":false,"alertes":false}}'
rm -f /tmp/ianpf-portail-pirate
box cycle >/dev/null 2>&1; c=$?
ign=$(python3 -c "import json;print(','.join(json.load(open('/var/lib/ianpf/portail/etat.json')).get('ignorees',{}).get('cles',[])))" 2>/dev/null)
r P7 "Réponse piégée : commande, exécutable, annonce « 9.9.9; touch … », options non booléennes" "ignorée, rien exécuté" \
  "rc=$c ignorées=[$ign] annonce=[$(etat annonce)] fichier-pirate=$([ -e /tmp/ianpf-portail-pirate ] && echo CRÉÉ || echo absent)" \
  $([ $c = 0 ] && [ ! -e /tmp/ianpf-portail-pirate ] && [ -z "$(etat annonce)" ] && [[ $ign == *commande* ]]; echo $?)
mode '{"piege":"redirection"}'
box cycle >/dev/null 2>&1; c=$?
suivi=$(grep -c '/piege-suivi' "$D/requetes.jsonl")
r P8 "Réponse piégée : redirection 302" "non suivie (0 requête vers la cible)" "rc=$c erreur=$(etat erreur) suivies=$suivi" $([ $c = 0 ] && [ "$suivi" = 0 ] && [ "$(etat erreur)" = redirection ]; echo $?)
mode '{"piege":"geant"}'
t0=$SECONDS; box cycle >/dev/null 2>&1; c=$?; du=$((SECONDS - t0))
r P9 "Réponse piégée : 5 Mo" "coupée à 1 Mo, cycle court" "rc=$c erreur=$(etat erreur) durée=${du}s" $([ $c = 0 ] && [ "$(etat erreur)" = trop_grande ] && [ $du -le 30 ]; echo $?)
mode '{"options":{"maj_auto":false,"sauvegarde":false,"alertes":false}}'

# --- P10a option 2 (16/12/2026) : sans l'option « sauvegarde » dans la licence, ni sauvegarde ni restauration
box cycle >/dev/null 2>&1
m=$(box sauvegarder 2>&1); c1=$?
m2=$(echo "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA" | box restaurer 2>&1); c2=$?
r P10a "Option « sauvegarde » absente de la licence" "sauvegarder et restaurer refusés (option_non_incluse)" \
  "sauvegarder rc=$c1 $(grep -o option_non_incluse <<<"$m" | head -1) ; restaurer rc=$c2 $(grep -o option_non_incluse <<<"$m2" | head -1)" \
  $([ $c1 != 0 ] && [ $c2 != 0 ] && grep -q option_non_incluse <<<"$m" && grep -q option_non_incluse <<<"$m2"; echo $?)
mode '{"options":{"maj_auto":false,"sauvegarde":true,"alertes":false}}'
box cycle >/dev/null 2>&1

# --- P10 sauvegarde chiffrée sur la box
printf '# %s\n192.0.2.77\n' "$MARQUE" > "$TEMOIN"; printf '# avant\n192.0.2.78\n' > "$TEMOIN2"; chmod 640 "$TEMOIN" "$TEMOIN2"
H0=$(empreinte_conf)
box sauvegarder >/dev/null 2>&1; c=$?
B=$D/sauvegarde.bin
lisible=$( { grep -qa "$MARQUE" "$B" || tar -tzf "$B" >/dev/null 2>&1 || gzip -t "$B" 2>/dev/null; } && echo oui || echo non)
r P10 "Sauvegarde reçue par le portail" "illisible (ni marque témoin, ni tar, ni gzip)" "rc=$c taille=$(stat -c %s "$B" 2>/dev/null) lisible=$lisible" $([ $c = 0 ] && [ -s "$B" ] && [ $lisible = non ]; echo $?)
echo "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA" | python3 -I "$AGENT" dechiffrer "$B" "$T/faux.tgz" >/dev/null 2>&1; c1=$?
echo "$CODE" | python3 -I "$AGENT" dechiffrer "$B" "$T/clair.tgz" >/dev/null 2>&1; c2=$?
liste=$(tar -tzf "$T/clair.tgz" 2>/dev/null)
r P11 "Déchiffrement : mauvais code / bon code" "refusé / archive sans tls/cle.pem ni portail.json" \
  "mauvais rc=$c1, bon rc=$c2, témoin=$(grep -qx "$NOM_T1" <<<"$liste" && echo oui), cle.pem=$(grep -qx tls/cle.pem <<<"$liste" && echo PRÉSENTE || echo absente)" \
  $([ $c1 != 0 ] && [ $c2 = 0 ] && grep -qx "$NOM_T1" <<<"$liste" && ! grep -qx tls/cle.pem <<<"$liste" && ! grep -qx portail.json <<<"$liste"; echo $?)

# --- P12 restauration
rm -f "$TEMOIN"; printf '# modifie\n192.0.2.79\n' > "$TEMOIN2"; printf 'x\n' > /etc/ianpf/preuve-portail-intrus.conf
H1=$(empreinte_conf)
echo "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA" | box restaurer >/dev/null 2>&1; c1=$?
H1b=$(empreinte_conf)
# MAJ-FAUX-VERTS (10/12/2026) : refus jugé seulement si la sauvegarde à restaurer existe (P10), sinon ÉCHEC
if [ -s "$B" ]; then r P12 "Restauration avec un mauvais code" "refusée, configuration inchangée" "rc=$c1 inchangée=$([ "$H1" = "$H1b" ] && echo oui || echo NON)" $([ $c1 != 0 ] && [ "$H1" = "$H1b" ]; echo $?)
else r P12 "Restauration avec un mauvais code" "refusée, configuration inchangée" "prérequis absent : archive (sauvegarde)" 1; fi
# revue du 17/12 (H2, M5) : restauration en DEUX temps. 1er temps : la sauvegarde est ouverte et RÉSUMÉE (date
# authentifiée, fichiers ajoutés / changés / supprimés), rien n'est appliqué ; 2e temps : appliquer après confirmation.
echo "$CODE" | box restaurer >/dev/null 2>&1; c2=$?
H1c=$(empreinte_conf)
# N4 (vérification du 17/12) : le résumé est dans le dossier root de la restauration, plus dans l'état du portail
res=$(python3 -c "import json;r=json.load(open('/var/lib/ianpf-restauration/resume.json'));print(r.get('date','')[:4], ','.join(r.get('ajoutes',[])), ','.join(r.get('changes',[])), ','.join(r.get('supprimes',[])))" 2>/dev/null)
r P13a "Restaurer : sauvegarde ouverte et montrée, RIEN appliqué avant confirmation" "configuration inchangée, date et fichiers montrés" \
  "rc=$c2 inchangée=$([ "$H1" = "$H1c" ] && echo oui || echo NON) résumé=[$res]" \
  $([ $c2 = 0 ] && [ "$H1" = "$H1c" ] && grep -q "$NOM_T1" <<<"$res" && grep -q "$NOM_T2" <<<"$res"; echo $?)
box appliquer-restauration >/dev/null 2>&1; c2=$?
# M6 : la restauration ne supprime que dans la liste fermée des fichiers de réglages : l'intrus (hors liste) reste
intrus=$([ -e /etc/ianpf/preuve-portail-intrus.conf ] && echo gardé || echo SUPPRIMÉ)
rm -f /etc/ianpf/preuve-portail-intrus.conf
H2=$(empreinte_conf)
r P13 "Restauration confirmée avec le code de récupération" "configuration identique à la sauvegarde (hors fichier inconnu, gardé)" "rc=$c2 avant=${H0:0:16}… après=${H2:0:16}… intrus=$intrus" $([ $c2 = 0 ] && [ "$H0" = "$H2" ] && [ "$H1" != "$H0" ] && [ "$intrus" = gardé ]; echo $?)

# --- P13b rejeu : le portail ressert une VIEILLE sauvegarde (authentique, chiffrée par cette box il y a 1 h)
box sauvegarder >/dev/null 2>&1
python3 -I - "$B" "$CODE" <<'PY'
import base64, json, os, sys, time
sys.path.insert(0, os.environ["AGENT_DIR"]); import ianpf_portail as P
b, code = sys.argv[1], sys.argv[2]
clair, _ = P.dechiffrer(code, open(b, "rb").read())
c = json.load(open(P.CONF_PORTAIL))
open(b, "wb").write(P.chiffrer(base64.b64decode(c["cle_sauvegarde"]), base64.b64decode(c["sel"]), clair, time.time() - 3600))
PY
H3=$(empreinte_conf)
m=$(echo "$CODE" | box restaurer 2>&1); c3=$?
H3b=$(empreinte_conf)
r P13b "Le portail ressert une sauvegarde authentique mais plus ancienne que la dernière" "refusée, configuration inchangée" "rc=$c3 inchangée=$([ "$H3" = "$H3b" ] && echo oui || echo NON) $(grep -o 'sauvegarde_ancienne' <<<"$m" | head -1)" $([ $c3 != 0 ] && [ "$H3" = "$H3b" ]; echo $?)

# --- P14 portail arrêté : la box reste saine
faux_arreter
t0=$SECONDS; box cycle >/dev/null 2>&1; c=$?; du=$((SECONDS - t0))
S1=$(/opt/ianpf/bin/ianpf-maj sante 2>&1); cs=$?
r P14 "Portail arrêté : cycle du connecteur puis santé de la box" "cycle court sans plantage, box saine" "rc=$c erreur=$(etat erreur) durée=${du}s ; $S1" $([ $c = 0 ] && [ $du -le 30 ] && [ $cs = 0 ]; echo $?)
faux_demarrer

# --- P15 journal de transparence
jn=$(wc -l < "$JOURNAL" 2>/dev/null || echo 0)
JETON=$(python3 -c "import json;print(json.load(open('/etc/ianpf/portail.json'))['jeton'])" 2>/dev/null)
fmt=$(python3 - "$JOURNAL" <<'PY'
import json, sys
ok = True
for l in open(sys.argv[1], encoding="utf-8"):
    e = json.loads(l)
    ok &= set(e) == {"t", "adresse", "corps", "resultat"}
print("ok" if ok else "MAUVAIS")
PY
)
fuite=$( { grep -qF "$LICENCE" "$JOURNAL" || { [ -n "$JETON" ] && grep -qF "$JETON" "$JOURNAL"; }; } && echo OUI || echo non)
sv=$(grep -c '"sauvegarde_chiffree"' "$JOURNAL")
r P15 "Journal des envois (portail/envoyes.jsonl)" "≤ 50 lignes, format fixe, licence/jeton absents, sauvegarde = taille + empreinte" \
  "lignes=$jn format=$fmt fuite=$fuite sauvegardes=$sv" $([ "$jn" -ge 1 ] && [ "$jn" -le 50 ] && [ "$fmt" = ok ] && [ $fuite = non ] && [ "$sv" -ge 1 ]; echo $?)

# --- P16 délier
box delier >/dev/null 2>&1; c=$?
reste=$( { [ -e /etc/ianpf/portail.json ] || [ -e /var/lib/ianpf/portail/code-a-montrer ]; } && echo OUI || echo non)
trouve=$([ -n "$JETON" ] && grep -rlF "$JETON" /etc/ianpf /var/lib/ianpf --exclude-dir="$(basename "$D")" 2>/dev/null | head -3 | tr '\n' ' ')
dl=$(wc -l < "$D/deliaisons.jsonl" 2>/dev/null || echo 0)
r P16 "Délier" "portail.json et code effacés, jeton introuvable sur la box, portail prévenu" "rc=$c restes=$reste jeton=[${trouve}] déliaisons=$dl" \
  $([ $c = 0 ] && [ $reste = non ] && [ -z "$trouve" ] && [ "$dl" -ge 1 ]; echo $?)
syn_zero
box cycle >/dev/null 2>&1
r P17 "Après délier : un cycle" "0 connexion" "SYN=$(syn)" $([ "$(syn)" = 0 ]; echo $?)

echo
echo "Résultat : $OK réussis, $KO ratés — tableau dans $OUT"
[ $KO = 0 ]
