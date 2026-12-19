#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves du BLOCAGE PAR PAYS sur le banc isolé (MODE=banc).
# Base d'essai LOCALE (aucun téléchargement) : la plage de documentation 198.51.100.0/24 (RFC 5737) est
# répartie entre des pays FICTIFS « XA » et « XB » (codes réservés à l'usage privé par l'ISO 3166) :
#   198.51.100.80 (site sain) et 198.51.100.50 (attaquant)  -> XA
#   198.51.100.25 (expéditeur mail)                           -> XB
# Essais : rien de choisi = aucune règle ; sortant vers XA bloqué et compté ; XB non touché ; liste blanche
# prioritaire ; entrant depuis XA refusé (vers la box et vers un serveur) ; « seulement XB » pour un
# service ; base invalide refusée sans rien casser ; retrait propre ; table « ianpf » jamais modifiée.
# Politique et base de l'essai vivent dans un dossier temporaire (IANPF_PAYS_CONF / IANPF_PAYS_DIR) : les
# réglages réels de la box ne sont pas touchés ; s'ils étaient actifs, ils sont rechargés à la fin.
# Usage : preuve-pays.sh [fichier.md] [--complet]   (--complet : relance ensuite banc/preuves.sh)
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
OUT=/var/lib/ianpf/preuves-pays.md; COMPLET=non
for a in "$@"; do case $a in --complet) COMPLET=oui ;; *) OUT=$a ;; esac; done
PC="ip netns exec rp-pc"; NET="ip netns exec rp-net"; BOX="ip netns exec rp-box"
AGENT="python3 -I /opt/ianpf/agent/ianpf_pays.py"
T=$(mktemp -d /run/ianpf-preuve-pays.XXXXXX)
export IANPF_PAYS_CONF=$T/pays.json IANPF_PAYS_DIR=$T/base
REEL_ACTIF=non
$BOX nft list table inet ianpf_pays >/dev/null 2>&1 && REEL_ACTIF=oui
fin() {
  $AGENT retirer >/dev/null 2>&1
  unset IANPF_PAYS_CONF IANPF_PAYS_DIR
  [ $REEL_ACTIF = oui ] && /opt/ianpf/bin/ianpf-pays appliquer >/dev/null 2>&1
  # P17R : diag-P3.txt copié TEL QUEL dans le dossier de la série (<passage>/preuve-pays/), pas seulement inclus
  # dans sortie.log ; hors batterie, à côté du rapport
  if [ -s "$T/diag-P3.txt" ]; then
    local d=""; [ -n "${IANPF_SORTIE_SERIE:-}" ] && d=$(dirname "$IANPF_SORTIE_SERIE")
    { [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ]; } || d=$(dirname "$OUT")
    cp -f "$T/diag-P3.txt" "$d/diag-P3.txt" 2>/dev/null && echo "diag-P3.txt copié : $d/diag-P3.txt"
  fi
  garder_journaux "$T"; rm -rf "$T"
}
trap fin EXIT
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
web() { local c i; for i in 1 2; do c=$($PC curl -s -m 4 -o /dev/null -w '%{http_code}' http://198.51.100.80/); [ "$c" = 200 ] && break; done; echo "${c:-000}"; }
# connexion TCP depuis l'« Internet » simulé avec une adresse source choisie :
# 0 = la cible a répondu (connexion établie, ou refus « port fermé » : le paquet a bien traversé),
# 1 = aucune réponse en 3 s (paquet jeté en route : c'est ce que fait le blocage par pays)
tcp() { $NET python3 -c 'import socket,sys
s=socket.socket(); s.settimeout(3); s.bind((sys.argv[1],0))
try: s.connect((sys.argv[2],int(sys.argv[3]))); print(0)
except ConnectionRefusedError: print(0)
except OSError: print(1)' "$1" "$2" "$3" 2>/dev/null || echo 1; }
pol() { echo "$1" > "$IANPF_PAYS_CONF"; $AGENT appliquer > "$T/sortie" 2>&1; local e=$?; $BOX conntrack -F >/dev/null 2>&1; return $e; }
compteur() { $BOX nft -j list counter inet ianpf_pays "$1" 2>/dev/null | python3 -c 'import json,sys
print(next((o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o), 0))' 2>/dev/null || echo 0; }
empreinte() { $BOX nft list table "$@" 2>/dev/null | sed -E 's/packets [0-9]+ bytes [0-9]+//' | md5sum | cut -c1-12; }
CH_IANPF=$( { $BOX nft list chain inet ianpf filtre; $BOX nft list chain inet ianpf box; $BOX nft list chain bridge ianpf entree; } 2>/dev/null | sed -E 's/packets [0-9]+ bytes [0-9]+//' | md5sum | cut -c1-12)

# --- base d'essai
cat > "$T/essai.csv" <<'CSV'
192.0.2.0,192.0.2.255,FR
198.51.100.25,198.51.100.25,XB
198.51.100.50,198.51.100.50,XA
198.51.100.80,198.51.100.80,XA
203.0.113.0,203.0.113.255,XC
2001:db8:80::,2001:db8:80:ffff:ffff:ffff:ffff:ffff,XA
CSV
echo '{"actif": false}' > "$IANPF_PAYS_CONF"
$AGENT importer "$T/essai.csv" --essai > "$T/sortie" 2>&1; e=$?
r P0 "Base d'essai locale (6 plages, pays fictifs XA/XB)" "acceptée" "$(tail -1 "$T/sortie" | cut -c1-90 | tr '|' '/')" $e

# --- rien de choisi : aucune règle
pol '{"actif": false}'
$BOX nft list table inet ianpf_pays >/dev/null 2>&1; a=$?
r P1 "Rien de choisi" "aucune table ianpf_pays" "$([ $a = 0 ] && echo table présente || echo aucune table)" $([ $a != 0 ]; echo $?)
c=$(web); r P2 "PC → site (XA) sans règle" "page reçue" "HTTP $c" $([ "$c" = 200 ]; echo $?)
# P15B-PAYS (10/12/2026) : au passage 15 bis, P3 (UN seul essai de 3 s, premier contact de .50 après preuve-systeme)
# a échoué alors que le même trajet était joignable 25 s plus tard (O3), sans aucune table ianpf_pays ; E2 et O3,
# observés corrects, étaient notés en échec faute de témoin, et rien ne permettait d'en établir la cause.
# Le témoin est une condition POSITIVE (prérequis de E2/O3) : jusqu'à 3 essais, nombre d'essais affiché ; au premier
# échec, état du moment gardé (règles nft de la box, connexions suivies, routes et voisins, décisions CrowdSec) dans
# diag-P3.txt. Rien n'est affaibli : P3b exige toujours le PREMIER essai (un trajet sans règle qui perd sa première
# connexion reste un échec, cause à lire dans diag-P3.txt) ; les refus (E2, O1…) restent jugés sur UN essai.
diag_temoin() {
  { echo "== $(date '+%F %T') témoin .50 -> 10.99.0.30:80 injoignable (essai $1)"
    ip -n rp-net -br addr; ip -n rp-net route; ip -n rp-net neigh; ip -n rp-fai route 2>/dev/null; ip -n rp-box neigh
    # P17R : port du serveur connu du pont ? (sinon le SYN est inondé : clones jetés par la file de l'inspection)
    echo "-- voisins de la Freebox (rp-fai)"; ip -n rp-fai neigh 2>/dev/null
    echo "-- pont : $($BOX ip -d link show br-rp 2>/dev/null | grep -o 'ageing_time [0-9]*') ; adresses apprises :"
    $BOX bridge fdb show br br-rp 2>/dev/null | grep -v permanent
    $BOX conntrack -L 2>/dev/null | grep -a '198.51.100.50' | head -20
    command -v cscli >/dev/null && cscli decisions list --ip 198.51.100.50 -o raw 2>&1 | head -5
    $BOX nft list ruleset 2>&1; } >> "$T/diag-P3.txt" 2>&1
}
b50=1; n50=0
for n50 in 1 2 3; do b50=$(tcp 198.51.100.50 10.99.0.30 80); [ "$b50" = 0 ] && break; diag_temoin "$n50"; sleep 1; done
r P3 "Témoin : Internet .50 → serveur web (sans règle)" "joignable"   "$([ $b50 = 0 ] && echo "joignable (essai $n50/3)" || echo "injoignable après 3 essais (diag-P3.txt)")" $b50
r P3b "Témoin : première connexion de .50 (sans règle)" "joignable du premier coup"   "$([ $b50 = 0 ] && [ "$n50" = 1 ] && echo "oui" || echo "non (essai ${n50}/3, diag-P3.txt)")" $([ $b50 = 0 ] && [ "$n50" = 1 ]; echo $?)

# --- sortant
pol '{"actif": true, "sortant": {"bloques": ["XA"], "journal": true}}'; e=$?
r S0 "Appliquer « bloquer le sortant vers XA »" "chargé" "$(tail -1 "$T/sortie" | cut -c1-80 | tr '|' '/')" $e
c=$(web); r S1 "PC → site du pays XA" "refusé" "HTTP $c" $([ "$c" = 000 ]; echo $?)
n=$(compteur s_XA); r S2 "Compteur du pays XA (sortant)" "≥ 1" "$n" $([ "$n" -ge 1 ]; echo $?)
$BOX nft list chain inet ianpf_pays sortant4 | grep -q 'log prefix "ianpf-pays XA '; l=$?
r S3 "Journal des refus (préfixe ianpf-pays XA)" "règle de journal présente" "$([ $l = 0 ] && echo oui || echo non)" $l
$PC ping -c2 -W1 198.51.100.25 >/dev/null 2>&1; p=$?
r S4 "PC → pays non choisi (XB)" "passe" "$([ $p = 0 ] && echo passe || echo bloqué)" $p
$PC ping -c2 -W1 10.99.0.254 >/dev/null 2>&1; p=$?
r S5 "PC → passerelle (jamais concernée)" "passe" "$([ $p = 0 ] && echo passe || echo bloqué)" $p
/opt/ianpf/bin/ianpf-pays verifier > "$T/verif" 2>&1; v=$?
r S6 "Repères du pont présents, aucun crochet output" "vérification OK" "$(tr '\n' ' ' < "$T/verif" | cut -c1-100 | tr '|' '/')" $v

# --- liste blanche prioritaire
pol '{"actif": true, "sortant": {"bloques": ["XA"]}, "liste_blanche": ["198.51.100.80"]}'
c=$(web); r B1 "Site XA en liste blanche" "page reçue (la liste blanche prime)" "HTTP $c" $([ "$c" = 200 ]; echo $?)
n=$(compteur blanche_sortant); r B2 "Compteur de la liste blanche" "≥ 1" "$n" $([ "$n" -ge 1 ]; echo $?)

# --- entrant
pol '{"actif": true, "entrant": {"bloques": ["XA"]}}'
t=$(tcp 198.51.100.50 10.99.0.1 25)
r E1 "Internet XA (.50) → box (port 25)" "refusé" "$([ $t = 0 ] && echo joignable || echo bloquée)" $([ $t != 0 ]; echo $?)
t=$(tcp 198.51.100.50 10.99.0.30 80)
r E2 "Internet XA (.50) → serveur web (redirection de port)" "refusé" "$([ $t = 0 ] && echo joignable || echo bloquée)$([ $b50 = 0 ] || echo ' — non jugé : témoin P3 absent')" $([ $b50 = 0 ] && [ $t != 0 ]; echo $?)
t=$(tcp 198.51.100.25 10.99.0.30 80)
r E3 "Internet XB (.25) → serveur web" "accepté" "$([ $t = 0 ] && echo joignable || echo bloquée)" $t
c=$(web); r E4 "Entrant seul : PC → site XA" "page reçue (sortant non touché)" "HTTP $c" $([ "$c" = 200 ]; echo $?)
n=$(compteur e_XA); r E5 "Compteur du pays XA (entrant)" "≥ 1" "$n" $([ "$n" -ge 1 ]; echo $?)

# --- « seulement » : le service 25 n'accepte que XB
pol '{"actif": true, "entrant": {"seulement": ["XB"], "services": ["tcp/25"]}}'
t=$(tcp 198.51.100.50 10.99.0.1 25)
r O1 "Port 25 réservé à XB : connexion depuis XA" "refusée" "$([ $t = 0 ] && echo joignable || echo bloquée)" $([ $t != 0 ]; echo $?)
t=$(tcp 198.51.100.25 10.99.0.1 25)
r O2 "Port 25 réservé à XB : connexion depuis XB" "acceptée" "$([ $t = 0 ] && echo joignable || echo bloquée)" $t
t=$(tcp 198.51.100.50 10.99.0.30 80)
r O3 "Autre service (web) depuis XA" "non concerné" "$([ $t = 0 ] && echo joignable || echo bloquée)$([ $b50 = 0 ] || echo ' — non jugé : témoin P3 absent')" $([ $b50 = 0 ] && [ $t = 0 ]; echo $?)

# --- base invalide : refusée, rien ne change
AVANT=$(empreinte inet ianpf_pays); SHA=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["sha256"][:12])' "$IANPF_PAYS_DIR/actuelle/meta.json")
printf '1.2.3.4,1.2.3.0,XA\nn importe quoi\n' > "$T/mauvaise.csv"
$AGENT importer "$T/mauvaise.csv" --essai > "$T/sortie" 2>&1; e=$?
# MAJ-FAUX-VERTS (10/12/2026) : un refus n'est jugé que si son objet existe (importeur présent, base écrite), sinon ÉCHEC
pq() { [ -f /opt/ianpf/agent/ianpf_pays.py ] && [ -s "$1" ]; }
if pq "$T/mauvaise.csv"; then r I1 "Base illisible (plage à l'envers, ligne de texte)" "refusée" "$(tail -1 "$T/sortie" | cut -c1-60)" $([ $e != 0 ]; echo $?)
else r I1 "Base illisible (plage à l'envers, ligne de texte)" "refusée" "prérequis absent : importeur ou base à refuser" 1; fi
printf '198.51.100.0,198.51.100.255,XA\n198.51.100.80,198.51.100.80,XB\n' > "$T/chevauche.csv"
$AGENT importer "$T/chevauche.csv" --essai > "$T/sortie" 2>&1; e=$?
if pq "$T/chevauche.csv"; then r I2 "Base à plages chevauchantes" "refusée" "$(tail -1 "$T/sortie" | cut -c1-60)" $([ $e != 0 ]; echo $?)
else r I2 "Base à plages chevauchantes" "refusée" "prérequis absent : importeur ou base à refuser" 1; fi
head -c 300000 /dev/urandom | gzip > "$T/bruit.csv.gz"
$AGENT importer "$T/bruit.csv.gz" --essai > "$T/sortie" 2>&1; e=$?
if pq "$T/bruit.csv.gz"; then r I3 "Fichier compressé rempli de bruit" "refusé" "$(tail -1 "$T/sortie" | cut -c1-60)" $([ $e != 0 ]; echo $?)
else r I3 "Fichier compressé rempli de bruit" "refusé" "prérequis absent : importeur ou base à refuser" 1; fi
APRES=$(empreinte inet ianpf_pays); SHA2=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["sha256"][:12])' "$IANPF_PAYS_DIR/actuelle/meta.json")
r I4 "Après les refus" "règles et base inchangées" "règles $AVANT→$APRES, base $SHA→$SHA2" $([ "$AVANT" = "$APRES" ] && [ "$SHA" = "$SHA2" ]; echo $?)
t=$(tcp 198.51.100.25 10.99.0.1 25)
r I5 "Pare-feu toujours en service après les refus" "XB accepté sur le port 25" "$([ $t = 0 ] && echo joignable || echo bloquée)" $t

# --- retrait propre
$AGENT retirer > "$T/sortie" 2>&1
$BOX nft list table inet ianpf_pays >/dev/null 2>&1; a=$?
r R1 "Retrait" "table ianpf_pays absente" "$([ $a = 0 ] && echo présente || echo absente)" $([ $a != 0 ]; echo $?)
c=$(web); r R2 "Après retrait : PC → site XA" "page reçue" "HTTP $c" $([ "$c" = 200 ]; echo $?)
t=$(tcp 198.51.100.50 10.99.0.1 25)
r R3 "Après retrait : Internet XA → box port 25" "accepté" "$([ $t = 0 ] && echo joignable || echo bloquée)" $t
CH2=$( { $BOX nft list chain inet ianpf filtre; $BOX nft list chain inet ianpf box; $BOX nft list chain bridge ianpf entree; } 2>/dev/null | sed -E 's/packets [0-9]+ bytes [0-9]+//' | md5sum | cut -c1-12)
r R4 "Tables du pare-feu (inet ianpf, bridge ianpf)" "jamais modifiées" "$CH_IANPF → $CH2" $([ "$CH_IANPF" = "$CH2" ]; echo $?)
$BOX nft list ruleset | grep -q ianpf_pays; g=$?
r R5 "Aucune trace « ianpf_pays » dans le jeu de règles" "aucune" "$([ $g = 0 ] && echo trace || echo aucune)" $([ $g != 0 ]; echo $?)

echo; echo "Preuves pays : $OK ✅ / $KO ❌  →  $OUT"
if [ $COMPLET = oui ]; then
  echo "Relance des preuves générales (aucune règle de pays chargée)…"
  /opt/ianpf/banc/preuves.sh
fi
[ $KO = 0 ]
