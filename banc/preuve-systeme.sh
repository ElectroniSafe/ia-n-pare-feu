#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves de la brique « Système » (agent/ianpf_systeme.py) sur le banc isolé :
#   J. journaux distants : un récepteur syslog de TEST dans rp-net (198.51.100.31, banc/recepteur-syslog.py)
#      reçoit les événements en UDP, en TCP (trames octet-counted) et en TLS (autorité d'essai du banc) ;
#      format RFC 5424, pseudonymisation, catégories, refus d'un serveur TLS au mauvais nom, coupure ;
#   N. agent SNMP : SNMPv3 authPriv interrogé avec succès depuis le PC du banc ; refus en v2c, avec un
#      mauvais mot de passe, sans chiffrement, depuis « Internet », hors de la vue ; écoute sur l'adresse
#      de gestion seule ;
#   D. DNS dynamique : faux fournisseur HTTPS dans rp-net (198.51.100.70:8443, banc/faux-ddns.py) qui reçoit
#      la mise à jour UNE seule fois tant que l'adresse ne change pas, puis une fois au changement ;
#      redirection jamais suivie ; jeton jamais journalisé ;
#   L. certificat : serveur ACME d'essai pebble (licence MIT) + pebble-challtestsrv dans rp-net, défi DNS-01
#      par le faux DuckDNS, s'ils sont installables ; SINON émission SIMULÉE (certbot simulé signé par
#      l'autorité du banc) : pose du certificat, interface redémarrée, repli auto-signé en cas d'échec ;
#   R. rapports : rapport généré, lisible (français + langue de l'interface), aucune adresse IP seule,
#      PDF si WeasyPrint est présent, conservation limitée à 12, remise du courriel à Postfix.
# Rien de la configuration de la box n'est gardé : systeme.json, secrets et certificat de l'interface
# sont sauvegardés au début et remis à la fin (trap), puis toutes les fonctions sont recoupées.
# Usage : sudo /opt/ianpf/banc/preuve-systeme.sh [fichier-résultat.md]
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
[ -n "${NETNS:-}" ] && ip netns list | grep -q "^$NETNS\b" || { echo "Banc non monté (ianpf-banc.sh up)."; exit 1; }
for n in rp-net rp-pc; do ip netns list | grep -q "^$n\b" || { echo "Banc incomplet ($n absent)."; exit 1; }; done
A=/opt/ianpf/agent/ianpf_systeme.py
[ -f "$A" ] || { echo "$A absent : réinstaller la version (install.sh) avec la brique Système."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-systeme.md}
R=/run/ianpf-banc-systeme
PKI=$R/pki
NET="ip netns exec rp-net"; PC="ip netns exec rp-pc"; BOX="ip netns exec $NETNS"
IPSYS=198.51.100.31; IPDDNS=198.51.100.70; NOMSYS=syslog.banc-ianpf.test
JETON="jeton-banc-$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')"
OK=0; KO=0; NP=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
np() { NP=$((NP+1)); echo "| $1 | $2 | $3 | NON PROUVÉ : $4 | ⚪ |" >> "$OUT"; echo "⚪ $1 $2 → non prouvé : $4"; }

# --- paquets du banc (production : voir docs/SYSTEME.md, lignes à ajouter à install.sh)
manque=""
command -v rsyslogd >/dev/null || manque="$manque rsyslog"
[ -e /usr/lib/x86_64-linux-gnu/rsyslog/lmnsd_gtls.so ] || ls /usr/lib/*/rsyslog/lmnsd_gtls.so >/dev/null 2>&1 || manque="$manque rsyslog-gnutls"
command -v snmpd >/dev/null || manque="$manque snmpd"
command -v snmpget >/dev/null || manque="$manque snmp"
command -v certbot >/dev/null || manque="$manque certbot"
if [ -n "$manque" ]; then
  echo "Installation (banc) :$manque"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends $manque >/dev/null || echo "  !! apt-get :$manque"
fi
systemctl disable --now snmpd >/dev/null 2>&1 || true     # jamais le snmpd de la distribution : seulement ianpf-snmpd
command -v pebble >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends pebble >/dev/null 2>&1 || true

# --- sauvegarde de l'état de la box, remise à la fin quoi qu'il arrive
# audit I5 : copie d'un essai INTERROMPU (contient des copies de secrets du banc) : effacée avant de recommencer
find /var/lib/ianpf -maxdepth 1 -type d -name '.preuve-systeme.*' -mmin +120 -exec rm -rf {} + 2>/dev/null
SAUV=$(mktemp -d /var/lib/ianpf/.preuve-systeme.XXXXXX)
for f in /etc/ianpf/systeme.json /etc/ianpf/tls/cert.pem /etc/ianpf/tls/cle.pem; do [ -e "$f" ] && cp -a "$f" "$SAUV/"; done
[ -d /etc/ianpf/secrets ] && cp -a /etc/ianpf/secrets "$SAUV/secrets"
[ -d /etc/ianpf/tls/autosigne ] && touch "$SAUV/autosigne-existait"
[ -d /etc/ianpf/acme ] && cp -a /etc/ianpf/acme "$SAUV/acme"
ls /var/lib/ianpf/rapports/ 2>/dev/null > "$SAUV/rapports-avant"
PIDS=""
nettoyer() {
  set +e
  for p in $PIDS; do kill "$p" 2>/dev/null; done
  pkill -f "$R/" 2>/dev/null
  if [ -e "$SAUV/systeme.json" ]; then cp -a "$SAUV/systeme.json" /etc/ianpf/systeme.json; else rm -f /etc/ianpf/systeme.json; fi
  rm -rf /etc/ianpf/secrets; [ -d "$SAUV/secrets" ] && cp -a "$SAUV/secrets" /etc/ianpf/secrets
  rm -rf /etc/ianpf/acme; [ -d "$SAUV/acme" ] && cp -a "$SAUV/acme" /etc/ianpf/acme
  # l'unité « appliquer » recoupe tout ce que l'essai a activé (retour au certificat auto-signé compris)
  systemctl start ianpf-systeme-appliquer.service
  systemctl start ianpf-certificat.service 2>/dev/null
  if [ -e "$SAUV/cert.pem" ]; then
    cp -a "$SAUV/cert.pem" /etc/ianpf/tls/cert.pem; cp -a "$SAUV/cle.pem" /etc/ianpf/tls/cle.pem
    [ -e "$SAUV/autosigne-existait" ] || rm -rf /etc/ianpf/tls/autosigne
    systemctl restart ianpf-ui
  fi
  rm -f /var/lib/ianpf/systeme/banc-ca.pem
  for f in /var/lib/ianpf/rapports/*; do [ -e "$f" ] && ! grep -qxF "$(basename "$f")" "$SAUV/rapports-avant" && rm -f "$f"; done
  for a in $IPSYS $IPDDNS; do ip -n rp-net addr del $a/24 dev net0 2>/dev/null; done
  garder_journaux "$R"; rm -rf "$R" "$SAUV"
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger nettoyer   # P19 : EXIT, INT, TERM ; descendants tués
rm -rf "$R"; mkdir -p "$PKI" "$R/syslog" "$R/ddns"; chmod 700 "$R"

# --- autorité d'essai du banc (extensions complètes : Python 3.13+ vérifie en mode X.509 strict)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Autorite essai banc IA-N" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -keyout $PKI/ca.key -out $PKI/ca.pem >/dev/null 2>&1
signer() {   # signer NOM SAN
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -keyout $PKI/$1.key -out $PKI/$1.csr >/dev/null 2>&1
  printf 'subjectAltName=%s\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$2" > $PKI/$1.ext
  openssl x509 -req -in $PKI/$1.csr -CA $PKI/ca.pem -CAkey $PKI/ca.key -set_serial 0x$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n') \
    -days 2 -extfile $PKI/$1.ext -out $PKI/$1.pem >/dev/null 2>&1
}
signer $NOMSYS "DNS:$NOMSYS,IP:$IPSYS"
signer ddns "IP:$IPDDNS"
mkdir -p /var/lib/ianpf/systeme; install -m 600 $PKI/ca.pem /var/lib/ianpf/systeme/banc-ca.pem
for a in $IPSYS $IPDDNS; do ip -n rp-net addr add $a/24 dev net0 2>/dev/null; done

# --- outils
enregistrer() { python3 -I -B - "$1" "$2" <<'EOF'
import json, sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_systeme as S
try:
    S.enregistrer(sys.argv[1], json.loads(sys.argv[2])); print("ok")
except S.Refus as e:
    print(e.code)
EOF
}
banc_cfg() {   # adresses d'essai (prises en compte seulement si MODE=banc)
  python3 -I -B - "$1" "$2" <<'EOF'
import json, sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_systeme as S
c = S.conf(); c["banc"] = {"url": sys.argv[1], "acme": sys.argv[2]}
S.ecrire_json(S.CONF, c, 0o600)
EOF
}
appliquer() { systemctl start ianpf-systeme-appliquer.service; sleep 3; }
evt() { python3 -I -B -c "import sys; sys.path.insert(0, '/opt/ianpf/agent'); import ianpf_commun as C
C.evenement('critique', sys.argv[1], sys.argv[2], 'msg.alerte', sig=sys.argv[3])   # clé traduite « {sig} » : la marque est dans le texte envoyé (les paramètres bruts ne le sont jamais)" "$@" >/dev/null; }
attendre() {   # attendre FICHIER MOTIF SECONDES
  for _i in $(seq 1 $(( $3 * 2 ))); do grep -qs -- "$2" "$1" && return 0; sleep 0.5; done; return 1; }
# [!-~] (ASCII imprimable de la RFC 5424) : plage valable seulement en locale C (en fr_FR.UTF-8, grep ne la reconnaît pas)
RE5424='^<[0-9]{1,3}>1 [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{12}Z [!-~]+ ianpf - [!-~]+ \[ianpf@32473 [^]]*\] \{.*\}$'

# --- unités de la brique (une seule fois ; install.sh le fait en production)
python3 -I -B "$A" installer-unites >/dev/null || { echo "installer-unites a échoué"; exit 1; }

# ================================================================== J. journaux distants
$NET python3 -I /opt/ianpf/banc/recepteur-syslog.py "$R/syslog" $IPSYS $PKI/$NOMSYS.pem $PKI/$NOMSYS.key </dev/null >/dev/null 2>&1 &
PIDS="$PIDS $!"; sleep 1
e=$(enregistrer syslog '{"actif": true, "hote": "8.8.8.8", "transport": "udp", "port": "514", "categories": ["securite"], "suricata": false, "pseudonymiser": true, "nom_tls": "", "ca": ""}')
r J0 "Serveur syslog en clair vers Internet" "refusé" "$e" $([ "$e" = clair_internet ]; echo $?)
e=$(enregistrer syslog '{"actif": true, "hote": "10.99.0.1", "transport": "udp", "port": "514", "categories": ["securite"], "suricata": false, "pseudonymiser": true, "nom_tls": "", "ca": ""}')
r J1 "Serveur syslog = la box elle-même" "refusé" "$e" $([ "$e" = adresse ]; echo $?)
for tr in udp tcp; do
  e=$(enregistrer syslog "{\"actif\": true, \"hote\": \"$IPSYS\", \"transport\": \"$tr\", \"port\": \"514\", \"categories\": [\"securite\", \"systeme\"], \"suricata\": false, \"pseudonymiser\": true, \"nom_tls\": \"\", \"ca\": \"\"}")
  appliquer
  M="preuve-$tr-$RANDOM"; evt rancon 10.99.0.10 "$M"
  if attendre "$R/syslog/$tr.log" "$M" 20; then
    l=$(grep -- "$M" "$R/syslog/$tr.log" | tail -1)
    f=$(LC_ALL=C grep -Eq "$RE5424" <<<"$l" && echo "RFC 5424" || echo "format inattendu")
    p=$(grep -q '10\.99\.0\.10' <<<"$l" && echo "adresse en clair" || echo "machine pseudonymisée")
    r J2-$tr "Événement « sécurité » envoyé en ${tr^^}" "reçu, RFC 5424, pseudonymisé" "reçu, $f, $p ($(cut -c1-60 <<<"$l")…)" \
      $([ "$f" = "RFC 5424" ] && [ "$p" = "machine pseudonymisée" ]; echo $?)
  else
    r J2-$tr "Événement « sécurité » envoyé en ${tr^^}" "reçu" "rien reçu en 20 s ($e)" 1
  fi
done
M="preuve-admin-$RANDOM"; evt admin 10.99.0.10 "$M"; sleep 8
n=$(grep -c -- "$M" "$R/syslog/"*.log 2>/dev/null | awk -F: '{s+=$2} END{print s+0}')
r J3 "Catégorie non choisie (administration)" "rien envoyé" "$n message(s)" $([ "$n" = 0 ]; echo $?)
CA=$(python3 -c "import json,sys; print(json.dumps(open(sys.argv[1]).read()))" $PKI/ca.pem)
e=$(enregistrer syslog "{\"actif\": true, \"hote\": \"$IPSYS\", \"transport\": \"tls\", \"port\": \"6514\", \"categories\": [\"securite\"], \"suricata\": false, \"pseudonymiser\": true, \"nom_tls\": \"$NOMSYS\", \"ca\": $CA}")
appliquer
M="preuve-tls-$RANDOM"; evt rancon 10.99.0.10 "$M"
if attendre "$R/syslog/tls.log" "$M" 30; then
  s=$(tail -1 "$R/syslog/tls-sessions.log" 2>/dev/null)
  r J4 "Envoi chiffré TLS (RFC 5425), serveur vérifié par son nom" "reçu en TLS" "reçu ($s), $(grep -- "$M" "$R/syslog/tls.log" | LC_ALL=C grep -Eq "$RE5424" && echo RFC 5424)" 0
else
  r J4 "Envoi chiffré TLS (RFC 5425), serveur vérifié par son nom" "reçu en TLS" "rien reçu en 30 s ($e ; $(systemctl is-active ianpf-syslog))" 1
fi
e=$(enregistrer syslog "{\"actif\": true, \"hote\": \"$IPSYS\", \"transport\": \"tls\", \"port\": \"6514\", \"categories\": [\"securite\"], \"suricata\": false, \"pseudonymiser\": true, \"nom_tls\": \"autre.banc-ianpf.test\", \"ca\": \"\"}")
appliquer
M="preuve-tlsfaux-$RANDOM"; evt rancon 10.99.0.10 "$M"; sleep 15
r J5 "TLS : certificat du serveur au mauvais nom" "rien envoyé" "$(grep -c -- "$M" "$R/syslog/tls.log" 2>/dev/null || echo 0) message(s)" $(! grep -q -- "$M" "$R/syslog/tls.log" 2>/dev/null; echo $?)
e=$(enregistrer syslog '{"actif": false, "hote": "", "transport": "tls", "port": "6514", "categories": ["securite"], "suricata": false, "pseudonymiser": true, "nom_tls": "", "ca": ""}')
appliquer
reste=$(ls /var/lib/ianpf/syslog-file /var/log/ianpf/syslog-distant.log 2>/dev/null | wc -l)
r J6 "Fonction coupée" "services arrêtés, file d'attente effacée" "relais $(systemctl is-active ianpf-syslog-relais), envoi $(systemctl is-active ianpf-syslog), $reste fichier(s) restant(s)" \
  $([ "$(systemctl is-active ianpf-syslog)" != active ] && [ "$reste" = 0 ]; echo $?)

# ================================================================== N. agent SNMP
e=$(enregistrer snmp '{"actif": true, "adresse": "10.99.0.1", "reseau_admin": "0.0.0.0/0", "utilisateur": "", "lieu": "", "contact": ""}')
r N0 "Réseau d'administration « tout le monde »" "refusé" "$e" $([ "$e" = reseau ]; echo $?)
e=$(enregistrer snmp '{"actif": true, "adresse": "10.99.0.1", "reseau_admin": "10.99.0.0/24", "utilisateur": "", "lieu": "Banc", "contact": ""}')
appliquer; sleep 2
O_DESCR=.1.3.6.1.2.1.1.1.0; O_IFDESCR=.1.3.6.1.2.1.2.2.1.2; O_LOAD=.1.3.6.1.4.1.2021.10.1.3.1
O_HORS1=.1.3.6.1.2.1.4.1.0; O_HORS2=.1.3.6.1.2.1.25.1.1.0   # IP-MIB ipForwarding, HOST-RESOURCES hrSystemUptime
U=ianpf-supervision; AU=$(cat /etc/ianpf/secrets/snmp-auth 2>/dev/null); PR=$(cat /etc/ianpf/secrets/snmp-priv 2>/dev/null)
dr=$(stat -c '%a %U' /etc/ianpf/secrets/snmp-auth /etc/ianpf/secrets/snmp-priv /etc/ianpf/snmp/snmpd.conf 2>/dev/null | sort -u | tr '\n' ' ')
r N1 "Secrets créés par la box" "fichiers 600 root" "$dr" $([ "$dr" = "600 root " ]; echo $?)
o=$($PC timeout 15 snmpget -On -v3 -l authPriv -u $U -a SHA-256 -A "$AU" -x AES -X "$PR" -t 2 -r 1 10.99.0.1 $O_DESCR 2>&1)
r N2 "SNMPv3 authPriv, bons identifiants, depuis le PC" "réponse" "$(head -1 <<<"$o" | cut -c1-80)" $(grep -q "IA-N Pare-feu" <<<"$o"; echo $?)
o=$($PC timeout 15 snmpwalk -On -v3 -l authPriv -u $U -a SHA-256 -A "$AU" -x AES -X "$PR" -t 2 -r 1 10.99.0.1 $O_IFDESCR 2>&1 | grep -c "STRING")
o2=$($PC timeout 15 snmpget -On -v3 -l authPriv -u $U -a SHA-256 -A "$AU" -x AES -X "$PR" -t 2 -r 1 10.99.0.1 $O_LOAD 2>&1)
r N3 "Vue : interfaces et charge lisibles" "lues" "$o interface(s), charge : $(cut -c1-50 <<<"$o2")" $([ "$o" -ge 1 ] && grep -q "= STRING" <<<"$o2"; echo $?)
o=$($PC timeout 15 snmpget -On -v3 -l authPriv -u $U -a SHA-256 -A "$AU" -x AES -X "$PR" -t 2 -r 1 10.99.0.1 $O_HORS1 $O_HORS2 2>&1)
r N4 "Hors de la vue (IP-MIB, HOST-RESOURCES)" "« No Such Object »" "$(tr '\n' ' ' <<<"$o" | cut -c1-90)" $([ "$(grep -c 'No Such' <<<"$o")" = 2 ]; echo $?)
o=$($PC timeout 15 snmpget -On -v2c -c public -t 2 -r 1 10.99.0.1 $O_DESCR 2>&1)
r N5 "SNMPv2c (communauté « public »)" "aucune réponse" "$(head -1 <<<"$o" | cut -c1-60)" $(grep -qi "timeout" <<<"$o"; echo $?)
o=$($PC timeout 15 snmpget -On -v3 -l authPriv -u $U -a SHA-256 -A "mauvais-mot-de-passe-123" -x AES -X "$PR" -t 2 -r 1 10.99.0.1 $O_DESCR 2>&1)
r N6 "SNMPv3, mauvais mot de passe" "refusé" "$(head -1 <<<"$o" | cut -c1-70)" $(! grep -q "IA-N Pare-feu" <<<"$o"; echo $?)
o=$($PC timeout 15 snmpget -On -v3 -l authNoPriv -u $U -a SHA-256 -A "$AU" -t 2 -r 1 10.99.0.1 $O_DESCR 2>&1)
r N7 "SNMPv3 sans chiffrement (authNoPriv)" "refusé" "$(head -1 <<<"$o" | cut -c1-70)" $(! grep -q "IA-N Pare-feu" <<<"$o"; echo $?)
o=$($NET timeout 15 snmpget -On -v3 -l authPriv -u $U -a SHA-256 -A "$AU" -x AES -X "$PR" -t 2 -r 1 10.99.0.1 $O_DESCR 2>&1)
r N8 "Bons identifiants, mais depuis Internet (rp-net)" "aucune réponse" "$(head -1 <<<"$o" | cut -c1-60)" $(! grep -q "IA-N Pare-feu" <<<"$o"; echo $?)
ec=$($BOX ss -Hlun 'sport = :161' | awk '{print $4}' | sort -u | tr '\n' ' ')
r N9 "Écoute" "10.99.0.1:161 seulement" "$ec" $([ "$ec" = "10.99.0.1:161 " ]; echo $?)
rg=$($BOX nft list chain inet ianpf box | grep -c 'ip saddr 10.99.0.0/24 ip daddr 10.99.0.1 udp dport 161 accept')
r N10 "Règle du pare-feu (chaîne « box »)" "1 règle restreinte" "$rg" $([ "$rg" = 1 ]; echo $?)
enregistrer snmp '{"actif": false, "adresse": "10.99.0.1", "reseau_admin": "10.99.0.0/24", "utilisateur": "", "lieu": "", "contact": ""}' >/dev/null
appliquer
o=$($PC timeout 15 snmpget -On -v3 -l authPriv -u $U -a SHA-256 -A "$AU" -x AES -X "$PR" -t 2 -r 1 10.99.0.1 $O_DESCR 2>&1)
rg=$($BOX nft list chain inet ianpf box | grep -c 'udp dport 161')
r N11 "Fonction coupée" "plus de réponse, règle retirée" "$(head -1 <<<"$o" | cut -c1-40), $rg règle(s)" $(! grep -q "IA-N Pare-feu" <<<"$o" && [ "$rg" = 0 ]; echo $?)

# ================================================================== D. DNS dynamique
echo 203.0.113.7 > "$R/ddns/ip"
$NET python3 -I /opt/ianpf/banc/faux-ddns.py "$R/ddns" $IPDDNS 8443 $PKI/ddns.pem $PKI/ddns.key "$JETON" </dev/null >/dev/null 2>&1 &
PIDS="$PIDS $!"; sleep 1
banc_cfg "https://$IPDDNS:8443" "https://$IPDDNS:14000/dir"
e=$(enregistrer ddns "{\"actif\": true, \"fournisseur\": \"duckdns\", \"nom\": \"ma-boite\", \"detection\": \"banc\", \"secret\": \"$JETON\"}")
r D0 "Fournisseur hors UE sans accord coché" "refusé" "$e" $([ "$e" = hors_ue ]; echo $?)
e=$(enregistrer ddns "{\"actif\": true, \"fournisseur\": \"duckdns\", \"nom\": \"ma-boite\", \"detection\": \"banc\", \"secret\": \"$JETON\", \"hors_ue\": \"oui\"}")
appliquer; sleep 5
for _i in 1 2; do systemctl start ianpf-ddns.service; done
n=$(grep -c . "$R/ddns/maj.log" 2>/dev/null || echo 0)
r D1 "Activation puis 2 vérifications, adresse inchangée" "1 seule mise à jour" "$n mise(s) à jour reçue(s)" $([ "$n" = 1 ]; echo $?)
ip1=$(tail -1 "$R/ddns/maj.log" 2>/dev/null | python3 -c "import json,sys; d=json.loads(sys.stdin.read() or '{}'); print(d.get('domains'), d.get('ip'), d.get('source'))")
r D2 "Contenu de la mise à jour" "ma-boite 203.0.113.7, depuis la box" "$ip1" $([ "$ip1" = "ma-boite 203.0.113.7 10.99.0.1" ]; echo $?)
echo 203.0.113.99 > "$R/ddns/ip"
for _i in 1 2 3; do systemctl start ianpf-ddns.service; done
n=$(grep -c . "$R/ddns/maj.log"); ip2=$(tail -1 "$R/ddns/maj.log" | python3 -c "import json,sys; print(json.load(sys.stdin).get('ip'))")
r D3 "L'adresse change, puis 3 vérifications" "1 mise à jour de plus (2 au total)" "$n au total, dernière $ip2" $([ "$n" = 2 ] && [ "$ip2" = 203.0.113.99 ]; echo $?)
touch "$R/ddns/redirection"; echo 203.0.113.100 > "$R/ddns/ip"
# Passage 10 (10/12/2026) : un changement d'adresse n'est envoyé qu'après DEUX lectures concordantes (anti-rebond du
# produit : « a_confirmer » puis « maj », comme D3). D4 ne lançait qu'UNE vérification : « a_confirmer » à 21:55:56,
# fournisseur jamais contacté. Deux vérifications, comme D3 ; même attendu.
for _i in 1 2; do systemctl start ianpf-ddns.service; done
red=$(grep -c . "$R/ddns/redirections.log" 2>/dev/null || echo 0)
et=$(python3 -c "import json; print(json.load(open('/var/lib/ianpf/systeme/etat-ddns.json')).get('erreur', ''))")
r D4 "Réponse 302 (redirection) du fournisseur" "jamais suivie, erreur notée" "$red redirection(s) reçue(s), erreur « $et », site 198.51.100.80 jamais contacté" $([ "$red" = 1 ] && [ -n "$et" ]; echo $?)
rm -f "$R/ddns/redirection"
fuite=$(grep -rl -- "$JETON" /var/lib/ianpf/evenements.jsonl /var/lib/ianpf/systeme/ /var/log/ianpf/ 2>/dev/null | wc -l)
dr=$(stat -c '%a %U' /etc/ianpf/secrets/ddns)
r D5 "Jeton du fournisseur" "fichier 600 root, absent des journaux" "$dr, présent dans $fuite fichier(s) journal" $([ "$dr" = "600 root" ] && [ "$fuite" = 0 ]; echo $?)

# ================================================================== L. certificat Let's Encrypt
AUTO_SHA=$(openssl x509 -in /etc/ianpf/tls/cert.pem -noout -fingerprint -sha256 | cut -d= -f2)
ui_sha() { echo | timeout 10 openssl s_client -connect "${UI_ECOUTE:-127.0.0.1}:${UI_PORT:-8443}" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2; }
PEBBLE=0
if command -v pebble >/dev/null && command -v pebble-challtestsrv >/dev/null && command -v certbot >/dev/null; then
  $NET pebble-challtestsrv -management 127.0.0.1:8055 -dns01 127.0.0.1:8053 -http01 "" -https01 "" -tlsalpn01 "" >"$R/challtestsrv.log" 2>&1 &
  PIDS="$PIDS $!"
  signer acme "IP:$IPDDNS"
  cat > "$R/pebble.json" <<EOF
{"pebble": {"listenAddress": "$IPDDNS:14000", "managementListenAddress": "127.0.0.1:15000",
 "certificate": "$PKI/acme.pem", "privateKey": "$PKI/acme.key", "httpPort": 5002, "tlsPort": 5001,
 "ocspResponderURL": "", "externalAccountBindingRequired": false}}
EOF
  $NET env PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 pebble -config "$R/pebble.json" -dnsserver 127.0.0.1:8053 >"$R/pebble.log" 2>&1 &
  PIDS="$PIDS $!"; sleep 3
  $NET timeout 5 bash -c "echo > /dev/tcp/$IPDDNS/14000" 2>/dev/null && PEBBLE=1
fi
if [ $PEBBLE = 1 ]; then
  e=$(enregistrer certificat '{"actif": true, "nom": "ma-boite.duckdns.org", "methode": "dns", "courriel": "", "serveur": "essai", "conditions": "oui"}')
  appliquer
  systemctl start ianpf-certificat.service
  em=$(openssl x509 -in /etc/ianpf/tls/cert.pem -noout -issuer 2>/dev/null); san=$(openssl x509 -in /etc/ianpf/tls/cert.pem -noout -ext subjectAltName 2>/dev/null | tail -1 | tr -d ' ')
  r L1 "Demande ACME (pebble), défi DNS-01 par l'API du DNS dynamique" "certificat émis et posé" "$san ; $(cut -c1-60 <<<"$em") ; TXT : $(grep -c pose "$R/ddns/txt.log" 2>/dev/null) posé(s), $(grep -c efface "$R/ddns/txt.log" 2>/dev/null) effacé(s)" \
    $(grep -qi pebble <<<"$em" && [ "$san" = "DNS:ma-boite.duckdns.org" ]; echo $?)
  sleep 4; s=$(ui_sha); c=$(openssl x509 -in /etc/ianpf/tls/cert.pem -noout -fingerprint -sha256 | cut -d= -f2)
  r L2 "Interface servie avec le nouveau certificat" "même empreinte" "${s:0:23}… / ${c:0:23}…" $([ -n "$s" ] && [ "$s" = "$c" ]; echo $?)
  r L3 "Renouvellement automatique (certbot renew)" "rien à faire avant 30 jours" "$(systemctl start ianpf-certificat.service && cat /var/lib/ianpf/systeme/etat-certificat.json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("statut"), d.get("erreur") or "sans erreur")')" \
    $(python3 -c "import json; d=json.load(open('/var/lib/ianpf/systeme/etat-certificat.json')); exit(0 if d.get('statut') == 'ok' and not d.get('erreur') else 1)"; echo $?)
  for p in $PIDS; do grep -q pebble /proc/$p/cmdline 2>/dev/null && kill $p; done; sleep 1
  enregistrer certificat '{"actif": true, "nom": "autre-nom.banc-ianpf.test", "methode": "http", "courriel": "", "serveur": "essai", "conditions": "oui"}' >/dev/null
  systemctl start ianpf-certificat.service
  MODE_L="pebble"
else
  np L1 "Demande ACME réelle (pebble)" "certificat émis" "pebble / pebble-challtestsrv / certbot non installables sur ce banc — émission SIMULÉE ci-dessous"
  cat > "$R/faux-certbot" <<EOF
#!/bin/bash
# certbot SIMULÉ (banc seulement) : signe par l'autorité d'essai un certificat pour le nom demandé (-d).
CONF=""; NOM=""; OP=""
while [ \$# -gt 0 ]; do case "\$1" in --config-dir) CONF=\$2; shift;; -d) NOM=\$2; shift;; certonly|renew) OP=\$1;; esac; shift; done
[ "\$OP" = renew ] && exit 0
[ -e $R/certbot-echec ] && exit 1
A=\$CONF/archive/ianpf; L=\$CONF/live/ianpf; mkdir -p \$A \$L
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=\$NOM" -keyout \$A/privkey1.pem -out \$A/r.csr 2>/dev/null
printf 'subjectAltName=DNS:%s\nauthorityKeyIdentifier=keyid\n' "\$NOM" > \$A/ext
openssl x509 -req -in \$A/r.csr -CA $PKI/ca.pem -CAkey $PKI/ca.key -set_serial \$RANDOM -days 90 -extfile \$A/ext -out \$A/cert1.pem 2>/dev/null
cat \$A/cert1.pem $PKI/ca.pem > \$A/fullchain1.pem
ln -sf ../../archive/ianpf/fullchain1.pem \$L/fullchain.pem; ln -sf ../../archive/ianpf/privkey1.pem \$L/privkey.pem
EOF
  chmod 700 "$R/faux-certbot"
  CB="$BOX env IANPF_CERTBOT_BANC=$R/faux-certbot IANPF_DEJA_NETNS=1 python3 -I -B $A certificat"
  e=$(enregistrer certificat '{"actif": true, "nom": "ma-boite.duckdns.org", "methode": "dns", "courriel": "", "serveur": "essai", "conditions": "oui"}')
  o=$($CB 2>&1 | tail -1)
  san=$(openssl x509 -in /etc/ianpf/tls/cert.pem -noout -ext subjectAltName 2>/dev/null | tail -1 | tr -d ' ')
  r L1s "Émission SIMULÉE : pose du certificat (liens live/ -> archive/ suivis)" "posé, auto-signé gardé" "$o ; $san ; auto-signé gardé : $([ -s /etc/ianpf/tls/autosigne/cert.pem ] && echo oui || echo non)" \
    $([ "$san" = "DNS:ma-boite.duckdns.org" ] && [ -s /etc/ianpf/tls/autosigne/cert.pem ]; echo $?)
  sleep 4; s=$(ui_sha); c=$(openssl x509 -in /etc/ianpf/tls/cert.pem -noout -fingerprint -sha256 | cut -d= -f2)
  r L2 "Interface servie avec le nouveau certificat" "même empreinte" "${s:0:23}… / ${c:0:23}…" $([ -n "$s" ] && [ "$s" = "$c" ]; echo $?)
  touch "$R/certbot-echec"
  enregistrer certificat '{"actif": true, "nom": "autre-nom.banc-ianpf.test", "methode": "http", "courriel": "", "serveur": "essai", "conditions": "oui"}' >/dev/null
  $CB >/dev/null 2>&1
  MODE_L="simulé"
fi
s=$(openssl x509 -in /etc/ianpf/tls/cert.pem -noout -fingerprint -sha256 | cut -d= -f2)
r L4 "Échec de la demande ($MODE_L, serveur ACME absent ou refus)" "retour au certificat auto-signé" "${s:0:23}… (auto-signé : ${AUTO_SHA:0:23}…)" $([ "$s" = "$AUTO_SHA" ]; echo $?)
# D-SYS-1 : plus aucune règle en tête de chaîne ; ensemble acme_ouvert vide après le défi (« --acme etat » = ferme)
pt=$($BOX nft list chain inet ianpf box | grep -cE 'ianpf-systeme acme|^[[:space:]]*tcp dport 80 accept$')
ae=$(/opt/ianpf/bin/ianpf-pare-feu --acme etat 2>/dev/null)
r L5 "Port 80 après un défi HTTP-01" "refermé : 0 règle en tête ; acme_ouvert ferme" "$pt règle(s) ; ${ae:-?}" $([ "$pt" = 0 ] && [ "$ae" = ferme ]; echo $?)

# ================================================================== R. rapports
enregistrer rapports '{"hebdo": true, "mensuel": true, "envoyer": false, "courriel": "rapport-preuve@banc-ianpf.test"}' >/dev/null
for i in $(seq 10 23); do   # 14 anciens rapports factices (datés 2001) : la conservation doit en effacer
  f=/var/lib/ianpf/rapports/maintenant-200101$i-0000.json; echo '{}' > $f; touch -d "2001-01-$i" $f; done
id=$(python3 -I -B "$A" rapport maintenant 2>/dev/null | tail -1)
n=$(ls /var/lib/ianpf/rapports/*.json 2>/dev/null | wc -l)
r R1 "Rapport à la demande (7 derniers jours)" "créé ; 12 rapports gardés au plus" "$id ; $n rapport(s) gardé(s)" $([ -s "/var/lib/ianpf/rapports/$id.json" ] && [ "$n" -le 12 ]; echo $?)
o=$(python3 -I -B - "$id" "${LANGUE:-fr}" <<'EOF'
import json, re, sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_systeme as S
d = json.load(open(f"/var/lib/ianpf/rapports/{sys.argv[1]}.json"))
res = []
for lang in sorted({"fr", sys.argv[2]}):
    h = S.rendre_rapport(d, lang, True)
    t = re.sub(r"<[^>]+>", " ", re.sub(r"<style>.*?</style>", "", h, flags=re.S))
    seules = [m.group(0) for m in re.finditer(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", t) if not re.search(r"\([^()]*" + re.escape(m.group(0)) + r"\)", t)]
    res.append(f"{lang}: {len(t.split())} mots, {len(seules)} IP seule(s), clés brutes {len(re.findall(r'sys[.]rap', h))}")
    ok = not seules and "sys.rap" not in h
    if not ok:
        res.append("ÉCHEC " + " ".join(seules[:3]))
print(" ; ".join(res))
EOF
)
r R2 "Rapport lisible (français + langue de l'interface), machines nommées" "aucune adresse IP seule" "$o" $(grep -q ÉCHEC <<<"$o"; [ $? != 0 ] && grep -q "0 IP seule" <<<"$o"; echo $?)
if python3 -c "import weasyprint" 2>/dev/null; then
  p=$(ls /var/lib/ianpf/rapports/$id.*.pdf 2>/dev/null | wc -l)
  r R3 "PDF (WeasyPrint)" "créé" "$p PDF ($(head -c 5 /var/lib/ianpf/rapports/$id.fr.pdf 2>/dev/null))" $([ "$p" -ge 1 ]; echo $?)
else
  np R3 "PDF" "créé si un outil libre léger est présent" "WeasyPrint absent : HTML seul (imprimable en PDF depuis le navigateur)"
fi
if command -v postqueue >/dev/null; then
  avant=$(postqueue -j 2>/dev/null | grep -c "rapport-preuve@banc-ianpf.test")
  d4=$(date '+%Y-%m-%d %H:%M:%S')
  python3 -I -B "$A" rapport maintenant --envoyer >/dev/null 2>&1; sleep 3
  q=$(postqueue -j 2>/dev/null | grep "rapport-preuve@banc-ianpf.test" | python3 -c "import json,sys; print(' '.join(json.loads(l)['queue_id'] for l in sys.stdin))")
  # le banc n'a pas de vrai domaine : Postfix peut renvoyer le message aussitôt (« bounced ») ; il l'a quand même
  # REÇU (numéro de file attribué) -> preuve par le journal de Postfix si la file est déjà vide
  [ -n "$q" ] || q=$(journalctl --since "$d4" --no-pager 2>/dev/null | grep -o "postfix/[a-z]*\[[0-9]*\]: [0-9A-F]\{8,\}: to=<rapport-preuve@banc-ianpf.test>" | grep -o ": [0-9A-F]\{8,\}:" | tr -d ': ' | sort -u | tr '\n' ' ')
  r R4 "Courriel du rapport" "remis à Postfix (HTML + PDF joints)" "$(echo $q | wc -w) message(s) reçu(s) par Postfix pour rapport-preuve@banc-ianpf.test" $([ -n "$q" ]; echo $?)
  for i in $q; do postsuper -d "$i" >/dev/null 2>&1; done
else
  np R4 "Courriel du rapport" "remis à Postfix" "postqueue absent"
fi

echo
echo "Résultat : $OK réussis, $KO échecs, $NP non prouvés — détail dans $OUT"
[ $KO = 0 ]
