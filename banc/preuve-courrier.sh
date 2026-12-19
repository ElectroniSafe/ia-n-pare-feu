#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — PREUVE SUR LE BANC du nettoyeur de boîtes mail (agent/ianpf_courrier.py).
#
#   1. serveur IMAP de TEST (Dovecot) dans l'espace rp-srv (10.99.0.30:993, TLS, certificat de test),
#      un compte « essai » au mot de passe ALÉATOIRE, jamais affiché (fichier root 600, effacé à la fin) ;
#   2. jeu d'essai SYNTHÉTIQUE (banc/courrier-essais/fabriquer.py --livrer) : 5 « faux sondages Doctolib »
#      (.cl différents, images différentes), 3 vrais rappels Doctolib SIGNÉS DKIM avec une clé de TEST pour
#      le domaine de TEST doctolib.test (clé générée ici, jamais livrée), 1 transfert personnel, 2 faux
#      positifs (affiche d'association), 1 usurpation ;
#   3. service ianpf-courrier lancé avec la MÊME unité durcie que la production (utilisateur dédié, clé
#      par LoadCredential, espace réseau de la box rp-box), sous le nom ianpf-courrier-preuve ;
#   4. compteurs nftables dans rp-box : AUCUN paquet sortant du service (hors le serveur IMAP), ni de
#      Rspamd (DNS compris), ni de ClamAV pendant l'analyse ;
#   5. mesures : temps et CPU par message (cgroup), puis la même analyse bridée à 25 % d'un cœur
#      (petite machine) ;
#   6. faux positif corrigé par « ce n'était pas une arnaque » -> appris -> le suivant n'est plus déplacé ;
#      résumé quotidien généré ;
#   7. MODE « DÉFI HUMAIN » (D1-D12) : faux serveur SMTP de TEST (banc/courrier-essais/faux_smtp.py, TLS, 10.99.0.30:465,
#      même certificat de test, rien n'est jamais relayé) ; observation sans action, liste blanche depuis « Envoyés »
#      (SPECIAL-USE), inconnu authentifié -> en attente + défi, usurpé / liste / noreply / automatique / faux Doctolib ->
#      aucun défi, réponse au code -> libéré, plafond par heure, aucune sortie hors du banc, rien en clair.
# Résultat : /var/lib/ianpf/preuve-courrier.md (tableau). Tout est retiré à la fin (Dovecot, unité, nft).
# Prérequis banc SEULEMENT : apt install dovecot-imapd python3-dkim tesseract-ocr tesseract-ocr-fra python3-pil
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : cette preuve ne tourne que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "À lancer en root."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-courrier.md}
A=/opt/ianpf/agent
B=/opt/ianpf/banc
W=$(mktemp -d /run/ianpf-preuve-courrier.XXXXXX); chmod 700 "$W"
DV=$W/dovecot; mkdir -p "$DV/run" "$DV/mail"
UNITE=ianpf-courrier-preuve
ETAT=/var/lib/$UNITE
SOCK=/run/$UNITE/courrier.sock
BOX="ip netns exec rp-box"; SRV="ip netns exec rp-srv"
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
cli() { IANPF_COURRIER_SOCK=$SOCK python3 -I $A/ianpf_courrier.py client "$@"; }
jq_() { python3 -c "import json,sys;d=json.load(sys.stdin);print(eval(sys.argv[1]))" "$1"; }
MARQ_LOCAL=/etc/ianpf/courrier-marques-local.json
nettoyer() {
  systemctl stop $UNITE 2>/dev/null; rm -f /run/systemd/system/$UNITE.service; systemctl daemon-reload
  [ -f "$DV/run/master.pid" ] && kill "$(cat "$DV/run/master.pid")" 2>/dev/null
  $BOX nft delete table inet ianpf_preuve_courrier 2>/dev/null
  [ -f "$W/smtp.pid" ] && kill "$(cat "$W/smtp.pid")" 2>/dev/null
  if [ -f "$W/marques-local.avant" ]; then cp "$W/marques-local.avant" $MARQ_LOCAL; else rm -f $MARQ_LOCAL; fi
  garder_journaux "$W"; rm -rf "$W" "$ETAT"
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger nettoyer   # P19 : EXIT, INT, TERM ; descendants tués

for x in dovecot doveadm tesseract; do command -v $x >/dev/null || { echo "Manque $x (apt install dovecot-imapd tesseract-ocr tesseract-ocr-fra)"; exit 1; }; done
python3 -c "import dkim" 2>/dev/null || { echo "Manque python3-dkim (banc seulement)"; exit 1; }
id ianpf-courrier >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-courrier
install -d -m 700 /etc/ianpf/courrier
[ -s /etc/ianpf/courrier/cle ] || { umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/ianpf/courrier/cle; }
chmod 600 /etc/ianpf/courrier/cle; chown root:root /etc/ianpf/courrier/cle

# ---------------------------------------------------------------- 1. serveur IMAP de test (rp-srv)
MDP=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)       # jamais affiché
( umask 077; printf 'essai:{PLAIN}%s\n' "$MDP" > "$DV/utilisateurs" )
# le processus d'authentification de Dovecot tourne sous « dovecot » : traversée du dossier de l'essai (711, rien
# n'y est listable) et lecture du fichier des mots de passe par son groupe seulement (640 root:dovecot)
chmod 711 "$W"; chgrp dovecot "$DV" "$DV/utilisateurs"; chmod 750 "$DV"; chmod 640 "$DV/utilisateurs"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=imap.banc.test" -addext "subjectAltName=IP:10.99.0.30,DNS:imap.banc.test" \
  -keyout "$DV/cle.pem" -out "$DV/cert.pem" >/dev/null 2>&1
chmod 644 "$DV/cert.pem"; chown dovecot "$DV/mail" 2>/dev/null
cp "$DV/cert.pem" /run/ianpf-courrier-ca-banc.pem; chmod 644 /run/ianpf-courrier-ca-banc.pem
VERSION_DV=$(dovecot --version | cut -d. -f1-2)
if [ "$(printf '%s\n2.4\n' "$VERSION_DV" | sort -V | head -1)" = 2.4 ]; then
cat > "$DV/dovecot.conf" <<EOF
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
base_dir = $DV/run
state_dir = $DV/run
instance_name = ianpf-banc-imap
first_valid_uid = 100
protocols = imap
listen = 10.99.0.30
log_path = $DV/dovecot.log
ssl = required
ssl_server_cert_file = $DV/cert.pem
ssl_server_key_file = $DV/cle.pem
auth_mechanisms = plain
passdb passwd-file {
  passwd_file_path = $DV/utilisateurs
}
userdb static {
  fields {
    uid = dovecot
    gid = dovecot
    home = $DV/mail/%{user}
  }
}
mail_driver = maildir
mail_path = ~/Maildir
namespace inbox {
  inbox = yes
  mailbox Sent {
    special_use = \Sent
    auto = create
  }
  mailbox Trash {
    special_use = \Trash
    auto = create
  }
}
service imap-login {
  inet_listener imap {
    port = 0
  }
  inet_listener imaps {
    port = 993
  }
}
EOF
else
cat > "$DV/dovecot.conf" <<EOF
base_dir = $DV/run
state_dir = $DV/run
instance_name = ianpf-banc-imap
first_valid_uid = 100
protocols = imap
listen = 10.99.0.30
log_path = $DV/dovecot.log
ssl = required
ssl_cert = <$DV/cert.pem
ssl_key = <$DV/cle.pem
disable_plaintext_auth = yes
auth_mechanisms = plain
passdb {
  driver = passwd-file
  args = $DV/utilisateurs
}
userdb {
  driver = static
  args = uid=dovecot gid=dovecot home=$DV/mail/%u
}
mail_location = maildir:~/Maildir
namespace inbox {
  inbox = yes
  mailbox Sent {
    special_use = \Sent
    auto = create
  }
  mailbox Trash {
    special_use = \Trash
    auto = create
  }
}
service imap-login {
  inet_listener imap {
    port = 0
  }
  inet_listener imaps {
    port = 993
  }
}
EOF
fi
doveconf -c "$DV/dovecot.conf" -n >/dev/null 2>"$W/doveconf.err" || { echo "Configuration Dovecot $VERSION_DV refusée :"; cat "$W/doveconf.err"; exit 1; }
$SRV dovecot -c "$DV/dovecot.conf"
DA="doveadm -c $DV/dovecot.conf"
sleep 1
$DA mailbox create -u essai INBOX 2>/dev/null
# entrée gardée ouverte 2 s : avec </dev/null, s_client repartait avant d'avoir lu la bannière « * OK … » du serveur
c=$( (sleep 2) | $BOX timeout 5 openssl s_client -quiet -connect 10.99.0.30:993 -CAfile "$DV/cert.pem" -verify_return_error 2>/dev/null | grep -c "^\* OK")
r M1 "Serveur IMAP de test joignable depuis la box (TLS vérifié)" "oui" "$([ "$c" -ge 1 ] && echo oui || echo non)" $([ "$c" -ge 1 ]; echo $?)

# ---------------------------------------------------------------- 2. jeu d'essai (DKIM de test réel)
python3 -I $B/courrier-essais/fabriquer.py "$W/corpus" --livrer --cle-dkim "$W/dkim-essai.key" >/dev/null
reel=$(python3 -c "import json;print(json.load(open('$W/corpus/manifeste.json'))['dkim_reel'])")
r M2 "Vrais mails Doctolib signés DKIM (clé de TEST, domaine doctolib.test) et vérifiés" "signature réelle" "$reel" $([ "$reel" = True ]; echo $?)
[ -f $MARQ_LOCAL ] && cp $MARQ_LOCAL "$W/marques-local.avant"
install -m 644 $B/courrier-essais/marques-banc.json $MARQ_LOCAL

# ---------------------------------------------------------------- 3. service, même unité durcie que la production
install -d -m 755 /run/ianpf-courrier-listes
# P14B-COURRIER (10/12/2026) : l'unité de preuve était une COPIE À LA MAIN de l'unité de production, restée en retard :
# sans « SupplementaryGroups=clamav », elle ne pouvait pas joindre clamd depuis que sa socket est en 660 (groupe clamav,
# COU-11) ; au passage 14 bis, « antivirus -> indisponible », tout message « non_analyse » : ni défi (D1, D3, D8-D10),
# ni contact en boîte de réception (D5). Elle est maintenant DÉRIVÉE de l'unité installée (même durcissement par
# construction) ; seuls changent : nom, dossiers d'état et d'exécution, environnement de la preuve, pas de [Install].
# Contrôle hors ligne : banc/essai-preuve-courrier-unite.sh.
python3 -I $B/courrier-unite-preuve.py /etc/systemd/system/ianpf-courrier.service "$UNITE" "$ETAT" \
  "IANPF_COURRIER_DIR=$ETAT IANPF_COURRIER_SOCK=$SOCK IANPF_COURRIER_CA_BANC=/run/ianpf-courrier-ca-banc.pem IANPF_COURRIER_AUTHSERV=mx.banc.test" \
  > /run/systemd/system/$UNITE.service \
  || { echo "unité de production ianpf-courrier illisible : preuve impossible"; rm -f /run/systemd/system/$UNITE.service; exit 1; }
systemctl daemon-reload
# compteurs : tout paquet NON local du service (sauf vers le serveur IMAP), de Rspamd, de ClamAV ; DNS de Rspamd même local
$BOX nft -f - <<'NFT'
table inet ianpf_preuve_courrier {
  chain sortie { type filter hook output priority -5; policy accept;
    meta skuid "ianpf-courrier" oifname != "lo" ip daddr != 10.99.0.30 counter name courrier_dehors
    meta skuid "_rspamd" oifname != "lo" counter name rspamd_dehors
    meta skuid "_rspamd" udp dport 53 counter name rspamd_dns
    meta skuid "_rspamd" tcp dport 53 counter name rspamd_dns
    meta skuid "clamav" oifname != "lo" counter name clamav_dehors
  }
  counter courrier_dehors {}
  counter rspamd_dehors {}
  counter rspamd_dns {}
  counter clamav_dehors {}
}
NFT
systemctl start $UNITE; sleep 2
st=$(systemctl is-active $UNITE)
r M3 "Service lancé sous l'utilisateur dédié, sans droits root" "actif, utilisateur ianpf-courrier" "$st, $(ps -o user= -p "$(systemctl show -p MainPID --value $UNITE)" 2>/dev/null)" $([ "$st" = active ]; echo $?)
cli reglages '{"observation": "non", "seuil_arnaque": 10, "resume_courriel": "", "ocr": "oui"}' >/dev/null
rep=$(cli ajouter_imap "{\"adresse\": \"essai@boite-essai.test\", \"hote\": \"10.99.0.30\", \"port\": 993, \"tls\": \"ssl\", \"identifiant\": \"essai\", \"mot_de_passe\": \"$MDP\"}")
ok=$(jq_ 'd.get("ok")' <<<"$rep")
r M4 "Boîte IMAP reliée (mot de passe chiffré sur la box)" "ok" "$ok $(jq_ 'd.get("erreur","")' <<<"$rep")" $([ "$ok" = True ]; echo $?)
f=$(grep -c "$MDP" $ETAT/comptes.json 2>/dev/null); j=$(journalctl -u $UNITE --no-pager | grep -c "$MDP")
r M5 "Mot de passe jamais en clair (fichier des comptes, journal système)" "0 occurrence" "$f / $j" $([ "$f" = 0 ] && [ "$j" = 0 ]; echo $?)
for i in $(seq 1 30); do [ "$(cli etat | jq_ 'd["comptes"][0]["derniere_connexion"] > 0 if d.get("comptes") else 0')" = True ] && break; sleep 1; done

# ---------------------------------------------------------------- 4. livraison et analyse
for c in courrier_dehors rspamd_dehors rspamd_dns clamav_dehors; do $BOX nft reset counter inet ianpf_preuve_courrier $c >/dev/null; done
CPU0=$(systemctl show -p CPUUsageNSec --value $UNITE)
N=0
for f in "$W"/corpus/*.eml; do
  case "$f" in *11-faux_positif.eml) continue;; esac
  $DA save -u essai -m INBOX < "$f"; N=$((N+1)); sleep 1
done
for i in $(seq 1 180); do [ "$(cli etat | jq_ 'd.get("aujourdhui",{}).get("analyses",0)')" -ge "$N" ] && break; sleep 1; done
CPU1=$(systemctl show -p CPUUsageNSec --value $UNITE)
n=$(cli etat | jq_ 'd.get("aujourdhui",{}).get("analyses",0)')
r M6 "Les $N messages livrés sont analysés (IMAP IDLE)" "$N" "$n" $([ "$n" -ge "$N" ]; echo $?)
sujets() { $DA -f flow fetch -u essai "hdr.subject" mailbox "$1" all 2>/dev/null | sed 's/^hdr.subject=//'; }
# dossier des arnaques : nom choisi par le service selon la langue de la boîte (« dossier » du compte), plus figé
DOSA=$(cli etat | jq_ 'd["comptes"][0].get("dossier") or "IA-N : arnaques"')
arn=$(sujets "$DOSA"); inb=$(sujets INBOX)
na=$(grep -cE '^(Fw|FW|TR|Fwd): (Votre avis compte|Sondage patients|Kit offert|Merci pour votre confiance)' <<<"$arn")
r M7 "Les 5 variantes du faux sondage Doctolib (.cl différents) rangées dans « IA-N : arnaques »" "5" "$na" $([ "$na" = 5 ]; echo $?)
nd=$(grep -cE 'rendez-vous' <<<"$inb"); ndx=$(grep -cE 'rendez-vous' <<<"$arn")
r M8 "Les 3 vrais mails Doctolib (DKIM aligné) jamais touchés" "3 en boîte de réception, 0 rangé" "$nd / $ndx" $([ "$nd" = 3 ] && [ "$ndx" = 0 ]; echo $?)
np=$(grep -c '^Fw: photos du week-end' <<<"$inb")
r M9 "Transfert personnel « Fw: » avec historique non touché" "en boîte de réception" "$([ "$np" = 1 ] && echo oui || echo non)" $([ "$np" = 1 ]; echo $?)
nu=$(grep -c 'Action requise' <<<"$arn")
r M10 "Usurpation de Doctolib (signature absente) rangée" "rangée" "$([ "$nu" = 1 ] && echo oui || echo non)" $([ "$nu" = 1 ]; echo $?)
ocr=$(python3 - "$ETAT/journal.jsonl" <<'EOF'
import json, sys
e = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
a = [x for x in e if x.get("domaine", "").endswith(".cl")]
print(sum(1 for x in a if x.get("ocr", {}).get("ocr") == "fait"), sum(1 for x in a if any(r.startswith("marque_sans_rapport:doctolib") for r in x["raisons"])))
EOF
)
r M11 "OCR Tesseract réel : « Doctolib » lu dans l'image des 5 arnaques" "5 OCR, 5 marques vues" "$ocr" $([ "$ocr" = "5 5" ]; echo $?)
cd_=$($BOX nft list counter inet ianpf_preuve_courrier courrier_dehors | grep -o 'packets [0-9]*' | cut -d' ' -f2)
rd=$($BOX nft list counter inet ianpf_preuve_courrier rspamd_dehors | grep -o 'packets [0-9]*' | cut -d' ' -f2)
rdns=$($BOX nft list counter inet ianpf_preuve_courrier rspamd_dns | grep -o 'packets [0-9]*' | cut -d' ' -f2)
cl=$($BOX nft list counter inet ianpf_preuve_courrier clamav_dehors | grep -o 'packets [0-9]*' | cut -d' ' -f2)
r M12 "Aucune connexion sortante pendant l'analyse (service / Rspamd / DNS de Rspamd / ClamAV)" "0 / 0 / 0 / 0" "$cd_ / $rd / $rdns / $cl" \
  $([ "$cd_" = 0 ] && [ "$rd" = 0 ] && [ "$rdns" = 0 ] && [ "$cl" = 0 ]; echo $?)
fuite=$(grep -cE 'Votre avis|contacto@|ejemplo-[a-z-]+\.cl|patient\.essai|Marie' $ETAT/journal.jsonl)
r M13 "Journal minimal : ni objet, ni adresse, ni domaine complet" "0" "$fuite" $([ "$fuite" = 0 ]; echo $?)

# ---------------------------------------------------------------- 5. faux positif corrigé et appris
fp=$(cli etat | jq_ 'next((e["id"] for e in d["entrees"] if e["action"]=="deplace" and e["domaine"].endswith(".test") and e["categorie"]!="usurpation"), "")')
rep=$(cli decision "{\"entree\": \"$fp\", \"verdict\": \"ham\", \"portee\": \"adresse\"}")
remis=$(sujets INBOX | grep -c '^TR: affiche du loto$'); appris=$(jq_ 'd.get("appris")' <<<"$rep")
r M14 "« Ce n'était pas une arnaque » : remis en boîte de réception, expéditeur appris" "remis" "$([ "$remis" = 1 ] && echo remis || echo absent)" $([ "$remis" = 1 ]; echo $?)
# Rspamd peut refuser d'apprendre un message presque sans texte (trop peu de mots pour le bayésien) : noté à part
r M14b "Rspamd learn_ham accepté pour ce message" "True (sinon : refus « trop peu de mots », à lire)" "$appris" $([ "$appris" = True ]; echo $?)
$DA save -u essai -m INBOX < "$W/corpus/11-faux_positif.eml"
for i in $(seq 1 60); do [ "$(cli etat | jq_ 'd.get("aujourdhui",{}).get("analyses",0)')" -gt "$n" ] && break; sleep 1; done
suivant=$(sujets INBOX | grep -c 'affiche du loto (rappel)')
r M15 "Mail similaire suivant du même expéditeur : plus déplacé" "en boîte de réception" "$([ "$suivant" = 1 ] && echo oui || echo non)" $([ "$suivant" = 1 ]; echo $?)
res=$(cli resume); ra=$(jq_ 'd.get("resume",{}).get("analyses",0)' <<<"$res")
r M16 "Résumé quotidien généré" ">= $((N+1)) analyses" "$ra" $([ "$ra" -ge $((N+1)) ]; echo $?)

# ---------------------------------------------------------------- 6. temps et CPU (OCR compris), puis petite machine
moy=$(cli etat | jq_ 'int(d["aujourdhui"]["ms_total"]/max(1,d["aujourdhui"]["analyses"]))'); mx=$(cli etat | jq_ 'd["aujourdhui"]["ms_max"]')
cpu=$(( (CPU1 - CPU0) / 1000000 / N ))
r M17 "Temps par message (Rspamd + ClamAV + règles + OCR), CPU du service et de Tesseract (cgroup)" "mesuré" "moyenne ${moy} ms, max ${mx} ms, CPU ${cpu} ms/message" 0
t0=$(date +%s%N)
install -m 644 "$W/corpus/04-arnaque.eml" /run/ianpf-courrier-listes/essai-04.eml
v=$(systemd-run --quiet --wait --collect --pipe -p CPUQuota=25% -p User=ianpf-courrier -p NetworkNamespacePath=/run/netns/rp-box \
  /usr/bin/python3 -I -B $A/ianpf_courrier.py analyser /run/ianpf-courrier-listes/essai-04.eml 2>/dev/null)
rm -f /run/ianpf-courrier-listes/essai-04.eml
t1=$(( ($(date +%s%N) - t0) / 1000000 ))
ms=$(echo "$v" | jq_ 'd.get("ms")' 2>/dev/null); cat_=$(echo "$v" | jq_ 'd.get("categorie")' 2>/dev/null)
r M18 "Même analyse (arnaque à 2 images, OCR) bridée à 25 % d'un cœur (petite machine)" "arnaque, < 30 s" "$cat_, analyse ${ms} ms, total ${t1} ms (démarrage Python compris)" $([ "$cat_" = arnaque ] && [ "$t1" -lt 30000 ]; echo $?)

# ---------------------------------------------------------------- 7. MODE « DÉFI HUMAIN » (D1-D12)
# Faux serveur SMTP de TEST dans rp-srv (10.99.0.30:465, TLS, certificat du Dovecot de test) : il GARDE chaque message
# dans $W/smtp (N.eml + N.json), ne relaie jamais rien. Même identifiant et même mot de passe que la boîte (comme un
# mot de passe d'application Gmail qui sert à l'IMAP ET au SMTP).
mkdir -p "$W/smtp" "$W/defi"; chmod 700 "$W/smtp"
( umask 077; printf '%s' "$MDP" > "$W/smtp.mdp" )
$SRV python3 -I $B/courrier-essais/faux_smtp.py --ecoute 10.99.0.30:465 --cert "$DV/cert.pem" --cle "$DV/cle.pem" \
  --dossier "$W/smtp" --utilisateur essai --mdp-fichier "$W/smtp.mdp" >/dev/null 2>&1 </dev/null &
echo $! > "$W/smtp.pid"; sleep 1
python3 -I $B/courrier-essais/fabriquer.py "$W/defi" --defi --a essai@boite-essai.test >/dev/null
nsmtp() { ls "$W/smtp"/*.eml 2>/dev/null | wc -l; }
analyses() { cli etat | jq_ 'd.get("aujourdhui",{}).get("analyses",0)'; }
livrer_attendre() {   # livre des fichiers puis attend leur analyse (IMAP IDLE)
  local a; a=$(analyses); local n=0
  for f in "$@"; do $DA save -u essai -m INBOX < "$f"; n=$((n+1)); sleep 1; done
  for i in $(seq 1 120); do [ "$(analyses)" -ge $((a+n)) ] && break; sleep 1; done; sleep 2
}
CID=$(cli etat | jq_ 'd["comptes"][0]["id"]')
DEF='"par_heure": 10, "par_jour": 30, "par_expediteur_h": 24, "liberation_jours": 0, "signature": "", "automatiques": "laisser", "resume_courriel": "non", "lien": "non"'
cli defi_smtp "{\"compte\": \"$CID\", \"hote\": \"10.99.0.30\", \"port\": 465, \"tls\": \"ssl\", \"identifiant\": \"essai\"}" >/dev/null
# Envoyés : un vrai envoi à un contact (liste blanche attendue) + la copie d'un ancien défi (à ignorer)
printf 'From: essai@boite-essai.test\r\nTo: "Ami" <ami@contact-essai.test>\r\nSubject: coucou\r\n\r\nx\r\n' | $DA save -u essai -m Sent
printf 'From: essai@boite-essai.test\r\nTo: piege@defi-ancien.test\r\nSubject: [IA-N ACDEFG] Confirmez\r\nAuto-Submitted: auto-replied\r\n\r\nx\r\n' | $DA save -u essai -m Sent

# D1 : observation (mode « observation ») : rien déplacé, rien envoyé, on voit ce qui AURAIT été fait
cli defi_reglages "{\"mode\": \"observation\", $DEF}" >/dev/null
s0=$(nsmtp)
livrer_attendre "$W/defi/defi-inconnu.eml"
aur=$(cli defi_etat | jq_ '",".join(x["defi"] for x in d["defi"]["observation"])')
ib=$(sujets INBOX | grep -c '^Devis cuisine$')
r D1 "Observation : aucun déplacement, aucun défi, « un défi aurait été envoyé » affiché" "0 envoi, en boîte de réception, aurait" \
  "$(( $(nsmtp) - s0 )) envoi, inbox=$ib, $aur" $([ "$(nsmtp)" = "$s0" ] && [ "$ib" = 1 ] && grep -q aurait <<<"$aur"; echo $?)

# passage en actif : « auto » impose 7 jours d'observation ; fin simulée (service arrêté, champ remis à 0)
cli defi_reglages "{\"mode\": \"auto\", $DEF}" >/dev/null
systemctl stop $UNITE
python3 - "$ETAT/comptes.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
for c in d["comptes"].values():
    c["defi_obs_jusqu"] = 0
json.dump(d, open(sys.argv[1], "w"))
EOF
chown ianpf-courrier: "$ETAT/comptes.json"; chmod 600 "$ETAT/comptes.json"
systemctl start $UNITE; sleep 3
rep=$(cli defi_liste '{"operation": "reconstruire", "adresse": "", "source": "", "compte": ""}')
src=$(cli defi_etat | jq_ 'd["defi"]["liste"].get("envoyes",0)')
r D2 "Liste blanche depuis « Envoyés » (SPECIAL-USE \\Sent), copie d'ancien défi ignorée" "1 destinataire" "$src ($(jq_ 'd.get("erreur","ok")' <<<"$rep"))" $([ "$src" = 1 ]; echo $?)

# D3-D7 : inconnu authentifié, usurpé, contact, liste / noreply / automatique, faux Doctolib
s0=$(nsmtp)
livrer_attendre "$W/defi/defi-inconnu.eml" "$W/defi/defi-usurpe.eml" "$W/defi/defi-contact.eml" "$W/defi/defi-liste.eml" \
  "$W/defi/defi-noreply.eml" "$W/defi/defi-auto.eml" "$W/corpus/02-arnaque.eml"
DOSATT=$(cli defi_etat | jq_ 'd["defi"]["comptes"]["'"$CID"'"].get("attente_nom") or "IA-N - En attente"')
att=$(sujets "$DOSATT")
dests=$(python3 -c "import json,glob,sys;print(' '.join(json.load(open(f))['a'][0] for f in sorted(glob.glob(sys.argv[1] + '/*.json'))))" "$W/smtp")
nj=$(tr ' ' '\n' <<<"$dests" | grep -c '^jean.inconnu@expediteur-essai.test$')
ni=$(grep -c '^Devis cuisine$' <<<"$att")
r D3 "Inconnu AUTHENTIFIÉ : dans « $DOSATT » + 1 défi (faux SMTP, envoyé par le compte)" "1 en attente, 1 défi" "$ni en attente, $nj défi" $([ "$ni" = 1 ] && [ "$nj" = 1 ]; echo $?)
nu=$(grep -c 'banque-essai' <<<"$dests"); au=$(grep -c '^Votre compte$' <<<"$att")
r D4 "Expéditeur USURPÉ (DMARC en échec) : en attente, AUCUN défi (pas de rétrodiffusion)" "en attente, 0 défi" "$au en attente, $nu défi" $([ "$au" = 1 ] && [ "$nu" = 0 ]; echo $?)
nc=$(sujets INBOX | grep -c '^Ce soir$')
r D5 "Contact du dossier « Envoyés » : directement en boîte de réception" "1" "$nc" $([ "$nc" = 1 ]; echo $?)
nl=$(grep -cE 'lettre-essai|noreply@|bureau-essai' <<<"$dests")
r D6 "Liste de diffusion / noreply / réponse automatique : aucun défi" "0" "$nl" $([ "$nl" = 0 ]; echo $?)
ncl=$(grep -c '\.cl' <<<"$dests"); nar=$(sujets "$DOSA" | grep -c '^Fw: Sondage patients$')
r D7 "Faux Doctolib (2e livraison) : « Arnaques » par le filtre, AUCUN défi vers la boîte .cl piratée" "2 rangés (M7 + D7), 0 défi" "$nar rangés, $ncl défi" $([ "$nar" = 2 ] && [ "$ncl" = 0 ]; echo $?)
ent=$(ls "$W/smtp"/*.eml | tail -1)
python3 - "$ent" > "$W/defi.verif" <<'EOF'
import email, email.policy, re, sys
m = email.message_from_bytes(open(sys.argv[1], "rb").read(), policy=email.policy.default)
c = re.search(r"\[IA-N ([A-Z0-9]{6})\]", str(m["Subject"]))
print(c.group(1) if c else "", m["From"], m["Auto-Submitted"], "http" in m.get_content())
EOF
read -r CODE DE AS LIEN < "$W/defi.verif"
r D8 "Défi : expéditeur = la boîte, code dans l'objet, Auto-Submitted, aucun lien" "essai@boite-essai.test auto-replied False" "$DE $AS $LIEN" \
  $([ "${#CODE}" = 6 ] && [ "$DE" = essai@boite-essai.test ] && [ "$AS" = auto-replied ] && [ "$LIEN" = False ]; echo $?)

# D9 : réponse avec le code -> libéré, réponse dans la corbeille, liste blanche
python3 -I $B/courrier-essais/fabriquer.py "$W/defi/reponse.eml" --reponse "$CODE" >/dev/null
livrer_attendre "$W/defi/reponse.eml"
lib=$(sujets INBOX | grep -c '^Devis cuisine$'); poub=$(sujets Trash | grep -c "IA-N $CODE"); rest=$(sujets "$DOSATT" | grep -c '^Devis cuisine$')
r D9 "Réponse au défi (même expéditeur authentifié, bon code) : message libéré, réponse dans la corbeille" "2 en boîte, 0 en attente, 1 corbeille" \
  "$lib / $rest / $poub" $([ "$lib" = 2 ] && [ "$rest" = 0 ] && [ "$poub" = 1 ]; echo $?)

# D10 : plafond par heure (2) : 4 inconnus authentifiés différents -> au plus 2 défis dans l'heure (dont ceux déjà partis)
cli defi_reglages "{\"mode\": \"auto\", \"par_heure\": 2, \"par_jour\": 30, \"par_expediteur_h\": 24, \"liberation_jours\": 0, \"signature\": \"\", \"automatiques\": \"laisser\", \"resume_courriel\": \"non\", \"lien\": \"non\"}" >/dev/null
systemctl stop $UNITE
python3 - "$ETAT/comptes.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
for c in d["comptes"].values():
    c["defi_obs_jusqu"] = 0
json.dump(d, open(sys.argv[1], "w"))
EOF
systemctl start $UNITE; sleep 3
h0=$(cli defi_etat | jq_ 'd["defi"]["debit"]["heure"]'); s0=$(nsmtp)
livrer_attendre "$W/defi/defi-rafale_0.eml" "$W/defi/defi-rafale_1.eml" "$W/defi/defi-rafale_2.eml" "$W/defi/defi-rafale_3.eml"
nouv=$(( $(nsmtp) - s0 )); att_=$(( h0 >= 2 ? 0 : 2 - h0 ))
r D10 "Plafond par heure (2) respecté" "$att_ nouveau(x) défi(s)" "$nouv" $([ "$nouv" = "$att_" ]; echo $?)

# D11 : aucune connexion hors du banc pendant tout le mode défi (service : seulement 10.99.0.30, IMAP et SMTP de test)
cd2=$($BOX nft list counter inet ianpf_preuve_courrier courrier_dehors | grep -o 'packets [0-9]*' | cut -d' ' -f2)
r D11 "Mode défi : aucune sortie du service hors du banc (IMAP + SMTP de test seulement)" "0" "$cd2" $([ "$cd2" = 0 ]; echo $?)
# D12 : rien en clair sur le disque (listes en empreintes, adresses en attente chiffrées, code en empreinte)
# P14B-COURRIER : avec un code VIDE (aucun défi parti), « …|rafale-essai| » trouvait TOUS les fichiers (« 4 » du passage
# 14 bis, sans aucune donnée en clair). Tous les fichiers du service sont lus ; un code absent est un échec à part.
motif='jean\.inconnu|expediteur-essai|contact-essai|banque-essai|rafale-essai'
[ -n "$CODE" ] && motif="$motif|$CODE"
fu=$(grep -rlE "$motif" "$ETAT" 2>/dev/null | wc -l)
r D12 "RGPD : ni adresse, ni code en clair dans les fichiers du service" "0 fichier, code du défi connu" "$fu ($([ -n "$CODE" ] && echo "code connu" || echo "AUCUN code : aucun défi parti"))" $([ "$fu" = 0 ] && [ -n "$CODE" ]; echo $?)

echo; echo "$OK réussis, $KO échoués — détail : $OUT"
[ $KO = 0 ]
