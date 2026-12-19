#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau, sans paquet) : une mise à jour d'un paquet du PPA (suricata) ou
# de packagecloud (crowdsec, videur) ne casse plus nos droits ni nos règles (exigence produit « DÉBANNIR ET PPA », 09/12).
# Rejoue EXACTEMENT le changement de 16:59 (passage 10, mise à jour 1:8.0.3-1 -> 1:8.0.8-0ubuntu3) dans un arbre jetable :
# /var/lib/suricata en 2770 « suricata », /etc/suricata en 750, suricata.rules de la distribution remplacé par un jeu
# réduit (383 règles de décodage, aucune ET), service suricata.service de l'éditeur réactivé ; et côté CrowdSec un
# postinst qui réécrit l'acquisition et la configuration du videur, ajoute une acquisition « setup » et un élément de hub
# hors ianpf/base, identifiants en 0644. Puis le crochet dpkg (bin/ianpf-apres-paquets) et les « redémarrages » (faux
# systemctl). Attendu : nos règles intactes (référence + maison, > 100 règles, 9900030), droits 750/640, Suricata de
# l'éditeur arrêté, ianpf-suricata relancé ; acquisition, videur, hub et identifiants remis ; journal ; et si NOTRE
# dossier est cassé : réparé par le socle, ou, sans référence, alerte « Détection d'intrusion inactive ».
#   bash banc/essai-maj-ppa.sh        (Linux ou WSL, compte sans droits)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd -P); RACINE=${IANPF_ESSAI_RACINE:-$(dirname "$ICI")}
# en root, ianpf-signatures ignore les variables (chemins de production) : l'essai se relance sous « nobody ».
# Passage 12 M1 (10/12/2026) : construction en root depuis un dossier temporaire 0700 (preuve-resilience) -> « nobody »
# ne lisait pas les sources, l'essai échouait et la porte refusait la version. Les sources utiles sont d'abord COPIÉES
# dans un dossier lisible par « nobody » (et effacé par lui à la fin).
if [ "$(id -u)" = 0 ]; then
  command -v setpriv >/dev/null || { echo "ECHEC lancer sans droits (setpriv absent)"; exit 1; }
  C=$(mktemp -d /tmp/ianpf-maj-ppa-src.XXXXXX) || { echo "ECHEC copie des sources"; exit 1; }
  mkdir -p "$C/banc" "$C/ui" && cp -r "$RACINE/bin" "$RACINE/agent" "$RACINE/regles" "$RACINE/install.sh" "$C/" \
    && cp -r "$RACINE/ui/langues" "$C/ui/" && cp "$0" "$C/banc/essai-maj-ppa.sh" \
    && chown -R 65534:65534 "$C" && chmod -R u+rwX,go+rX "$C" || { rm -rf "$C"; echo "ECHEC copie des sources"; exit 1; }
  exec setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp IANPF_ESSAI_RACINE="$C" IANPF_ESSAI_COPIE="$C" \
    bash "$C/banc/essai-maj-ppa.sh" "$@"
fi
T=$(mktemp -d /tmp/ianpf-maj-ppa.XXXXXX); trap 'rm -rf "$T" ${IANPF_ESSAI_COPIE:+"$IANPF_ESSAI_COPIE"}' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
ET='^alert .*[; (]sid: ?2([01]|[3-7])[0-9]{5};'

# ---- arbre de la box (chemins par variables, jamais /etc ni /var)
FB=$T/bin; mkdir -p "$FB" "$T/fakebin" "$T/regles" "$T/var-suricata/rules" "$T/etc-suricata" "$T/crowdsec/acquis.d" "$T/crowdsec/bouncers" "$T/lib"
for f in ianpf-signatures ianpf-videur-conf ianpf-apres-paquets; do tr -d '\r' < "$RACINE/bin/$f" > "$FB/$f"; chmod 755 "$FB/$f"; done
mkdir -p "$T/agent"; tr -d '\r' < "$RACINE/agent/ianpf_variables.py" > "$T/agent/ianpf_variables.py"   # AA-M2 / p32g : le programme importe ianpf_variables (../agent)
cat > "$FB/ianpf-crowdsec-hub" <<'EOF'
#!/bin/bash
# faux outil du hub : « verifier » échoue tant qu'un élément hors ianpf/base est installé (fichier témoin)
case "$1" in
  verifier) [ ! -e "$IANPF_ESSAI/hub-hors-base" ] ;;
  nettoyer) echo nettoyer >> "$IANPF_ESSAI/hub.log"; rm -f "$IANPF_ESSAI/hub-hors-base" ;;
esac
EOF
chmod 755 "$FB/ianpf-crowdsec-hub"
cat > "$T/fakebin/systemctl" <<'EOF'
#!/bin/bash
echo "$*" >> "$IANPF_ESSAI/systemctl.log"
case "$*" in
  "is-enabled suricata.service") cat "$IANPF_ESSAI/suricata-editeur" 2>/dev/null ;;
  "is-active -q suricata.service") [ "$(cat "$IANPF_ESSAI/suricata-editeur" 2>/dev/null)" = enabled ] ;;
  "disable --now suricata.service") echo disabled > "$IANPF_ESSAI/suricata-editeur" ;;
  *) true ;;
esac
EOF
cat > "$T/fakebin/dpkg-query" <<'EOF'
#!/bin/bash
cat "$IANPF_ESSAI/versions" 2>/dev/null
EOF
chmod 755 "$T/fakebin/"*
export IANPF_ESSAI=$T PATH="$T/fakebin:$PATH"
export IANPF_BIN=$FB IANPF_SYSTEMCTL=systemctl IANPF_DPKG_QUERY=dpkg-query IANPF_CROWDSEC_ETC=$T/crowdsec
export IANPF_APRES_ETAT=$T/lib/apres.empreinte IANPF_APRES_JOURNAL=$T/lib/apres.log IANPF_AGENT=$RACINE/agent
export IANPF_SURICATA_REGLES=$T/regles/suricata.rules IANPF_REGLES_REFERENCE=$RACINE/regles IANPF_SIGNATURES_ETAT=$T/lib/sig.json
export IANPF_EVTS=$T/lib/evenements.jsonl IANPF_ETAT=$T/lib/etat.json IANPF_VERROU=$T/lib/.verrou
# Passage 12 M1 (10/12/2026) : sur le banc, le VRAI crowdsec-firewall-bouncer est installé ; ianpf-videur-conf le trouvait
# (shutil.which) et, sans root, simulait le refus de « -t » -> configuration d'avant remise, 3 échecs. Sur une machine
# sans videur (WSL), « -t » était sauté. Le banc ne dépend plus de la machine : faux videur qui accepte toujours.
printf '#!/bin/sh
echo "$*" >> "%s/videur-t.log"
exit 0
' "$T" > "$T/fakebin/crowdsec-firewall-bouncer"; chmod 755 "$T/fakebin/crowdsec-firewall-bouncer"
export IANPF_VIDEUR_BIN=$T/fakebin/crowdsec-firewall-bouncer
export IANPF_CONF=$T/ianpf.conf IANPF_LANGUES=$RACINE/ui/langues IANPF_VIDEUR_ETAT=$T/lib/videur-etat.json
printf 'LANGUE="fr"\nMODE="banc"\n' > "$IANPF_CONF"
unset IANPF_INSTALLATION
MAISON=$RACINE/regles/ianpf.rules
ACQ_INSTALL=$(awk '/^cat > \/etc\/crowdsec\/acquis.d\/ianpf.yaml <<EOF$/{f=1; next} f && /^EOF$/{exit} f' "$RACINE/install.sh" | tr -d '\r')

# ---- état AVANT la mise à jour : box installée et saine
echo "suricata=1:8.0.3-1;suricata-update=1.3.7;crowdsec=1.8.2;crowdsec-firewall-bouncer-nftables=0.0.37;" > "$T/versions"
"$FB/ianpf-signatures" socle >/dev/null 2>&1
printf '%s\n' "$ACQ_INSTALL" > "$T/crowdsec/acquis.d/ianpf.yaml"
printf 'mode: nftables\napi_url: http://127.0.0.1:8080/\nlisten_port: 60601\nsupported_decisions_types:\n  - ban\n' > "$T/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
printf 'url: http://127.0.0.1:8080\n' > "$T/crowdsec/local_api_credentials.yaml"; chmod 600 "$T/crowdsec/local_api_credentials.yaml"
echo disabled > "$T/suricata-editeur"
"$FB/ianpf-apres-paquets" >/dev/null 2>&1    # premier passage : empreinte des paquets enregistrée
: > "$T/systemctl.log"; : > "$IANPF_EVTS"
H0=$(md5sum < "$T/regles/suricata.rules")
N0=$(grep -cE "$ET" "$T/regles/suricata.rules")
v "départ : notre dossier porte le jeu de référence (> 1000 règles ET)" $([ "$N0" -gt 1000 ]; echo $?) "$N0"

# ---- 16:59 : la mise à jour du PPA (et de packagecloud), rejouée
echo "suricata=1:8.0.8-0ubuntu3;suricata-update=1.3.8;crowdsec=1.8.3;crowdsec-firewall-bouncer-nftables=0.0.38;" > "$T/versions"
chmod 2770 "$T/var-suricata"; chmod 750 "$T/etc-suricata"
for i in $(seq 1 383); do echo "alert pkthdr any any -> any any (msg:\"SURICATA decode $i\"; sid:22$(printf '%05d' "$i"); rev:1;)"; done > "$T/var-suricata/rules/suricata.rules"
echo enabled > "$T/suricata-editeur"
# postinst crowdsec : acquisition « setup », acquisition IA-N réécrite, videur de l'éditeur (sans nos types), élément de hub
# hors ianpf/base, identifiants recréés en 0644
printf 'filenames:\n  - /var/log/syslog\nlabels:\n  type: syslog\n' > "$T/crowdsec/acquis.d/ianpf.yaml"
printf 'filenames:\n  - /var/log/auth.log\nlabels:\n  type: syslog\n' > "$T/crowdsec/acquis.d/setup.linux.yaml"
printf 'mode: iptables\napi_url: http://127.0.0.1:8080/\nlisten_port: 60601' > "$T/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
touch "$T/hub-hors-base"; chmod 644 "$T/crowdsec/local_api_credentials.yaml"
# le crochet DPkg::Post-Invoke tel que posé par install.sh
crochet=$(grep -o 'DPkg::Post-Invoke { "[^"]*"' "$RACINE/install.sh" | head -1 | sed 's/^DPkg::Post-Invoke { "//; s/"$//')
v "install.sh pose le crochet DPkg::Post-Invoke vers ianpf-apres-paquets (jamais bloquant : « || true »)" \
  $(grep -q '/opt/ianpf/bin/ianpf-apres-paquets || true' <<<"$crochet"; echo $?) "$crochet"
bash -c "${crochet//\/opt\/ianpf\/bin\//$FB/}"; rc=$?
v "crochet : code 0 (apt jamais bloqué)" "$rc"

# ---- attendus Suricata
v "nos règles INTACTES après la mise à jour (jeu de référence gardé à l'octet)" $([ "$(md5sum < "$T/regles/suricata.rules")" = "$H0" ]; echo $?)
tot=$(( $(grep -cE '^(alert|drop|reject|pass) ' "$T/regles/suricata.rules") + $(grep -cE '^(alert|drop|reject|pass) ' "$MAISON") ))
v "règles chargeables (référence + maison) > 100, dont 9900030" $([ "$tot" -gt 100 ] && grep -q 'sid:9900030;' "$MAISON"; echo $?) "$tot"
v "droits de NOTRE dossier conformes (750 / 640)" $([ "$(stat -c %a "$T/regles")" = 750 ] && [ -z "$(find "$T/regles" -maxdepth 1 -type f ! -perm 640)" ]; echo $?) \
  "$(stat -c '%a' "$T/regles") / $(find "$T/regles" -maxdepth 1 -type f ! -perm 640 -printf '%f:%m ')"
v "Suricata de l'éditeur (réactivé par le paquet) arrêté et désactivé" $(grep -qx 'disable --now suricata.service' "$T/systemctl.log"; echo $?)
v "ianpf-suricata relancé (paquet suivi mis à jour)" $(grep -qx 'try-restart ianpf-suricata.service' "$T/systemctl.log"; echo $?)
conf=$(tr -d '\r' < "$RACINE/bin/ianpf-suricata-conf")
v "la configuration de Suricata ne lit RIEN dans /var/lib/suricata ni /etc/suricata (refermés par le paquet)" \
  $(! grep -vE '^\s*#' <<<"$conf" | grep -qE '"/var/lib/suricata/rules|"/etc/suricata/(classification|reference|threshold)'; echo $?)

# ---- attendus CrowdSec
v "acquisition IA-N remise à l'identique de install.sh (eve.json de Suricata)" $([ "$(cat "$T/crowdsec/acquis.d/ianpf.yaml")" = "$ACQ_INSTALL" ]; echo $?)
v "acquisition « setup » de « cscli setup » retirée" $([ ! -e "$T/crowdsec/acquis.d/setup.linux.yaml" ]; echo $?)
vc=$(cat "$T/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml")
v "videur : mode nftables et décisions « ban » seules remis" $(grep -qx 'mode: nftables' <<<"$vc" && grep -qx 'supported_decisions_types:' <<<"$vc" && ! grep -q iptables <<<"$vc"; echo $?) "$(tr '\n' '|' <<<"$vc")"
v "hub : élément hors ianpf/base retiré (nettoyer, local)" $([ ! -e "$T/hub-hors-base" ] && grep -qx nettoyer "$T/hub.log"; echo $?)
v "identifiants CrowdSec remis en 0600" $([ "$(stat -c %a "$T/crowdsec/local_api_credentials.yaml")" = 600 ]; echo $?)
v "CrowdSec et le videur relancés" $(grep -qx 'try-restart crowdsec.service' "$T/systemctl.log" && grep -qx 'try-restart crowdsec-firewall-bouncer.service' "$T/systemctl.log"; echo $?)
j=$(grep -h '"msg.apres_paquets"' "$IANPF_EVTS" 2>/dev/null)
v "journal d'activité : une ligne « paquet mis à jour, réglages remis » (quoi)" \
  $(grep -q 'paquet-suricata' <<<"$j" && grep -q 'videur-conf' <<<"$j" && grep -q 'hub-nettoye' <<<"$j"; echo $?) "$j"

# ---- rien à faire = rien relancé (le crochet passe après CHAQUE dpkg)
: > "$T/systemctl.log"; : > "$IANPF_EVTS"
"$FB/ianpf-apres-paquets"
v "second passage sans changement : aucune relance, aucune ligne de journal" \
  $([ -z "$(grep 'try-restart' "$T/systemctl.log")" ] && [ ! -s "$IANPF_EVTS" ]; echo $?) "$(tr '\n' '|' < "$T/systemctl.log")"
IANPF_INSTALLATION=1 "$FB/ianpf-apres-paquets"; : > "$T/systemctl.log"
IANPF_INSTALLATION=1 "$FB/ianpf-apres-paquets"
v "pendant install.sh (IANPF_INSTALLATION=1) : sauté" $([ ! -s "$T/systemctl.log" ]; echo $?)

# ---- NOTRE dossier cassé : réparé (socle), sinon alerte « inactive »
: > "$T/regles/suricata.rules.court"; head -50 "$T/regles/suricata.rules" > "$T/regles/suricata.rules.court"
mv -f "$T/regles/suricata.rules.court" "$T/regles/suricata.rules"; chmod 600 "$T/regles/suricata.rules"
"$FB/ianpf-apres-paquets"
v "notre jeu RÉDUIT (50 règles) et illisible (600) : jeu de référence reposé, 640, Suricata relancé" \
  $([ "$(md5sum < "$T/regles/suricata.rules")" = "$H0" ] && [ "$(stat -c %a "$T/regles/suricata.rules")" = 640 ] \
    && grep -qx 'try-restart ianpf-suricata.service' "$T/systemctl.log"; echo $?)
head -50 "$T/regles/suricata.rules" > "$T/c"; mv -f "$T/c" "$T/regles/suricata.rules"
IANPF_REGLES_REFERENCE=$T/aucune "$FB/ianpf-apres-paquets"
n=$(grep -cE '^(alert|drop|reject|pass) ' "$T/regles/suricata.rules")
nm=$(grep -cE '^(alert|drop|reject|pass) ' "$MAISON")
# Suricata ne chargerait que ces 50 règles + les règles maison : la garde lève l'alerte « Détection d'intrusion inactive »
g=$(python3 -I -B - "$RACINE/agent" "$((n + nm))" "$nm" <<'PY'
import sys, time
sys.path.insert(0, sys.argv[1])
import ianpf_suricata_garde as G
st = {"detect": {"engines": [{"rules_loaded": int(sys.argv[2])}]}, "decoder": {"pkts": 10}}
_, a = G.evaluer(time.time(), st, 5, {}, time.time(), maison=int(sys.argv[3]))
print(",".join(x["cause"] for x in a))
PY
)
v "sans référence pour réparer (dossier cassé, règles maison seules chargées) : alerte « regles » de la garde" $([ "$g" = regles ]; echo $?) "$g"

echo "== essai-maj-ppa : $ok OK, $ko échec(s)"
[ $ko = 0 ]
