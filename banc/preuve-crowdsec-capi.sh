#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve au banc du partage CrowdSec (CAPI, choix RGPD du 09/12/2026), sur la box installée :
#   C1-C3 installation par défaut : choix « non », surcouche posée, API locale SANS client en ligne, et AUCUNE connexion
#         de CrowdSec vers Internet pendant 90 s après un redémarrage (compteur nft sur le cgroup crowdsec.service) ;
#   C4-C5 case cochée vérifiée par la CONFIGURATION seule : « oui --sans-relance » avec des identifiants présents (factices
#         si absents) -> chemin des identifiants repris par cscli ; CrowdSec n'est PAS relancé (aucun envoi réel) ;
#   C6    tout est remis à l'identique (fichiers comparés à l'octet), CAPI de nouveau désactivée.
#   sudo banc/preuve-crowdsec-capi.sh [fichier-resultat.md]
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-crowdsec-capi.md}
CAPI=/opt/ianpf/bin/ianpf-crowdsec-capi
CS=/etc/crowdsec; CRED=$CS/online_api_credentials.yaml; LOCAL=$CS/config.yaml.local; CHOIX=/etc/ianpf/crowdsec-capi
T=$(mktemp -d)
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(echo "$4" | tr '|\n' '/ ' | cut -c1-160) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
NS=""; [ -n "${NETNS:-}" ] && NS="ip netns exec $NETNS"
chemin_cred() { timeout 30 $NS cscli config show --key Config.API.Server.OnlineClient.CredentialsFilePath 2>/dev/null | tr -d '"[:space:]'; }
# sauvegarde exacte de tout ce que l'essai touche (remis quoi qu'il arrive)
for f in "$CRED" "$LOCAL" "$LOCAL.avant-ianpf" "$CHOIX"; do [ -e "$f" ] && cp -p "$f" "$T/$(basename "$f").sauve"; done
empreinte() { for f in "$CRED" "$LOCAL" "$LOCAL.avant-ianpf" "$CHOIX"; do printf '%s %s\n' "$f" "$(sha256sum "$f" 2>/dev/null | cut -c1-16)"; done; }
e0=$(empreinte)
remettre() {
  local f
  for f in "$CRED" "$LOCAL" "$LOCAL.avant-ianpf" "$CHOIX"; do
    if [ -e "$T/$(basename "$f").sauve" ]; then cp -p "$T/$(basename "$f").sauve" "$f"; else rm -f "$f"; fi
  done
}
trap 'remettre; $NS nft delete table inet preuve_capi 2>/dev/null; garder_journaux "$T"; rm -rf "$T"' EXIT

et=$($CAPI etat)
r C1 "installation par défaut : choix et surcouche" '"choix": "non", surcouche posée' "$et" \
  $(grep -q '"choix": "non"' <<<"$et" && grep -q '"surcouche": true' <<<"$et"; echo $?)
c=$(chemin_cred)
r C2 "API locale sans client en ligne (cscli config show)" "chemin des identifiants vide" "« ${c:-vide} »" $([ -z "$c" ] || [ "$c" = "<nil>" ]; echo $?)
# C3 : toute connexion de crowdsec.service vers une adresse non privée est comptée pendant 90 s après redémarrage
# 09/12/2026 : « ip netns exec » remonte /sys dans un espace de montage neuf SANS cgroup2 (/sys/fs/cgroup vide) : nft
# ne trouvait pas « system.slice/crowdsec.service » (« cgroupv2 path fails ») alors que l'unité tournait. Le compteur
# est posé par nsenter --net (espace réseau de la box, montages de l'hôte : le chemin du cgroup se résout) ; il est lu
# et retiré comme avant. Seule la façon de poser la mesure change.
NSC=""; [ -n "${NETNS:-}" ] && NSC="nsenter --net=/run/netns/$NETNS"
$NSC nft -f - <<'NFT' 2>"$T/nft.err"
table inet preuve_capi {
  counter vers_internet { }
  chain sortie {
    type filter hook output priority -300; policy accept;
    socket cgroupv2 level 2 "system.slice/crowdsec.service" ip daddr != { 10.0.0.0/8, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 } counter name vers_internet
    socket cgroupv2 level 2 "system.slice/crowdsec.service" ip6 daddr != { ::1, fe80::/10, fc00::/7, 2001:db8::/32 } counter name vers_internet
  }
}
NFT
if $NS nft list table inet preuve_capi >/dev/null 2>&1; then
  systemctl restart crowdsec; sleep 90
  n=$($NS nft list counter inet preuve_capi vers_internet 2>/dev/null | awk '/packets/{print $2; exit}')
  r C3 "CrowdSec redémarré, 90 s : aucune connexion vers Internet (api.crowdsec.net compris)" "0 paquet" "${n:-?} paquet(s)" $([ "${n:-1}" = 0 ]; echo $?)
  $NS nft delete table inet preuve_capi 2>/dev/null
else
  r C3 "compteur nft sur le cgroup crowdsec.service" "posé" "refusé : $(head -c 150 "$T/nft.err")" 1
fi
# C4-C5 : case cochée, par la configuration seulement (aucun redémarrage = aucun envoi)
cree=0; [ -s "$CRED" ] && grep -q '^[[:space:]]*login:' "$CRED" || { printf 'url: https://api.crowdsec.net/\nlogin: preuve-banc-factice\npassword: factice\n' > "$CRED"; chmod 600 "$CRED"; cree=1; }
a=$(systemctl show -p ActiveEnterTimestampMonotonic --value crowdsec)
$CAPI oui --sans-relance > "$T/oui.txt" 2>&1; rc=$?
c=$(chemin_cred)
r C4 "case cochée (identifiants $([ $cree = 1 ] && echo factices || echo présents)) : client en ligne configuré" "chemin = $CRED" "code $rc, « ${c:-vide} »" \
  $([ $rc = 0 ] && [ "$c" = "$CRED" ]; echo $?)
b=$(systemctl show -p ActiveEnterTimestampMonotonic --value crowdsec)
r C5 "case cochée au banc : CrowdSec NON relancé (aucun envoi réel)" "même démarrage" "$a / $b" $([ "$a" = "$b" ]; echo $?)
$CAPI non --sans-relance >/dev/null 2>&1
remettre
e1=$(empreinte); c=$(chemin_cred)
r C6 "tout remis à l'identique, CAPI désactivée" "fichiers identiques, chemin vide" "$([ "$e0" = "$e1" ] && echo identiques || echo DIFFÉRENTS) ; « ${c:-vide} »" \
  $([ "$e0" = "$e1" ] && { [ -z "$c" ] || [ "$c" = "<nil>" ]; }; echo $?)
echo "== preuve-crowdsec-capi : $OK ✅ / $KO ❌"
[ $KO = 0 ]
