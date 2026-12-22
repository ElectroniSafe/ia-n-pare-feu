#!/bin/bash
# IA-N Pare-feu — BATTERIE COMPLÈTE du banc, AUTONOME et REPRENABLE (docs/integration/REPRISE.md).
# À lancer détachée de toute session (une coupure ssh ne perd rien) :
#   sudo bash <sources>/banc/batterie.sh --detacher [DOSSIER]         (lance elle-même systemd-run, puis rend la main)
#   sudo systemd-run --unit=batterie-$(date +%Y%m%d%H%M) --slice=ianpf-banc.slice --collect /bin/bash <sources>/banc/batterie.sh [DOSSIER]
#   (P15B-SORTIE : hors de la slice ianpf-banc.slice, la batterie REFUSE de démarrer : ARRÊT avant les séries)
#   (unité JAMAIS « ianpf-… » : refus M2)
# DOSSIER (défaut ${IANPF_PREUVES:-/var/lib/ianpf-banc/preuves}/<AAAAMMJJ-HHMM>) reçoit, au fur et à mesure :
#   <série>.md (tableau), <série>.log (sortie), journal.txt : une ligne par série terminée, puis « FINI » ;
#   sortie-internet.txt : trafic du banc vers Internet relevé pendant chaque série (essai « aucune preuve ne sort ») ;
#   debit-m5.md : débit TCP / HTTP / HTTPS avec puis sans les plafonds de réassemblage de Suricata (M5).
# REPRISE : relancer avec le MÊME dossier : une série déjà notée « rc=0 » dans journal.txt est sautée ; une série
# absente ou en échec est rejouée (dernière ligne = celle qui compte). Les REJEUX de l'audit (liste REJEUX ci-dessous)
# sont TOUJOURS rejoués (REJOUER=1 pour eux) ; REJOUER=1 rejoue tout.
# Faux DNS (09/12) : hors série « installation », l'Unbound de la box n'a qu'un résolveur amont, banc/faux-dns.py
# (198.51.100.35, rp-net) ; requêtes reçues dans faux-dns-requetes.txt ; liste blanche de l'installation datée dans
# liste-blanche-installation.txt.
# Variables : LISTE="…" (séries à jouer), SANS_DEBIT=1 (ni mesure du débit ni comparaison M5),
#   COEURS_DEBIT (défaut : seulement « auto », la mesure de référence ; « 1 2 4 6 12 » pour tout),
#   COEURS_M5 (défaut 2 : cœurs donnés à Suricata pour la comparaison avec / sans M5),
#   PAQUETS_BANC (paquets du banc posés dans la série « installation » ; défaut : ceux des preuves switch / adresses /
#   système),
#   INSTALLER_CMD (commande d'installation jouée par la série « installation », seule fenêtre où les dépôts des
#   éditeurs et d'Ubuntu sont permis), SANS_GARDE=1 (pas de relevé de sortie vers Internet : déconseillé),
#   PASSERELLE_HOTE / PASSERELLE_HOTE6 / PASSERELLE_RCPT (rejeu Rspamd 4 ; défaut : BOX_IP, adresse IPv6 globale de
#   rp-box si elle existe, essai@DOMAINE_MAIL), ESSAI_A_BLANC=1 (aucune commande du banc : déroulé et fichiers seulement).
# IPv4 ET IPv6 : preuve-rejeu-filtrage (R1-R25) et preuve-isolement-multi-ip font les deux familles eux-mêmes ; le rejeu
# Rspamd 4 est joué une fois par famille (série rejeu-passerelle-rspamd4-v6 si la box a une adresse IPv6 globale).
# Le navigateur réel (banc/essai-navigateur-banc.sh) se lance depuis le PC qui a Chrome, pas d'ici.
# essai-stats-portail.py n'est JAMAIS joué ici : il écrit au vrai portail (sortie vers Internet voulue).
# Licence : GPL-3.0-or-later
set -u
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
# ARRÊT-PROPRE (10/12/2026) : « batterie.sh --arreter <dossier> » demande l'arrêt PROPRE de la batterie qui écrit dans
# <dossier> : TERM à son processus principal SEUL (la série en cours finit, au plus 60 s, puis remise en état complète).
if [ "${1:-}" = --arreter ]; then
  A=${2:-}; [ -n "$A" ] && [ -d "$A" ] || { echo "usage : batterie.sh --arreter <dossier de la batterie>"; exit 2; }
  SCTL=${BATTERIE_SYSTEMCTL:-systemctl}
  u=$(cat "$A/unite.txt" 2>/dev/null); bp=$(cat "$A/batterie.pid" 2>/dev/null)
  if [ -n "$u" ] && $SCTL -q is-active "$u" 2>/dev/null; then
    $SCTL kill --kill-whom=main -s TERM "$u" || exit 1
    echo "ARRÊT demandé à $u : la série en cours finit, puis remise en état ; suivre $A/journal.txt (BILAN, FINI)"; exit 0
  fi
  if [ -n "$bp" ] && tr '\0' ' ' 2>/dev/null < "/proc/$bp/cmdline" | grep -q 'banc/batterie\.sh'; then
    kill -TERM "$bp" || exit 1
    echo "ARRÊT demandé au processus $bp : suivre $A/journal.txt (BILAN, FINI)"; exit 0
  fi
  echo "aucune batterie en cours pour $A"; exit 1
fi
# P15B-SORTIE (10/12/2026) : slice dédiée de la batterie (garde DNS par cgroup sur TOUT ce qu'elle lance)
SLICE_BANC=ianpf-banc.slice; SLICE_BANC_CG=ianpf.slice/ianpf-banc.slice
if [ "${1:-}" = --detacher ]; then
  shift
  U=batterie-$(date +%Y%m%d%H%M%S)
  ENVS=()
  for v in LISTE REJOUER SANS_DEBIT COEURS_DEBIT COEURS_M5 INSTALLER_CMD SANS_INSTALLATION SANS_GARDE PASSERELLE_HOTE \
           PASSERELLE_HOTE6 PASSERELLE_RCPT ESSAI_A_BLANC PAQUETS_BANC IANPF_PREUVES; do
    [ -n "${!v+x}" ] && ENVS+=("--setenv=$v=${!v}")
  done
  # KillMode=mixed : « systemctl stop » envoie TERM au processus principal seul (arrêt propre, ARRÊT-PROPRE)
  # P15B-SORTIE : TOUTE la batterie dans la slice dédiée ianpf-banc.slice ; la garde DNS (cgroup) s'applique à la slice
  systemd-run --unit="$U" --slice="$SLICE_BANC" --collect -p KillMode=mixed -p TimeoutStopSec=1800 "${ENVS[@]}" /bin/bash "$SRC/banc/batterie.sh" "$@" || exit 1
  echo "lancée : unité $U (suivre : journalctl -u $U -f ; résultats : journal.txt du dossier)"
  exit 0
fi
D=${1:-${IANPF_PREUVES:-/var/lib/ianpf-banc/preuves}/$(date +%Y%m%d-%H%M)}
SERIE_DEBUT=$(date +%Y-%m-%dT%H:%M:%S)   # detection_verifier (09/12/2026) : relevés et alertes de CETTE série seulement
mkdir -p "$D"; J=$D/journal.txt; cd "$SRC" || exit 1
BLANC=${ESSAI_A_BLANC:-0}
# rejeux de la revue de code du 09/12/2026 : toujours rejoués (jamais sautés parce qu'une passe d'avant était verte)
REJEUX="preuve-rejeu-filtrage essai-confinement-systemd preuve-ia-locale preuve-isolement-multi-ip preuve-recepteur-sature
preuve-switch preuve-systeme rejeu-passerelle-rspamd4 rejeu-passerelle-rspamd4-v6 essai-acme-port essai-sys-suite
essai-passerelle-mail-fermee preuve-rejeu-courrier"
# règles « série verte », bilan et contrôle des services après installation (09/12/2026) : banc/batterie-fonctions.sh
. "$SRC/banc/batterie-fonctions.sh" || exit 1
# GARDE HORS DOSSIER (17/12/2026) : relevé de /etc/systemd, /etc/tmpfiles.d, /etc/ianpf, /var/lib/ianpf-adapter et
# /var/lib/ianpf-restauration avant/après chaque série gardée (banc/garde-hors-dossier.sh) ; jamais de nettoyage
GARDE_HD_PY=python3; . "$SRC/banc/garde-hors-dossier.sh" || exit 1
# ARRÊT-PROPRE : TERM / INT = arrêt propre (batterie-fonctions.sh : arret_demande) ; unité et PID notés pour --arreter
trap 'arret_demande TERM' TERM; trap 'arret_demande INT' INT
echo $$ > "$D/batterie.pid"
sed -n 's#^.*/\(batterie-[^/]*\.service\)$#\1#p' /proc/self/cgroup 2>/dev/null | tail -1 > "$D/unite.txt"
fait() {
  [ "${REJOUER:-0}" = 1 ] && return 1
  case " $(echo $REJEUX) " in *" $1 "*) return 1 ;; esac
  serie_verte "$1" "$J"   # 09/12/2026 : « rc=0 ko=22 » n'est PAS verte (avant : sautée à la reprise)
}
note() { echo "$*" >> "$J"; }
x() { if [ "$BLANC" = 1 ]; then echo "[à blanc] $*" >> "$D/a-blanc.txt"; return 0; fi; x_lancer "$@"; }
# P14-RECHARGEMENT (10/12/2026) : « ARRÊT : listes de référence NON servies » finissait sur un BILAN
# « 4 série(s) jouée(s), 0 en échec » et un code 0. Un ARRÊT est TOUJOURS un échec : ligne « <contrôle> rc=90 … ok=0
# ko=1 » comptée par le BILAN, « ARRÊT avant les séries : <cause> » écrit dans le BILAN, code de sortie non nul.
ARRET_CAUSE=""
arret() {   # arret <contrôle> <cause> : ARRÊT compté (la boucle des séries s'arrête ensuite par « break »)
  note "ARRÊT : $2"
  note "$1 rc=90 0s ok=0 ko=1 ARRÊT : $2"
  [ -n "$ARRET_CAUSE" ] || ARRET_CAUSE=$2
}
# P15B-SORTIE (10/12/2026) : preuve-resilience (rc=1 à cause d'un autre échec) avait AUSSI
# « PORTAIL RÉEL CONTACTÉ=3 NOMS-DNS-HORS-LISTE=21 » : rc=97 n'était posé que si rc valait 0, rc=1 restait et la batterie
# continuait. Une sortie l'emporte sur tout autre échec : rc=97 (code d'avant noté), puis ARRÊT IMMÉDIAT.
sortie_97() {   # sortie_97 <cause>
  [ "$rc" = 97 ] || { [ "$rc" != 0 ] && res="$res (code de la série avant la sortie : $rc)"; rc=97; }
  ARRET_SORTIE=1; SORTIE_CAUSE="${SORTIE_CAUSE:+$SORTIE_CAUSE ; }$1"
}
# P15B-SORTIE : essai VOLONTAIRE (série essai-garde-dns-hote). Un processus de la batterie, puis une unité passagère
# (systemd-run, donc la slice), tentent de résoudre github.com par 127.0.0.53 puis DIRECTEMENT vers le routeur du
# bureau. Attendu : tout échoue, requêtes jetées et comptées (dns_cg), capture de eno2 VIDE depuis le début de la
# série, et la règle d'arrêt se déclenche (sortie_97 jouée dans un sous-shell : rc=97 + ARRÊT demandé).
# Non propagé (« mode test ») : SEULES les requêtes mesurées ici sont retirées du compte de la série
# (DNS_VOLONTAIRE) et SEUL github.com est retiré du relevé par nom de CETTE série, et seulement si l'essai a prouvé
# le blocage ; tout autre nom, paquet jeté ou sorti, ou paquet capturé déclenche l'ARRÊT 97 comme ailleurs.
DNS_ESSAI_NOM=github.com; DNS_ESSAI_AMONT=${DNS_ESSAI_AMONT:-192.168.2.254}
essai_garde_dns() {
  [ "$BLANC" = 1 ] && { echo "OK essai-garde-dns-hote à blanc"; return 0; }
  local k=0 d0 d1 r1 r2 r3 cap ok=0 ko=0
  v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
  lire_dc() { nft list counter inet batterie_garde dns_cg 2>/dev/null | awk '/packets/{print $2; exit}'; }
  d0=$(lire_dc)
  timeout 8 getent ahosts "$DNS_ESSAI_NOM" > /dev/null 2>&1; r1=$?
  python3 -I -c 'import socket,struct,sys
q=struct.pack("!HHHHHH",0x1234,0x0100,1,0,0,0)+b"".join(bytes([len(x)])+x.encode() for x in sys.argv[2].split("."))+b"\0\0\1\0\1"
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
try:
    s.sendto(q,(sys.argv[1],53)); s.recv(512); sys.exit(0)
except OSError: sys.exit(1)' "$DNS_ESSAI_AMONT" "$DNS_ESSAI_NOM" 2>/dev/null; r2=$?
  systemd-run --quiet --wait --collect --pipe -p RuntimeMaxSec=20 getent ahosts "$DNS_ESSAI_NOM" > /dev/null 2>&1; r3=$?
  sleep 1; d1=$(lire_dc)
  [ -n "$d0" ] && [ -n "$d1" ] && k=$(( d1 - d0 ))
  v "processus de la batterie : $DNS_ESSAI_NOM par 127.0.0.53 refusé" "$([ $r1 != 0 ]; echo $?)" "getent rc=$r1"
  v "processus de la batterie : requête DIRECTE vers $DNS_ESSAI_AMONT:53 sans réponse" "$([ $r2 != 0 ]; echo $?)" "rc=$r2"
  v "unité passagère (systemd-run, slice $SLICE_BANC) : refusée aussi" "$([ $r3 != 0 ]; echo $?)" "rc=$r3"
  v "requêtes jetées ET comptées par la garde de la slice (dns_cg)" "$([ "$k" -ge 3 ]; echo $?)" "avant=${d0:-?} après=${d1:-?}"
  if [ "${CAPTURE:-0}" = 1 ]; then
    cap=$(bash banc/capture-sortie.sh analyser "$D" "$t0" 2>&1)
    v "capture de eno2 VIDE depuis le début de la série" "$([ "$(tail -1 <<<"$cap")" = sortie=0 ]; echo $?)" "$(printf '%s' "$cap" | tail -3 | tr '\n' ' ')"
  else v "capture de eno2 posée" 1 "capture absente"; fi
  ( rc=0; res=""; ARRET_SORTIE=0; SORTIE_CAUSE=""; sortie_97 "essai"; [ "$rc" = 97 ] && [ "$ARRET_SORTIE" = 1 ] )
  v "règle d'arrêt : une requête jetée donne rc=97 et ARRÊT IMMÉDIAT (sous-shell, non propagé)" $?
  if [ "$ko" = 0 ]; then DNS_VOLONTAIRE=$k; DNS_NOMS_VOLONTAIRES=$DNS_ESSAI_NOM; fi
  echo "Bilan : $ok réussis, $ko échoués (requêtes volontaires jetées : $k)"
  [ "$ko" = 0 ]
}
capture_retirer() { [ "${CAPTURE:-0}" = 1 ] && { bash banc/capture-sortie.sh retirer "$D" >> "$D/capture-sortie.txt" 2>&1 || true; CAPTURE=0; }; return 0; }
arret_sortir() {   # arret_sortir <contrôle> <cause> : ARRÊT avant toute série -> BILAN écrit, code 2
  capture_retirer
  arret "$1" "$2"
  bilan_journal "$J" > "$D/bilan.txt"
  echo "ARRÊT avant les séries : $ARRET_CAUSE" >> "$D/bilan.txt"
  note "$(cat "$D/bilan.txt")"; note FINI; exit 2
}
sed -i '/^FINI$/d' "$J" 2>/dev/null
if [ "$BLANC" = 1 ]; then
  note "reprise $(date '+%F %T') sources $SRC ESSAI À BLANC (aucune commande du banc)"
else
  note "reprise $(date '+%F %T') sources $SRC admin.json $(compte_empreinte) version $(readlink /opt/ianpf)"
fi
# VERSION TESTÉE (10/12/2026 : batterie lancée sans INSTALLER_CMD, « installation faite à part », l'ANCIENNE version
# installée vérifiée sans que la batterie le dise). Sans INSTALLER_CMD : REFUS de démarrer (code 88), sauf
# SANS_INSTALLATION=1 posé exprès (alors : version installée et empreintes écrites en clair, série « installation »
# NON PROBANTE, rc=89), ou reprise d'un dossier dont l'installation est déjà verte ET dont les sources installées sont
# identiques à $SRC. Empreintes : banc/empreinte-sources.py (mêmes règles de copie qu'install.sh).
NON_PROBANT=0
if [ "$BLANC" != 1 ]; then
  VERSION_INST=$(readlink /opt/ianpf 2>/dev/null || echo "aucune")
  EMP_SRC=$(empreinte_sources sources "$SRC"); EMP_INST=$(empreinte_sources installee "$VERSION_INST")
  if [ -z "${INSTALLER_CMD:-}" ]; then
    if [ "${SANS_INSTALLATION:-0}" = 1 ]; then
      NON_PROBANT=1
      note "SANS INSTALLATION (SANS_INSTALLATION=1 posé exprès) : version testée = $VERSION_INST (empreinte $EMP_INST) ; sources $SRC (empreinte $EMP_SRC) : $([ "$EMP_INST" = "$EMP_SRC" ] && echo identiques || echo DIFFÉRENTES) — passage NON PROBANT pour ces sources"
    elif serie_verte installation "$J" && [ "$EMP_INST" = "$EMP_SRC" ]; then
      note "reprise sans INSTALLER_CMD : installation déjà verte dans ce dossier, sources installées ($VERSION_INST) = $SRC (empreinte $EMP_SRC)"
    else
      m="REFUS (code 88) : INSTALLER_CMD vide. La batterie vérifierait la version DÉJÀ installée ($VERSION_INST, empreinte $EMP_INST), pas les sources $SRC (empreinte $EMP_SRC). Donner INSTALLER_CMD, ou SANS_INSTALLATION=1 exprès (passage non probant)."
      note "$m"; echo "$m" >&2; exit 88
    fi
  fi
fi
# PAUSE-MAJ-HÔTE (10/12/2026 : la batterie a été coupée à 06:27 par l'unattended-upgrades DU SERVEUR de banc,
# libc + dbus + noyau, needrestart a relancé l'unité de la batterie). AVANT tout le reste (garde préventive,
# installation) : attente de la fin d'apt/dpkg (jamais interrompu), apt-daily*.timer notés, arrêtés et masqués
# (runtime), filet systemd de 6 h qui remet tout même si la batterie meurt. Un état resté noté par un passage
# interrompu est remis d'abord (dans pause-maj-hote.sh poser). Échec = batterie NON jouée. Remise en fin de batterie
# (maj_hote_remettre, ligne « maj-hote » comptée dans le BILAN) et sur chaque ARRÊT qui suit.
maj_hote_remettre() {
  local r=0 t0=$SECONDS
  x bash banc/pause-maj-hote.sh remettre "$D" >> "$D/pause-maj-hote.txt" 2>&1 || r=$?
  if [ "$r" = 0 ]; then note "maj-hote rc=0 $((SECONDS-t0))s ok=1 ko=0 mises à jour de l'hôte remises dans leur état d'origine (vérifié)"
  else note "maj-hote rc=$r $((SECONDS-t0))s ok=0 ko=1 mises à jour de l'hôte NON remises (pause-maj-hote.txt ; filet de 6 h en place)"; fi
}
x bash banc/pause-maj-hote.sh poser "$D" > "$D/pause-maj-hote.txt" 2>&1   || arret_sortir maj-hote-pause "mises à jour de l'hôte NON mises en pause (pause-maj-hote.txt)"
[ "$BLANC" = 1 ] || note "mises à jour de l'hôte en pause : $(tail -1 "$D/pause-maj-hote.txt")"
# AE-B7 (vérification de a1168d0) : contrôle quotidien des droits SAUTÉ pendant la batterie (ConditionPathExists=! de
# ianpf-verif-droits.service) ; la batterie juge les droits elle-même ; marque retirée à toute sortie
[ "$BLANC" = 1 ] || { : > /run/ianpf-banc-batterie; trap 'rm -f /run/ianpf-banc-batterie' EXIT
  note "contrôle quotidien des droits sauté pendant la batterie (/run/ianpf-banc-batterie)"; }
# AC-M3 (vérification de a68fa54) : banc monté avant le déplacement des partages : relance unique, sinon REFUS
# AD-M1 (vérification de 5f42abc) : « migrer » (script du DÉPÔT) relance les machines par la copie INSTALLÉE : sans
# produit installé au banc, ou avec une copie installée d'avant le déplacement, rien ne peut se faire ici : laissé à la
# série « installation » (install.sh --banc pose le nouveau script puis déplace), jamais un ARRÊT
if ! grep -Eq '^MODE="?banc"?$' /etc/ianpf/ianpf.conf 2>/dev/null || [ ! -f /opt/ianpf/banc/machines.sh ]; then
  note "partages du banc : produit non installé au banc : déplacement laissé à la série installation"
elif ! grep -q 'migrer)' /opt/ianpf/banc/machines.sh; then
  note "partages du banc : copie installée d'avant le déplacement : déplacement laissé à la série installation"
else
  x bash banc/machines.sh migrer > "$D/machines-migrer.txt" 2>&1 || { maj_hote_remettre; arret_sortir machines-migrer "anciens partages du banc sous /var/lib/ianpf (machines-migrer.txt)"; }
fi
x bash banc/ianpf-banc.sh switch >/dev/null 2>&1; x bash banc/machines.sh pc2 >/dev/null 2>&1
LISTE=${LISTE:-installation essai-durcissement-unites essai-garde-dns-hote essai-redefinitions preuves preuve-sauvegardes preuve-inventaire preuve-stats preuve-portail preuve-resilience preuve-switch preuve-postes preuve-adresses preuve-regles preuve-web preuve-qos preuve-vpn preuve-systeme preuve-pays preuve-courrier preuve-rejeu-courrier preuve-antivirus preuve-rspamd-tiers essai-courrier-tiers preuve-durcissement preuve-contournement preuve-debannir preuve-maj-ppa preuve-ia-autonome preuve-ia-locale preuve-assistance preuve-assistance-payante preuve-maj preuve-filtrage mesure-dns-froid mesure-dns-maj-listes essai-unbound-memo essai-rpz-recharger mesure-dns-options essai-maj-retour-duree essai-isolement-partiel essai-listes-garde essai-sortie-p15b essai-relance-paquets preuve-rejeu-filtrage preuve-signatures essai-installation-hors-ligne essai-videur-conf essai-faux-dns-unbound preuve-crowdsec-capi essai-crowdsec-capi essai-crowdsec-netns essai-hub-base essai-suricata-ppa essai-noms-attendus essai-tiers-zero essai-droits-etc essai-box-non-reliee essai-dans-netns essai-stats-optin essai-vpn-regressions essai-sortie-json essai-sortie-json-root essai-antivirus essai-preuve-antivirus-a-blanc essai-detection-inactive essai-detection-demarrage essai-debannir essai-ports-netns essai-ports-admin essai-logrotate-copies essai-ports essai-maj-ppa preuve-isolement-multi-ip preuve-recepteur-sature rejeu-passerelle-rspamd4 rejeu-passerelle-rspamd4-v6 essai-confinement-systemd essai-acme-port essai-sys-suite essai-passerelle-mail-fermee preuve-routeur essai-elevation essai-audit-corrections mesure-debit mesure-debit-m5 preuve-mesure-sans-trace preuve-alerte-inspection preuve-gel-suricata preuve-listes-protegees preuve-crowdsec-protege essai-porte-m1 essai-maj-chaine essai-switch-garde-path essai-maj-securite essai-incident-windows}
# total d'une série (tableau .md, sinon dernière ligne de total du .log) : total_serie dans banc/batterie-fonctions.sh
compte() { total_serie "$(basename "$1" .md)"; }

# ---------------------------------------------------------------- garde « aucune preuve ne sort sur Internet »
# Le banc ne joint Internet que par rp-up -> SORTIE (NAT de banc/ianpf-banc.sh) : tout paquet transmis par le serveur
# (hook forward) ou émis par un processus de CETTE unité (hook output, cgroup) vers une adresse publique est compté,
# avec sa destination (adresse . protocole . port). Adresses de documentation (198.51.100/24, 203.0.113/24…) = faux
# Internet du banc, jamais comptées. Toute autre destination publique est JETÉE (drop) et listée (compteur « jete »).
# Contrôle de ce qui est réellement SORTI : marque posée à l'entrée, relue en postrouting après le drop (compteur « sorti »).
# Série « installation » : seuls les 6 noms de la liste blanche passent ; échec si un seul paquet hors liste est SORTI.
# Autres séries : échec dès le premier paquet jeté ou sorti (rc=97).
CG=$(awk -F: '$1 == "0" {print $3}' /proc/self/cgroup 2>/dev/null)
NIV=$(tr -cd / <<<"$CG" | wc -c)
CG_SLICE=${SLICE_BANC_CG}   # cgroup de la slice (garde DNS de TOUT ce que la batterie lance)
# LISTE BLANCHE EXACTE (série « installation » seulement ; choix ElectroniSafe du 09/12/2026, CloudFront de packagecloud ajouté et S3 retiré ; hub-cdn remplacé par version + hub-data) : 7 noms, rien d'autre
# (aucun index Ubuntu, aucun résolveur public). Dépôts SIGNÉS et hub CrowdSec, par nom ;
# adresses résolues au moment du passage, écrites et datées dans <dossier>/liste-blanche-installation.txt. Chaque nom
# a son rôle (install.sh, depots()) ; rien d'autre n'est permis, aucune plage, aucun joker.
DEPOTS_ROLES="packagecloud.io=packagecloud CrowdSec (signé, FPR_CROWDSEC / SUB_CROWDSEC)
d3fo0g5hm7lbuv.cloudfront.net=réseau de diffusion officiel de packagecloud pour le dépôt CrowdSec (packagecloud.io y redirige clé et index par URL signées ; empreinte de clé vérifiée) — choix ElectroniSafe (09/12/2026)
keyserver.ubuntu.com=clé du PPA OISF (téléchargée puis vérifiée sur l'empreinte complète FPR_OISF)
ppa.launchpadcontent.net=PPA OISF suricata-stable (signé, empreinte FPR_OISF d'install.sh)
rspamd.com=rspamd.com/apt-stable (signé, FPR_RSPAMD / SUB_RSPAMD)
version.crowdsec.net=CrowdSec 1.8 : numéro de la dernière version, lu par « cscli hub update » (postinst du paquet) — choix ElectroniSafe (09/12/2026), à la place de hub-cdn
cdn-hub.crowdsec.net=hub CrowdSec 1.8.3 (index et collections crowdsecurity/suricata et crowdsecurity/sshd ; nom lu dans /usr/bin/cscli) — choix ElectroniSafe (09/12/2026), à la place de hub-data"
DEPOTS=$(cut -d= -f1 <<<"$DEPOTS_ROLES")
# SORTIES RÉELLES DU PRODUIT (choix ElectroniSafe, 09/12/2026) : pendant les séries (hors installation), la vraie boîte mail
# branchée sur le banc et les minuteries qui joignent Internet sont SUSPENDUES (arrêt du service / de la minuterie,
# rien d'autre : ni compte, ni jeton, ni configuration touchés), puis reprises à la fin et vérifiées.
SORTIES_REELLES="ianpf-courrier.service ianpf-listes.timer ianpf-pays-maj.timer ianpf-categories-maj.timer ianpf-stats.timer clamav-freshclam.service crowdsec-hubupdate.timer"
# tâches ponctuelles lancées par ces minuteries (ou par install.sh) : arrêtées si elles tournent, JAMAIS relancées à la
# reprise (leur minuterie, reprise, s'en charge). ianpf-listes.service = ianpf-signatures suricata + clamav + ianpf-listes.
SORTIES_EN_COURS="ianpf-listes.service ianpf-categories-maj.service ianpf-pays-maj.service ianpf-stats.service crowdsec-hubupdate.service"
# celles qui tournent dans l'espace réseau du SERVEUR (pas de la box) : hors du cgroup de l'unité, la garde ne les voit
# pas -> toute exécution pendant une série la fait échouer (SERVICES-HORS-GARDE), jamais une sortie silencieuse
SORTIES_HOTE="ianpf-listes.service ianpf-pays-maj.service ianpf-stats.service clamav-freshclam.service crowdsec-hubupdate.service"
# 09/12/2026 : 9 paquets vers 142.251.168.109:993 (IMAP de la vraie boîte) jetés pendant l'installation,
# nettoyeur ARRÊTÉ depuis 17:25:03. Ce n'était pas lui : c'était le NOYAU qui fermait sa connexion IMAP ouverte AVANT la
# batterie (socket orpheline : FIN + 8 réémissions, tcp_orphan_retries=0 -> 8), jetés par la garde après la remise à
# zéro. Arrêt du nettoyeur = arrêt PUIS attente de la fin de ses connexions (relevées avant l'arrêt, dans son espace réseau).
courrier_arreter() {
  local u=ianpf-courrier.service nsp ns="" uid pairs p i x
  systemctl -q is-active "$u" 2>/dev/null || return 0
  nsp=$(systemctl show -p NetworkNamespacePath --value "$u" 2>/dev/null)
  [ -n "$nsp" ] && ns="ip netns exec $(basename "$nsp")"
  uid=$(id -u ianpf-courrier 2>/dev/null)
  pairs=$([ -n "$uid" ] && $ns ss -tnHe state connected 2>/dev/null | awk -v u="$uid" '$0 ~ (" uid:" u " ") {print $4}' | sort -u)
  systemctl stop "$u" 2>/dev/null
  for i in $(seq 1 240); do
    p=0
    for x in $pairs; do $ns ss -tnH state all dst "$x" 2>/dev/null | grep -q . && p=1; done
    [ $p = 0 ] && break; sleep 1
  done
  [ -n "$pairs" ] && note "ianpf-courrier arrêté ; ses connexions ($(echo $pairs | wc -w)) fermées par le noyau en ${i}s$([ $p = 1 ] && echo " — PAS toutes au bout de 240 s : leurs derniers paquets seront jetés et comptés")"
  return 0
}
sorties_suspendre() {
  [ "$BLANC" = 1 ] && return 0
  local u f=$D/sorties-suspendues.txt
  for u in $SORTIES_REELLES; do
    if systemctl -q is-active "$u" 2>/dev/null; then
      grep -qx "$u" "$f" 2>/dev/null || echo "$u" >> "$f"
      if [ "$u" = ianpf-courrier.service ]; then courrier_arreter; else systemctl stop "$u" 2>/dev/null; fi
    fi
  done
  for u in $SORTIES_EN_COURS; do systemctl -q is-active "$u" 2>/dev/null && systemctl stop "$u" 2>/dev/null; done
  return 0
}
services_hors_garde() {   # $1 = début de la série (epoch) ; services de SORTIES_HOTE démarrés depuis
  [ "$BLANC" = 1 ] && return 0
  local u t e
  for u in $SORTIES_HOTE; do
    # LISTES (10/12/2026) : une unité qui tourne dans rp-box (unité livrée au banc, ou garde préventive) est SOUS la
    # garde : pas « hors garde ». Contrôle actif pendant toute la batterie.
    [ "$(systemctl show -p NetworkNamespacePath --value "$u" 2>/dev/null)" = /run/netns/rp-box ] && continue
    t=$(systemctl show -p ExecMainStartTimestamp --value "$u" 2>/dev/null)
    [ -n "$t" ] && [ "$t" != n/a ] || continue
    e=$(date -d "$t" +%s 2>/dev/null) || continue
    [ "$e" -ge "$1" ] && printf '%s ' "$u"
  done
  return 0
}
# sorties_noter_initial, sorties_reprendre, stats_timer_controle : banc/batterie-fonctions.sh (09/12/2026)
garde_poser() {
  [ "${SANS_GARDE:-0}" = 1 ] && return 0
  local sortie_cg=""
  # requêtes DNS de CETTE unité copiées vers NFLOG 7 (relevé par NOM, voir dns_debut / dns_fin)
  #        (sauf vers le faux DNS local de l'installation, FAUX_LOCAL : ses requêtes sont dans son journal)
  # P15B-SORTIE (10/12/2026) : 21 noms réels partaient de l'unité de la batterie vers 127.0.0.53
  # (résolveur de l'HÔTE -> routeur du bureau) : ils étaient seulement COPIÉS. Désormais, pour TOUTE la slice
  # ianpf-banc.slice (la batterie et tout ce qu'elle lance, unités passagères comprises : banc/systemd-run-banc) :
  # tout 53/853 (udp, tcp, IPv4 et IPv6) vers autre chose que le faux DNS est copié (NFLOG 7), compté (dns_cg) et
  # JETÉ ; compté en « jetés » -> ARRÊT 97. P18-DNS-HOTE (11/12/2026) : PLUS AUCUNE exception. dns_permis4 reste
  # VIDE (les 7 dépôts sont résolus AVANT la garde, depots_resoudre) ; la règle « dns_depots accept » ne laisse donc
  # rien passer. La configuration de systemd-resolved n'est PAS touchée ; ses requêtes amont sont jetées sur eno2
  # (dns_hote, garde_charger) : pendant la batterie, le serveur-1 ne résout plus aucun nom par le réseau.
  local G=""
  case "$CG" in
    "/$CG_SLICE"/*) G="socket cgroupv2 level $(tr -cd / <<<"$CG_SLICE" | awk '{print length+1}') \"$CG_SLICE\"" ;;
    /system.slice/*.service) G="socket cgroupv2 level $NIV \"${CG#/}\"" ;;
  esac
  GARDE_G=$G   # P18 : la chaîne eno2_sortie (avant sortie_cg) compte aussi le DNS DIRECT de la slice dans dns_cg
  [ -n "$G" ] && sortie_cg="$G ip daddr @dns_permis4 meta l4proto { tcp, udp } th dport 53 counter name dns_depots accept; $G ip daddr != $FAUX_LOCAL meta l4proto { tcp, udp } th dport { 53, 853 } counter name dns_cg log group 7 drop; $G meta nfproto ipv6 meta l4proto { tcp, udp } th dport { 53, 853 } counter name dns_cg log group 7 drop; $G jump compter"
  # NTP de l'hôte avec verrou (choix ElectroniSafe, 10/12/2026) : pendant la batterie, l'UDP 123 ne sort de l'hôte
  # que pour chrony (meta skuid _chrony, compteur ntp_chrony : « hôte, hors produit »). Tout autre UDP 123 émis par
  # l'hôte (ntp_jete) ou routé par lui (ntp_route : la box qui sortirait avec l'adresse de l'hôte) est JETÉ et compté
  # en « jetés » -> ARRÊT 97. Faux Internet et boucle locale exceptés (ne quittent pas le serveur). La capture de eno2
  # n'exclut alors l'UDP 123 que sous ce verrou (CS_NTP_VERROU=1) : sans lui, tout UDP 123 vu est une sortie.
  local cu; cu=$(id -u _chrony 2>/dev/null)
  NTP_SORTIE=""; [ -n "$cu" ] && NTP_SORTIE="udp dport 123 meta skuid $cu counter name ntp_chrony accept; "
  NTP_SORTIE="${NTP_SORTIE}udp dport 123 ip daddr != { 127.0.0.0/8, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 } counter name ntp_jete drop; meta nfproto ipv6 udp dport 123 ip6 daddr != { ::1, 2001:db8::/32 } counter name ntp_jete drop"
  x nft delete table inet batterie_garde 2>/dev/null
  garde_charger "$sortie_cg" || { [ -n "$sortie_cg" ] && { GARDE_G=""; garde_charger ""; }; }   # cgroup refusé : transit seul
  if nft list chain inet batterie_garde sortie 2>/dev/null | grep -q 'counter name "\{0,1\}ntp_jete'; then export CS_NTP_VERROU=1
  else CS_NTP_VERROU=0; fi
}
# P16S-ENO2 (b) : routes « blackhole » TEMPORAIRES de l'hôte vers le faux Internet du banc, le temps du banc routeur.
# Constat (10/12/2026, 20:17:11.79, 13 ms après la fin de preuve-routeur.sh = arrêt des processus de rt-box par
# « banc-routeur.sh down », 1 s AVANT la suppression des espaces) : 3 ICMP « host unreachable » émis par la pile de
# l'HÔTE (source 192.168.2.233, tos 0xc0 = ICMP du noyau) en réponse à des paquets de rt-box (SYN 10.71.1.10 ->
# 203.0.113.80 TTL 63 = routé par rt-box ; sonde 192.0.2.2 -> 203.0.113.53 TTL 64 = émise par rt-box). L'hôte n'a
# aucune route vers 10.71/16 ni 192.0.2/24 : sa réponse est partie par la route par défaut, donc sur eno2. Avec ces
# routes, toute réponse de l'hôte vers le faux Internet n'a plus de chemin : aucun paquet n'est émis. Métrique
# maximale (toute vraie route du banc reste prioritaire), protocole 186 (repère : seules ces routes sont retirées).
# Ni netplan, ni eno2, ni la route par défaut ne sont touchés.
ROUTES_BANC4="10.71.0.0/16 192.0.2.0/24 198.51.100.0/24 203.0.113.0/24"; ROUTES_BANC6="2001:db8::/32"
routes_banc() {   # routes_banc poser|retirer
  [ "${BLANC:-0}" = 1 ] && return 0
  local r rc=0
  for r in $ROUTES_BANC4; do
    if [ "$1" = poser ]; then x ip route replace blackhole "$r" metric 4294967000 proto 186 || rc=1
    else x ip route del blackhole "$r" metric 4294967000 proto 186 2>/dev/null; fi
  done
  for r in $ROUTES_BANC6; do
    if [ "$1" = poser ]; then x ip -6 route replace blackhole "$r" metric 4294967000 proto 186 || rc=1
    else x ip -6 route del blackhole "$r" metric 4294967000 proto 186 2>/dev/null; fi
  done
  return $rc
}
GARDE_IF=${GARDE_IF:-eno2}   # interface RÉELLE du serveur (réseau du bureau) : jamais modifiée, seulement gardée
GARDE_LAN=${GARDE_LAN:-192.168.2.0/24}   # réseau du bureau (PC d'administration) : réponses SSH / interface seules
# P17S-ENO2 (11/12/2026) : 3 ping de l'hôte vers 192.168.5.2 (hors faux Internet) sont sortis par eno2.
# La garde ne liste plus ce qui est INTERDIT, mais ce qui est PERMIS sur $GARDE_IF pendant TOUTE la batterie (émis par
# l'hôte, hook output, ICMP du noyau compris ; routé, hook forward). Liste prouvée par la capture du 11/12/2026
# (20261210-2105, 666 paquets après l'installation : réponses SSH/9443 exclues du filtre, NTP de chrony, ARP, NDP et
# MLD ; avant : DNS vers 192.168.2.254 et dépôts, le temps des seules résolutions de l'installation) :
#   (i)  réponses SSH (22) et de l'interface relayée (9443) vers $GARDE_LAN (connexions ouvertes DEPUIS le bureau) ;
#        dépôts (depots4/6) le temps de l'installation seulement (P18 : plus aucun résolveur, dns_lan4 retiré) ;
#   (ii) NTP de chrony (meta skuid _chrony, udp 123) ;
#   (iii) NDP / MLD (ICMPv6) et client DHCP de l'hôte (systemd-network, 68->67 et 546->547) : sans eux eno2 perdrait
#        son adresse ; jamais vus pendant la batterie du 11/12/2026, comptés à part (eno2_lien).
# Tout le reste est JETÉ et compté (banc_eno2 + interdit -> ARRÊT 97), destination notée (eno2_vus4/6).
# P18-DNS-HOTE (11/12/2026) : installation rc=97 en 17 s. Chaîne prouvée (20261211-0055) : la garde P17S
# jetait sur eno2 les requêtes de systemd-resolved (hors liste permise) pendant que garde_depots résolvait les 7 dépôts
# par « getent » -> 127.0.0.53 -> resolved -> 192.168.2.254 (dns_lan4 n'était rempli qu'APRÈS la boucle) : 7 min de
# délais, « aucune IPv4 » pour les 7 noms, /etc/hosts vide, curl packagecloud.io -> faux DNS -> NXDOMAIN, install.sh
# arrêté à l'étape 1/7 (d'où l'empreinte « installée » restée celle de P17R). Les requêtes laissées en suspens par
# resolved sont ensuite SORTIES en TCP (01:03:41, cdn-hub.crowdsec.net, rspamd.com, ppa.launchpadcontent.net) dès
# dns_lan4 rempli : 15 paquets de la capture. 9.9.9.9 / 86.54.11.1 : Unbound de la BOX (rp-box, forward-addr) avant
# son passage au faux DNS, routé par l'hôte (up0 -> rp-up -> eno2). Désormais :
#   - dépôts résolus AVANT la garde (depots_resoudre, dig direct, sans systemd-resolved) ; pendant la batterie, aucune
#     requête DNS de la batterie ni de l'installation ne quitte le serveur (/etc/hosts pour les 7, faux DNS sinon) ;
#   - dns_lan4 supprimé (plus aucun résolveur réel permis) ; faux DNS de la box posé AVANT la garde ;
#   - choix ElectroniSafe : requêtes amont de systemd-resolved (meta skuid systemd-resolve, 53/853) JETÉES sur eno2 et
#     comptées à part (dns_hote, « hôte, hors produit ») ; non imputées à la batterie SEULEMENT si, dans la même
#     fenêtre, aucune requête de la slice (dns_cg) n'est jetée ; les unités du produit sur l'hôte ne joignent plus
#     127.0.0.53/54 (garde-hote-produit : jeté, compté -> ARRÊT) et la box (rp-box) n'a pas accès à ce résolveur.
garde_charger() {
  local sortie_cg=$1 gi=${GARDE_IF:-eno2} gl=${GARDE_LAN:-192.168.2.0/24} cu nu ru e2_ntp="" e2_dhcp="" e2_dns="" e2_cg=""
  cu=${GARDE_CHRONY_UID:-$(id -u _chrony 2>/dev/null)}
  nu=${GARDE_RESEAU_UID:-$(id -u systemd-network 2>/dev/null)}
  ru=${GARDE_RESOLVE_UID:-$(id -u systemd-resolve 2>/dev/null)}
  [ -n "$cu" ] && e2_ntp="udp dport 123 meta skuid $cu return"
  [ -n "$nu" ] && e2_dhcp="meta skuid $nu udp sport 68 udp dport 67 counter name eno2_lien return
    meta skuid $nu ip6 daddr { ff02::1:2, fe80::/10 } udp sport 546 udp dport 547 counter name eno2_lien return"
  [ -n "$ru" ] && e2_dns="meta skuid $ru meta l4proto { tcp, udp } th dport { 53, 853 } jump dns_hote"
  [ -n "${GARDE_G:-}" ] && e2_cg="${GARDE_G} meta l4proto { tcp, udp } th dport { 53, 853 } counter name dns_cg log group 7 drop"
  x nft -f - <<NFT
table inet batterie_garde {
  set prives4 { type ipv4_addr; flags interval; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
    169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24,
    203.0.113.0/24, 224.0.0.0/3 } }
  set prives6 { type ipv6_addr; flags interval; elements = { ::/127, ::ffff:0:0/96, 64:ff9b::/96, 2001:db8::/32,
    fc00::/7, fe80::/10, ff00::/8 } }
  set depots4 { type ipv4_addr; }
  set depots6 { type ipv6_addr; }
  set vus4 { type ipv4_addr . inet_proto . inet_service; flags dynamic; size 4096; }
  set vus6 { type ipv6_addr . inet_proto . inet_service; flags dynamic; size 4096; }
  set sortis4 { type ipv4_addr . inet_proto . inet_service; flags dynamic; size 4096; }
  set sortis6 { type ipv6_addr . inet_proto . inet_service; flags dynamic; size 4096; }
  counter interdit { }
  counter permis { }
  counter sorti { }
  counter dns_cg { }
  counter dns_depots { }
  counter ntp_chrony { }
  counter ntp_jete { }
  counter ntp_route { }
  set dns_permis4 { type ipv4_addr; }
  # P16S-ENO2 (10/12/2026) : 3 ICMP « host unreachable » émis par l'HÔTE (192.168.2.233) vers
  # 10.71.1.10 et 192.0.2.2 sont sortis par eno2 (démontage du banc routeur) : la garde laissait passer toute adresse
  # « privée » (prives4) et ne voyait pas l'ICMP du noyau. Désormais : RIEN vers le faux Internet du banc ne sort par
  # l'interface gardée (GARDE_IF), émis (output) ou routé (forward) par l'hôte, ICMP du noyau compris : JETÉ, compté (banc_eno2 + interdit)
  # -> jete>0 -> ARRÊT 97. Posé et retiré avec la table.
  set banc_faux4 { type ipv4_addr; flags interval; elements = { 10.71.0.0/16, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 } }
  set banc_faux6 { type ipv6_addr; flags interval; elements = { 2001:db8::/32 } }
  counter banc_eno2 { }
  counter dns_hote { }
  counter stub_hote { }
  set dns_hote_vus4 { type ipv4_addr . inet_proto; flags dynamic; size 256; }
  set dns_hote_vus6 { type ipv6_addr . inet_proto; flags dynamic; size 256; }
  set eno2_vus4 { type ipv4_addr . inet_proto; flags dynamic; size 1024; }
  set eno2_vus6 { type ipv6_addr . inet_proto; flags dynamic; size 1024; }
  counter eno2_ssh { }
  counter eno2_lien { }
  chain banc_eno2 {
    counter name banc_eno2
    counter name interdit
    meta nfproto ipv4 add @eno2_vus4 { ip daddr . meta l4proto }
    meta nfproto ipv6 add @eno2_vus6 { ip6 daddr . meta l4proto }
    drop
  }
  # P18-DNS-HOTE : requêtes amont de systemd-resolved (hôte, hors produit) : JETÉES, comptées à part, destination notée
  chain dns_hote {
    counter name dns_hote
    meta nfproto ipv4 add @dns_hote_vus4 { ip daddr . meta l4proto }
    meta nfproto ipv6 add @dns_hote_vus6 { ip6 daddr . meta l4proto }
    drop
  }
  chain eno2_sortie {
    # réponses SSH / interface : sans « ct state » (cette chaîne passe AVANT le suivi de connexion, priorité -400 <
    # -200 : un paquet local n'y a pas encore d'état) ; port source 22/9443 = sshd / relais, SYN seul refusé
    ip daddr $gl tcp sport { 22, 9443 } tcp flags & (syn | ack) != syn counter name eno2_ssh return
    $e2_ntp
    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-report, mld2-listener-report } counter name eno2_lien return
    $e2_dhcp
    ip daddr @depots4 return
    ip6 daddr @depots6 return
    $e2_dns
    $e2_cg
    jump banc_eno2
  }
  chain eno2_transit {
    ip daddr @depots4 return
    ip6 daddr @depots6 return
    jump banc_eno2
  }
  chain compter {
    ip daddr @prives4 return
    ip6 daddr @prives6 return
    meta mark set meta mark or 0x00400000
    ip daddr @depots4 counter name permis return
    ip6 daddr @depots6 counter name permis return
    counter name interdit
    meta nfproto ipv4 meta l4proto { tcp, udp } add @vus4 { ip daddr . meta l4proto . th dport }
    meta nfproto ipv6 meta l4proto { tcp, udp } add @vus6 { ip6 daddr . meta l4proto . th dport }
    drop
  }
  chain transit { type filter hook forward priority -400; policy accept;
    oifname "$gi" ip daddr @banc_faux4 jump banc_eno2
    oifname "$gi" ip6 daddr @banc_faux6 jump banc_eno2
    oifname "$gi" jump eno2_transit
    ip daddr != { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 } meta l4proto { tcp, udp } th dport 53 log group 7
    ip6 daddr != 2001:db8::/32 meta l4proto { tcp, udp } th dport 53 log group 7
    udp dport 123 ip daddr != { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 } counter name ntp_route drop
    meta nfproto ipv6 udp dport 123 ip6 daddr != 2001:db8::/32 counter name ntp_route drop
    jump compter; }
  chain sortie { type filter hook output priority -400; policy accept;
    oifname "$gi" ip daddr @banc_faux4 jump banc_eno2
    oifname "$gi" ip6 daddr @banc_faux6 jump banc_eno2
    oifname "$gi" jump eno2_sortie
    ${NTP_SORTIE:-}; $sortie_cg
    oifname "lo" ip daddr { 127.0.0.53, 127.0.0.54 } meta l4proto { tcp, udp } th dport 53 counter name stub_hote; }
  chain controle {
    type filter hook postrouting priority 400; policy accept;
    meta mark & 0x00400000 != 0x00400000 return
    ip daddr @prives4 return
    ip6 daddr @prives6 return
    ip daddr @depots4 return
    ip6 daddr @depots6 return
    counter name sorti
    meta nfproto ipv4 meta l4proto { tcp, udp } add @sortis4 { ip daddr . meta l4proto . th dport }
    meta nfproto ipv6 meta l4proto { tcp, udp } add @sortis6 { ip6 daddr . meta l4proto . th dport }
  }
}
NFT
}
hosts_retirer() {   # épinglage des dépôts dans /etc/hosts (voir garde_depots) : toujours retiré
  [ "$BLANC" = 1 ] && return 0
  sed -i '/# batterie-liste-blanche$/d' /etc/hosts
}
# P18-DNS-HOTE (11/12/2026) : les 7 dépôts sont résolus ICI, AVANT la pose de la garde (réseau encore ouvert, comme
# l'arrêt du nettoyeur avant les gardes, P16-IMAP), par « dig » DIRECTEMENT vers les résolveurs de l'hôte : aucune
# requête n'est confiée à systemd-resolved, qui la réémettait plus tard garde posée (11/12/2026 : 7 min de délais
# dans garde_depots, puis 15 paquets TCP vers 192.168.2.254:53 SORTIS pendant l'installation). Pendant la batterie,
# AUCUNE résolution réelle : les 7 noms par /etc/hosts (épinglés le temps de l'installation), tout le reste par le
# faux DNS (install.sh) ou l'Unbound de la box -> faux DNS. Fichier : <dossier>/depots-adresses.txt (nom|v4|v6|serveur).
depots_resoudre() {
  local f=$D/depots-adresses.txt h s v4 v6 srv vu
  echo "# 7 dépôts résolus AVANT la garde — $(date '+%F %T %z') — batterie.sh depots_resoudre (dig direct, sans systemd-resolved)" > "$f"
  if [ "$BLANC" = 1 ]; then echo "# à blanc : aucune résolution (aucun réseau)" >> "$f"; return 0; fi
  case " $(echo $LISTE) " in *" installation "*) ;; *) echo "# « installation » hors LISTE : rien à résoudre" >> "$f"; return 0 ;; esac
  if fait installation; then echo "# installation déjà verte (reprise) : rien à résoudre" >> "$f"; return 0; fi
  command -v dig >/dev/null || { echo "# dig absent : AUCUNE adresse (l'installation échouera ; jamais de résolution garde posée)" >> "$f"; return 0; }
  # résolveurs de l'hôte (IPv4 d'abord), lus sans rien modifier ; boucle locale exclue (= systemd-resolved)
  srv=$( { resolvectl dns 2>/dev/null | sed 's/^[^:]*://' | tr ' ' '\n'
           sed -n 's/^nameserver[[:space:]]*//p' /run/systemd/resolve/resolv.conf 2>/dev/null; } \
         | grep -E '^[0-9A-Fa-f.:]+$' | grep -vE '^(127\.|::1$)' | awk '!v[$0]++' | sort -t: -k2,2 -s)
  for h in $DEPOTS; do
    v4=""; v6=""; vu=""
    for s in $srv; do
      v4=$(dig +short +time=3 +tries=2 A "$h" "@$s" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u | tr '\n' ' ')
      v6=$(dig +short +time=3 +tries=2 AAAA "$h" "@$s" 2>/dev/null | grep -E '^[0-9A-Fa-f:]+:[0-9A-Fa-f:]*$' | grep -v '^::ffff:' | sort -u | tr '\n' ' ')
      [ -n "$v4$v6" ] && { vu=$s; break; }
    done
    echo "$h|${v4% }|${v6% }|${vu:-aucun}" >> "$f"
  done
  echo "# fin $(date '+%F %T %z')" >> "$f"
}
garde_depots() {   # $1 = oui : dépôts permis (installation) ; non : ensembles vidés
  [ "${SANS_GARDE:-0}" = 1 ] && return 0
  hosts_retirer
  local e
  for e in depots4 depots6 dns_permis4; do x nft flush set inet batterie_garde $e 2>/dev/null; done
  [ "$1" = oui ] || return 0
  local h a l v4 v6 L=$D/liste-blanche-installation.txt F=$D/depots-adresses.txt
  { echo "# liste blanche de la série « installation » — $(date '+%F %T %z') — batterie.sh (garde « aucune sortie Internet »)"
    echo "# dépôts signés : nom ; rôle ; adresses résolues AVANT la garde ($(sed -n '1s/^.* — \([0-9-]* [0-9:]* [+-][0-9]*\) — .*$/\1/p' "$F" 2>/dev/null)) — seules permises, tout protocole"
    echo "# P18-DNS-HOTE : AUCUNE requête DNS réelle pendant la batterie (ni getent, ni systemd-resolved, ni résolveur du bureau)"; } > "$L"
  for h in $DEPOTS; do
    l=$(grep -m1 "^$h|" "$F" 2>/dev/null); v4=$(cut -d'|' -f2 <<<"$l"); v6=$(cut -d'|' -f3 <<<"$l")
    for a in $v4; do x nft add element inet batterie_garde depots4 "{ $a }"; done
    for a in $v6; do x nft add element inet batterie_garde depots6 "{ $a }"; done
    # 09/12 (1er passage) : les CDN (CloudFront) répondent d'autres adresses à chaque requête ; curl et apt tombaient
    # hors liste. Épinglage : le nom résout EXACTEMENT les adresses permises pendant la série, retiré ensuite.
    if [ "$BLANC" != 1 ]; then for a in $v4 $v6; do echo "$a $h # batterie-liste-blanche" >> /etc/hosts; done; fi
    echo "$h ; $(sed -n "s/^$h=//p" <<<"$DEPOTS_ROLES") ; ${v4:-aucune IPv4} ${v6:-aucune IPv6}" >> "$L"
  done
  # Liste blanche de l'installation + P18 : AUCUN résolveur permis par la garde (P17S dns_lan4 retiré). Ceux du serveur sont notés.
  echo "# résolveurs du serveur (informatif, AUCUNE permission : requêtes de systemd-resolved jetées, dns_hote) :" >> "$L"
  for a in $( { sed -n 's/^nameserver[[:space:]]*//p' /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null
               resolvectl dns 2>/dev/null | sed 's/^[^:]*://' | tr ' ' '\n'; } | grep -E '^[0-9A-Fa-f.:]+$' | sort -u); do
    echo "résolveur $a : jeté sur $GARDE_IF pendant la batterie" >> "$L"
  done
}
garde_zero() {
  [ "${SANS_GARDE:-0}" = 1 ] && return 0
  # P15B-SORTIE : requêtes DNS jetées ENTRE deux séries (la remise à zéro les effacerait) : imputées à la série qui
  # commence (ARRÊT 97)
  local dc; dc=$(nft list counter inet batterie_garde dns_cg 2>/dev/null | awk '/packets/{print $2; exit}')
  local dj; dj=$(cat "$D/.dns-deja-juge" 2>/dev/null | grep -E "^[0-9]+$" || echo 0); rm -f "$D/.dns-deja-juge"
  DNS_ENTRE=$(( ${dc:-0} - dj )); [ "$DNS_ENTRE" -lt 0 ] && DNS_ENTRE=${dc:-0}
  dns_hote_juger "avant ${p:-?} (entre deux séries)" "$DNS_ENTRE"; DNS_ENTRE=$(( DNS_ENTRE + DNS_HOTE_IMPUTE ))
  local nj; nj=$(nft list counter inet batterie_garde ntp_jete 2>/dev/null | awk '/packets/{print $2; exit}')
  nj=$(( ${nj:-0} + $(nft list counter inet batterie_garde ntp_route 2>/dev/null | awk '/packets/{print $2; exit}' | grep . || echo 0) ))
  [ "$nj" = 0 ] || { echo "avant ${p:-?} : NTP hors chrony entre deux séries : $nj paquet(s) JETÉ(S)" >> "$D/sortie-internet.txt"; DNS_ENTRE=$(( DNS_ENTRE + nj )); }
  # P16S-ENO2 : paquets vers le faux Internet du banc jetés sur eno2 ENTRE deux séries : imputés à la série qui commence
  local be; be=$(nft list counter inet batterie_garde banc_eno2 2>/dev/null | awk '/packets/{print $2; exit}')
  [ "${be:-0}" = 0 ] || { echo "avant ${p:-?} : hors liste permise vers $GARDE_IF entre deux séries : $be paquet(s) JETÉ(S) $(nft list set inet batterie_garde eno2_vus4 2>/dev/null | tr -d '\n' | grep -o 'elements = {[^}]*}')" >> "$D/sortie-internet.txt"; DNS_ENTRE=$(( DNS_ENTRE + be )); }
  [ "$DNS_ENTRE" = 0 ] || echo "avant ${p:-?} : DNS de la batterie entre deux séries : $DNS_ENTRE requête(s) JETÉE(S)" >> "$D/sortie-internet.txt"
  x nft reset counters table inet batterie_garde >/dev/null 2>&1
  local e; for e in vus4 vus6 sortis4 sortis6 eno2_vus4 eno2_vus6 dns_hote_vus4 dns_hote_vus6; do x nft flush set inet batterie_garde $e 2>/dev/null; done
}
# P18-DNS-HOTE (choix ElectroniSafe) : requêtes amont de systemd-resolved (meta skuid systemd-resolve) JETÉES sur eno2.
# Non imputées (« hôte, hors produit », sur le modèle du NTP de chrony) seulement si leur origine est prouvée hors
# batterie et hors produit : la slice ne peut pas joindre 127.0.0.53/54 (dns_cg : jeté, ARRÊT 97), les unités du
# produit non plus (garde-hote-produit : jeté, ARRÊT 97), la box (rp-box) n'a pas accès à ce résolveur ; ET, dans la
# même fenêtre, AUCUNE requête de la slice n'a été jetée ($2 = 0). Sinon : imputées (DNS_HOTE_IMPUTE -> ARRÊT 97).
# Elles ne SORTENT jamais (jetées) : la capture de eno2 reste sans exception.
DNS_HOTE_IMPUTE=0
dns_hote_juger() {   # $1 = libellé ; $2 = requêtes de la slice jetées dans la même fenêtre
  DNS_HOTE_IMPUTE=0
  local dh sh; dh=$(nft list counter inet batterie_garde dns_hote 2>/dev/null | awk '/packets/{print $2; exit}')
  sh=$(nft list counter inet batterie_garde stub_hote 2>/dev/null | awk '/packets/{print $2; exit}')
  [ "${dh:-0}" = 0 ] && return 0
  local vus; vus=$(for e in dns_hote_vus4 dns_hote_vus6; do nft list set inet batterie_garde $e 2>/dev/null; done | tr -d '\n' | grep -o 'elements = {[^}]*}' | tr -s ' \t' ' ' | tr '\n' ' ')
  if [ "${2:-0}" = 0 ]; then
    echo "$1 DNS de l'HÔTE (systemd-resolved, hors batterie et hors produit) : $dh requête(s) JETÉE(S), aucune sortie, non imputée(s) ; demandes reçues par son résolveur local hors slice : ${sh:-?} ; ${vus:-}" >> "$D/sortie-internet.txt"
  else
    DNS_HOTE_IMPUTE=$dh
    echo "$1 DNS de l'HÔTE (systemd-resolved) : $dh requête(s) JETÉE(S), IMPUTÉE(S) à la batterie (la slice a tenté $2 requête(s) dans la même fenêtre : origine non prouvée) (ARRÊT 97) ; ${vus:-}" >> "$D/sortie-internet.txt"
  fi
}
garde_lire() {   # $1 = série ; écrit sortie-internet.txt ; « <jetés> <sortis> » (illisible = « 1 1 », jamais 0)
  [ "${SANS_GARDE:-0}" = 1 ] && { echo "0 0"; return; }
  [ "$BLANC" = 1 ] && { echo "$1 jete=0 sorti=0 permis=0 (à blanc)" >> "$D/sortie-internet.txt"; echo "0 0"; return; }
  local n p o
  n=$(nft list counter inet batterie_garde interdit 2>/dev/null | awk '/packets/{print $2; exit}')
  o=$(nft list counter inet batterie_garde sorti 2>/dev/null | awk '/packets/{print $2; exit}')
  # P15B-SORTIE : requêtes DNS jetées (slice de la batterie) = paquets jetés (illisible : jamais « 0 » par défaut)
  local dc; dc=$(nft list counter inet batterie_garde dns_cg 2>/dev/null | awk '/packets/{print $2; exit}')
  if [ -z "$dc" ]; then n=""; elif [ -n "$n" ]; then n=$(( n + dc - ${DNS_VOLONTAIRE:-0} )); fi
  # P16 ter (10/12/2026) : ces requêtes sont JUGÉES ici, avec la série ; garde_zero ne doit compter « entre deux séries »
  # que celles venues APRÈS ce relevé (sinon les 9 requêtes volontaires d'essai-garde-dns-hote étaient recomptées)
  # garde_lire tourne dans un sous-shell ($(garde_lire …)) : la valeur passe par un fichier, pas par une variable
  echo "${dc:-0}" > "$D/.dns-deja-juge"
  # NTP (verrou) : UDP 123 hors chrony, émis ou routé par l'hôte = jetés (ARRÊT 97) ; chrony noté à part
  local nj nr nc; nj=$(nft list counter inet batterie_garde ntp_jete 2>/dev/null | awk '/packets/{print $2; exit}')
  nr=$(nft list counter inet batterie_garde ntp_route 2>/dev/null | awk '/packets/{print $2; exit}')
  nc=$(nft list counter inet batterie_garde ntp_chrony 2>/dev/null | awk '/packets/{print $2; exit}')
  [ -n "$n" ] && n=$(( n + ${nj:-0} + ${nr:-0} ))
  [ "${nj:-0}${nr:-0}" = 00 ] || echo "$1 NTP hors chrony : ${nj:-0} émis par l'hôte, ${nr:-0} routé(s) : JETÉ(S) (ARRÊT 97)" >> "$D/sortie-internet.txt"
  local be; be=$(nft list counter inet batterie_garde banc_eno2 2>/dev/null | awk '/packets/{print $2; exit}')
  [ "${be:-0}" = 0 ] || { echo "$1 hors liste permise vers $GARDE_IF (émis ou routé par l'hôte, ICMP du noyau compris ; faux Internet du banc compris) : $be paquet(s) JETÉ(S) (ARRÊT 97)"
    nft list set inet batterie_garde eno2_vus4 2>/dev/null | tr -d '\n' | grep -o 'elements = {[^}]*}' | sed "s/^/  jeté sur $GARDE_IF ipv4 (adresse . protocole) /"
    nft list set inet batterie_garde eno2_vus6 2>/dev/null | tr -d '\n' | grep -o 'elements = {[^}]*}' | sed "s/^/  jeté sur $GARDE_IF ipv6 (adresse . protocole) /"; } >> "$D/sortie-internet.txt"
  [ "${nc:-0}" = 0 ] || echo "$1 NTP de chrony : $nc paquet(s) (hôte, hors produit)" >> "$D/sortie-internet.txt"
  dns_hote_juger "$1" "$(( ${dc:-0} - ${DNS_VOLONTAIRE:-0} ))"; [ -n "$n" ] && n=$(( n + DNS_HOTE_IMPUTE ))
  [ "${dc:-0}" = 0 ] || echo "$1 DNS de la batterie vers un vrai résolveur : $dc requête(s) JETÉE(S)$([ "${DNS_VOLONTAIRE:-0}" = 0 ] || echo " dont $DNS_VOLONTAIRE volontaire(s) de l'essai, prouvée(s) bloquée(s)") (noms : dns-$1.txt)" >> "$D/sortie-internet.txt"
  p=$(nft list counter inet batterie_garde permis 2>/dev/null | awk '/packets/{print $2; exit}')
  {
    echo "$1 jete=${n:-?} sorti=${o:-?} permis=${p:-0} $(date '+%F %T')"
    if [ "${n:-0}" != 0 ]; then
      nft list set inet batterie_garde vus4 2>/dev/null | tr -d '\n' | grep -o 'elements = {[^}]*}' | sed 's/^/  jeté ipv4 /'
      nft list set inet batterie_garde vus6 2>/dev/null | tr -d '\n' | grep -o 'elements = {[^}]*}' | sed 's/^/  jeté ipv6 /'
    fi
    if [ "${o:-0}" != 0 ]; then
      nft list set inet batterie_garde sortis4 2>/dev/null | tr -d '\n' | grep -o 'elements = {[^}]*}' | sed 's/^/  SORTI ipv4 /'
      nft list set inet batterie_garde sortis6 2>/dev/null | tr -d '\n' | grep -o 'elements = {[^}]*}' | sed 's/^/  SORTI ipv6 /'
    fi
  } >> "$D/sortie-internet.txt"
  echo "${n:-1} ${o:-1}"
}
# ---------------------------------------------------------------- contrôle par NOM (décision du 09/12/2026)
# Les requêtes DNS qui QUITTENT le banc (processus de cette unité vers n'importe quel résolveur, y compris 127.0.0.53 ;
# box et machines du banc via le serveur, sauf vers le faux Internet) sont copiées par la garde vers NFLOG 7 et relevées
# par tcpdump pendant chaque série. Tout nom hors des 7 de la liste blanche fait échouer la série (rc=97), même si
# l'adresse visée est permise (noms partageant un CDN : hub-data.crowdsec.net / version.crowdsec.net, 09/12).
DNS_PID=""
# Le relevé voit les requêtes que les PROCESSUS de l'unité envoient eux-mêmes (UDP/TCP 53, y compris vers le résolveur
# local 127.0.0.53 de systemd-resolved : la garde les copie au point de sortie du processus, AVANT que resolved ne les
# relaie de son propre cgroup ; le cache de resolved n'y change rien). Il serait AVEUGLE si la résolution passait par un
# intermédiaire hors de l'unité sans paquet port 53 : module NSS « resolve » (varlink vers systemd-resolved) ou cache
# nscd/unscd. Ces cas sont détectés au début ET à la fin de chaque série (un paquet peut changer nsswitch.conf) : série
# en échec (« CONTRÔLE-PAR-NOM-AVEUGLE »), jamais un faux « 0 nom ». Preuve : banc/preuve-dns-nom.sh (09/12/2026).
dns_aveugle() {   # écrit la raison ; code 0 si aveugle
  local r="" u
  grep -qE '^hosts:.*[[:space:]](resolve|mdns[a-z0-9_]*)([[:space:]]|$)' "${NSSWITCH:-/etc/nsswitch.conf}" 2>/dev/null \
    && r="$r nsswitch-hosts:$(sed -n 's/^hosts:[[:space:]]*//p' "${NSSWITCH:-/etc/nsswitch.conf}" | tr ' ' ',')"
  for u in nscd unscd; do systemctl -q is-active "$u" 2>/dev/null && r="$r cache-$u-actif"; done
  [ -n "$r" ] && { echo "${r# }"; return 0; }
  return 1
}
DNS_AVEUGLE=""
# ---------------------------------------------------------------- noms ATTENDUS par série (choix ElectroniSafe, 09/12/2026)
# ET Open, ClamAV, listes, catégories, courrier : JAMAIS permis (ni dans les 7 noms ni par adresse). Ils passent par le
# faux DNS (NXDOMAIN, aucune connexion) et échouent sans rien bloquer (évènement « listes non à jour »). Un nom n'est
# toléré que s'il est déclaré ci-dessous POUR LA SÉRIE (ou « * » : toutes), avec sa raison, ET servi par le faux DNS
# (présent dans faux-dns-requetes.txt pendant la série). Demandé hors faux DNS (relevé nflog) = échec, déclaré ou non.
# Nom non déclaré = échec. Paquet sorti = échec, sans exception. « *.suffixe » = sous-domaines de suffixe seulement.
# Noms lus dans le code (09/12/2026) ; toute autre série réseau du banc joint le faux Internet par ADRESSE (faux portail
# 198.51.100.90, faux DDNS 198.51.100.70, pebble, client.py …) ou par des noms réservés (*.test, *.example).
FAUX_LOCAL=127.0.0.35   # faux DNS du SERVEUR pendant l'installation (install.sh tourne hors de la box)
# Rspamd (09/12/2026) : AUCUN nom attendu, même pendant l'installation (rspamd arrêté par install.sh
# avant les paquets, needrestart suspendu, cartes en miroir local) : rspamd.com, surbl, manitu… = échec
# noms des fournisseurs de courrier (agent/ianpf_courrier_serveurs.py, OAuth Google / Microsoft) : JAMAIS attendus
# (choix ElectroniSafe, 09/12/2026) : le nettoyeur des boîtes est suspendu AVANT l'installation et le reste jusqu'à la fin ; un de ces
# noms dans une série = DÉFAUT DE SUSPENSION, la série échoue (signalé comme tel dans sortie-internet.txt)
NOMS_COURRIER="imap.gmail.com smtp.gmail.com accounts.google.com oauth2.googleapis.com gmail.googleapis.com www.googleapis.com people.googleapis.com login.microsoftonline.com graph.microsoft.com outlook.office365.com outlook.office.com imap-mail.outlook.com imap.mail.yahoo.com smtp.mail.yahoo.com imap.mail.me.com smtp.mail.me.com imap.aol.com smtp.aol.com imap.gmx.com imap.gmx.net mail.gmx.com imap.web.de imap.orange.fr imap.free.fr smtp.free.fr imap.sfr.fr imap.laposte.net"
NOMS_ATTENDUS="*|example.com www.example.com example.org example.net|témoins NOERROR du faux DNS : contrôle de faux-dns-banc.sh (box -> example.com) et rejeux (zone de banc/faux-dns.py)
installation|$(printf '_https._tcp.%s ' $DEPOTS)|APT 3 (Ubuntu 26.04) : requête SRV « _https._tcp.<dépôt> » avant chaque téléchargement, pour les 7 dépôts DÉJÀ autorisés (leurs adresses restent épinglées dans /etc/hosts) ; servie par le faux DNS local (NXDOMAIN), APT passe alors par l'adresse épinglée
*|*.example *.test *.invalid|noms réservés RFC 2606 / RFC 6761 des essais (c2-test.banc-ianpf.example, *.ianpf.test, imap.banc.test, exemple-interne.test) : inexistants sur Internet
*|*.100.51.198.in-addr.arpa *.113.0.203.in-addr.arpa *.2.0.192.in-addr.arpa *.8.b.d.0.1.0.0.2.ip6.arpa|résolution inverse (PTR) des adresses de documentation du faux Internet (Postfix, Rspamd)
installation|rules.emergingthreats.net www.openinfosecfoundation.org|install.sh -> ianpf-signatures suricata -> suricata-update : ET Open (rules.emergingthreats.net/open/suricata-<version>/emerging.rules.tar.gz ; index OISF s'il est consulté) ; échec voulu, règles gardées, évènement listes non à jour
installation|current.cvd.clamav.net database.clamav.net|install.sh -> ianpf-signatures clamav -> freshclam : version (TXT) puis base ; échec voulu, signatures gardées
installation|raw.githubusercontent.com cdn.jsdelivr.net feodotracker.abuse.ch www.spamhaus.org|install.sh -> ianpf-listes : hagezi TIF et DoH dibdot (GitHub, miroir jsDelivr), Feodo Tracker, Spamhaus DROP ; échec voulu, listes gardées
installation|dsi.ut-capitole.fr|install.sh -> systemctl start ianpf-categories-maj.service (agent/ianpf_categories.py : listes UT1, miroir olbat sur raw.githubusercontent.com). Cette unité tourne dans l'espace réseau de la BOX (NetworkNamespacePath=rp-box) : elle résout par l'Unbound de la box -> faux DNS du banc (journal faux-dns-requetes.txt), pas par le resolv.conf de l'installation ; échec voulu
preuve-rejeu-filtrage|rspamd.com maps.rspamd.com|TÉMOINS de preuve-rejeu-filtrage R21 (dig, pas Rspamd) : « rspamd.com » demandé par la box (dépôt APT : la zone n'est pas bloquée en entier) et « maps.rspamd.com » demandé par un PC (la vue ianpf_box ne le concerne pas), transmis au faux DNS. Rspamd lui-même : relevé à part (rspamd_fin), où *.rspamd.com n'est JAMAIS permis
rejeu-passerelle-rspamd4 rejeu-passerelle-rspamd4-v6 preuve-rejeu-courrier|paypal.com *.paypal.com paypal.fr *.paypal.fr|banc/rejeu-passerelle-rspamd4.py : usurpation de service@paypal.com (DMARC p=reject, SPF, MX) contrôlée par Rspamd ; zone de banc/faux-dns.py"
dns_attendus() {   # $1 = série : motifs déclarés pour elle (et pour toutes)
  local l ser
  while IFS= read -r l; do
    ser=${l%%|*}
    case " $ser " in *" * "*|*" $1 "*) l=${l#*|}; printf '%s\n' ${l%%|*} ;; esac
  done <<< "$NOMS_ATTENDUS"
}
nom_attendu() {   # $1 = nom ; la suite = motifs
  local n=$1 m; shift
  for m in "$@"; do
    case $m in \*.*) case $n in *"${m#\*}") return 0 ;; esac ;; *) [ "$n" = "$m" ] && return 0 ;; esac
  done
  return 1
}
FJ0=0   # lignes du journal du faux DNS avant la série
dns_debut() {   # $1 = série
  [ "${SANS_GARDE:-0}" = 1 ] && return 0
  [ "$BLANC" = 1 ] && { x tcpdump -i nflog:7 -n -l; return 0; }
  [ -n "$DNS_PID" ] && { kill "$DNS_PID" 2>/dev/null; wait "$DNS_PID" 2>/dev/null; }   # série sautée (continue)
  DNS_AVEUGLE=$(dns_aveugle) || DNS_AVEUGLE=""
  FJ0=$(wc -l < "$D/faux-dns-requetes.txt" 2>/dev/null || echo 0)
  : > "$D/dns-$1.txt"
  tcpdump -i nflog:7 -n -l >> "$D/dns-$1.txt" 2>/dev/null & DNS_PID=$!
  sleep 1
}
dns_fin() {   # $1 = série ; écrit sortie-internet.txt ; renvoie le nombre de noms en échec
  [ "${SANS_GARDE:-0}" = 1 ] && { echo 0; return; }
  if [ "$BLANC" = 1 ]; then
    { echo "$1 noms-dns (à blanc) : relevé direct hors liste=0 ; faux DNS : attendus=0 non déclarés=0"
      dns_attendus "$1" | sed 's/^/  déclaré attendu (via faux DNS seulement) : /'; } >> "$D/sortie-internet.txt"
    echo 0; return
  fi
  sleep 1; [ -n "$DNS_PID" ] && { kill "$DNS_PID" 2>/dev/null; wait "$DNS_PID" 2>/dev/null; }; DNS_PID=""
  local tous n att hors7="" faux="" att_ok="" hors_f="" av nb
  # (a) relevé direct (nflog 7) : requêtes qui ne vont PAS au faux DNS. Seuls les 7 dépôts, pendant l'installation.
  tous=$(grep -oE '(A|AAAA|ANY|CNAME|MX|TXT|SRV|PTR|NS|SOA|HTTPS|SVCB)\? [^ ]+' "$D/dns-$1.txt" 2>/dev/null | awk '{print tolower($2)}' | sed 's/\.$//' | sort -u)
  for n in $tous; do
    { [ "$1" = installation ] && printf '%s\n' $DEPOTS | grep -qxF "$n"; } && continue
    # P15B-SORTIE : nom de l'essai VOLONTAIRE (essai-garde-dns-hote), seulement s'il a été PROUVÉ jeté
    { [ "$1" = essai-garde-dns-hote ] && printf '%s\n' $DNS_NOMS_VOLONTAIRES | grep -qxF "$n"; } && continue
    hors7="$hors7 $n"
  done
  # (b) requêtes SERVIES par le faux DNS pendant la série (son journal : heure client nom type code)
  tail -n +$((FJ0 + 1)) "$D/faux-dns-requetes.txt" 2>/dev/null > "$D/dns-$1-faux.txt"
  faux=$(awk '{print tolower($4)}' "$D/dns-$1-faux.txt" | sed 's/\.$//' | sort -u)
  att=$(dns_attendus "$1")
  for n in $faux; do
    # shellcheck disable=SC2086
    if nom_attendu "$n" $att; then att_ok="$att_ok $n"; else hors_f="$hors_f $n"; fi
  done
  av=$(dns_aveugle) || av=""; av="${DNS_AVEUGLE:-}${DNS_AVEUGLE:+ }$av"
  nb=$(( $(printf '%s\n' $hors7 | grep -c .) + $(printf '%s\n' $hors_f | grep -c .) ))
  [ -n "${av// /}" ] && nb=$((nb + 1))
  {
    echo "$1 noms-dns : relevé direct=$(printf '%s\n' $tous | grep -c .) dont hors liste=$(printf '%s\n' $hors7 | grep -c .) ; servis par le faux DNS=$(printf '%s\n' $faux | grep -c .) dont attendus=$(printf '%s\n' $att_ok | grep -c .) non déclarés=$(printf '%s\n' $hors_f | grep -c .)"
    for n in $att_ok; do
      echo "  attendu via faux DNS : $n ($(awk -v n="$n" 'tolower($4)==n || tolower($4)==n"." {print $5"/"$6}' "$D/dns-$1-faux.txt" | sort -u | tr '\n' ' '| sed 's/ $//'))"
    done
    for n in $hors7; do
      # shellcheck disable=SC2086
      if nom_attendu "$n" $att; then echo "  NOM HORS LISTE (déclaré attendu mais PAS servi par le faux DNS) $n"
      else echo "  NOM HORS LISTE (pas servi par le faux DNS) $n"; fi
    done
    for n in $hors_f; do
      if printf '%s
' $NOMS_COURRIER | grep -qxF "$n"; then
        echo "  NOM HORS LISTE (fournisseur de courrier : DÉFAUT DE SUSPENSION du nettoyeur ianpf-courrier) $n"
      else echo "  NOM HORS LISTE (servi par le faux DNS, non déclaré pour cette série) $n"; fi
    done
    [ -n "${av// /}" ] && echo "  NOM HORS LISTE CONTRÔLE-PAR-NOM-AVEUGLE:${av// /_}"
  } >> "$D/sortie-internet.txt"
  echo "$nb"
}
# ---------------------------------------------------------------- PORTAIL RÉEL : jamais contacté (choix ElectroniSafe, 09/12/2026)
# 09/12/2026 : preuve-pays demandait portail.electronisafe.cloud au vrai DNS de l'HÔTE ; la tâche statistiques du banc
# écrivait au vrai portail. AUCUNE exception : un nom *.electronisafe.* / electronisafe.* dans le relevé DNS (direct
# nflog 7, HÔTE compris : 127.0.0.53, ou faux DNS) ou une connexion de l'hôte ou de la box vers les adresses actuelles
# du portail = série en échec, motif « PORTAIL RÉEL CONTACTÉ ». Ce nom n'est déclaré attendu dans AUCUNE série
# (contrôlé au démarrage et par essai-noms-attendus.sh). Bilan de fin : « portail réel : N ».
PORTAIL_NOM=portail.electronisafe.cloud
PORTAIL_RE='(^|\.)electronisafe\.[a-z0-9-]+$'
SI0=0   # lignes de sortie-internet.txt avant la série
portail_declare() {   # noms déclarés attendus qui visent le portail réel (doit rester VIDE)
  cut -d'|' -f2 <<<"$NOMS_ATTENDUS" | tr ' ' '\n' | sed 's/^\*\.//' | tr 'A-Z' 'a-z' | grep -E 'electronisafe' | sort -u
}
portail_adresses() {   # adresses actuelles du portail (résolues UNE fois, avant toute série et tout faux DNS)
  # P15B-SORTIE : plus AUCUNE résolution du nom du portail par le banc (c'était une vraie requête DNS à chaque
  # batterie) : liste fixe PORTAIL_REEL_IPS seulement ; sinon contrôle par NOM, et la capture de eno2 voit toute
  # connexion vers une adresse publique, portail compris
  if [ -n "${PORTAIL_REEL_IPS+x}" ]; then printf '%s\n' $PORTAIL_REEL_IPS; fi
  return 0
}
portail_poser() {   # relevé des connexions de l'HÔTE (sortie) et du transit vers le portail : copiées vers NFLOG 7
  [ "${SANS_GARDE:-0}" = 1 ] && return 0
  local a4 a6
  a4=$(printf '%s\n' $PORTAIL_IPS | grep -v : | paste -sd, -); a6=$(printf '%s\n' $PORTAIL_IPS | grep : | paste -sd, -)
  [ -z "$a4$a6" ] && return 1
  x nft delete table inet batterie_portail 2>/dev/null
  x nft -f - <<NFT
table inet batterie_portail {
  counter portail { }
  chain sortie { type filter hook output priority -400; policy accept;
    ${a4:+ip daddr { $a4 \} counter name portail log group 7}
    ${a6:+ip6 daddr { $a6 \} counter name portail log group 7}
  }
  chain transit { type filter hook forward priority -400; policy accept;
    ${a4:+ip daddr { $a4 \} counter name portail log group 7}
    ${a6:+ip6 daddr { $a6 \} counter name portail log group 7}
  }
}
NFT
}
portail_debut() { SI0=$(wc -l < "$D/sortie-internet.txt" 2>/dev/null || echo 0); }
portail_reel() {   # $1 = série ; écrit sortie-internet.txt ; renvoie le nombre de contacts avec le portail réel
  local noms ips="" ip n=0 l
  noms=$( { grep -oE '[A-Z]+\? [^ ]+' "$D/dns-$1.txt" 2>/dev/null | awk '{print $2}'
            awk '{print $4}' "$D/dns-$1-faux.txt" 2>/dev/null; } | tr 'A-Z' 'a-z' | sed 's/\.$//' | grep -E "$PORTAIL_RE" | sort -u)
  for ip in $PORTAIL_IPS; do
    l=$( { grep -F "> $ip." "$D/dns-$1.txt" 2>/dev/null
           tail -n +$((SI0 + 1)) "$D/sortie-internet.txt" 2>/dev/null | grep -F -e " $ip " -e " $ip:" -e " $ip." ; } | grep -c .)
    [ "$l" -gt 0 ] && { ips="$ips $ip($l)"; n=$((n + l)); }
  done
  n=$((n + $(printf '%s\n' $noms | grep -c .)))
  if [ "$n" -gt 0 ]; then
    { echo "$1 PORTAIL RÉEL CONTACTÉ : $n (aucune exception possible)"
      for l in $noms; do echo "  PORTAIL RÉEL CONTACTÉ (nom demandé) $l"; done
      for l in $ips; do echo "  PORTAIL RÉEL CONTACTÉ (connexion vers l'adresse du portail) $l"; done; } >> "$D/sortie-internet.txt"
  fi
  echo "$n"
}
portail_total() {   # $1 = journal : somme des contacts notés par série
  grep -oE 'PORTAIL RÉEL CONTACTÉ=[0-9]+' "$1" 2>/dev/null | cut -d= -f2 | awk '{s += $1} END {print s + 0}'
}
# fin portail_reel
# ---------------------------------------------------------------- RSPAMD : aucun tiers pendant TOUTE la batterie (09/12/2026)
# Rspamd (utilisateur _rspamd, espace réseau rp-box) résout par l'Unbound de la BOX (127.0.0.1) : ses requêtes n'arrivent
# au faux DNS que si Unbound les transmet, et la vue ianpf_box répond NXDOMAIN à *.rspamd.com SANS rien transmettre ;
# le relevé par nom ne les voyait donc pas. Ici, chaque requête DNS de _rspamd et chaque paquet de _rspamd hors boucle
# locale sont copiés vers NFLOG 8 dans rp-box et relevés série par série (dns-<série>-rspamd.txt). Échec (rc=97,
# « RSPAMD-TIERS=n ») : *.rspamd.com ou une liste / un service externe demandé (AUCUNE exception, même déclaré), un nom
# non déclaré pour la série, ou un paquet de Rspamd hors boucle locale.
RSPAMD_PID=""
RSPAMD_LISTES='(^|\.)(rspamd\.com|surbl\.org|uribl\.com|spamhaus\.org|dnswl\.org|mailspike\.net|senderscore\.com|spameatingmonkey\.net|msbl\.org|virusfree\.cz|blocklist\.de|sorbs\.net|abuseat\.org|barracudacentral\.org|sblam\.com|nixspam\.net|abuse\.ch|phishtank\.com|openphish\.com|dcc-servers\.net|razor2\.cloudmark\.com|pyzor\.org|interserver\.net|spamcop\.net|manitu\.net|ix\.dnsbl\.manitu\.net)$'
rspamd_poser() {   # table de relevé dans rp-box ; 1 = impossible (noté, contrôle Rspamd absent : série non probante)
  [ "${SANS_GARDE:-0}" = 1 ] && return 0
  ip netns list 2>/dev/null | grep -qw rp-box || return 1
  id -u _rspamd >/dev/null 2>&1 || return 1
  x ip netns exec rp-box nft delete table inet batterie_rspamd 2>/dev/null
  x ip netns exec rp-box nft -f - <<'NFT'
table inet batterie_rspamd {
  chain sortie {
    type filter hook output priority -400; policy accept;
    meta skuid "_rspamd" meta l4proto { tcp, udp } th dport 53 log group 8
    meta skuid "_rspamd" oifname != "lo" log group 8
  }
}
NFT
}
rspamd_debut() {   # $1 = série
  [ "${SANS_GARDE:-0}" = 1 ] && return 0
  [ "$BLANC" = 1 ] && { x ip netns exec rp-box tcpdump -i nflog:8 -n -l; return 0; }
  [ -n "$RSPAMD_PID" ] && { kill "$RSPAMD_PID" 2>/dev/null; wait "$RSPAMD_PID" 2>/dev/null; }
  : > "$D/dns-$1-rspamd.txt"
  ip netns exec rp-box tcpdump -i nflog:8 -n -l >> "$D/dns-$1-rspamd.txt" 2>/dev/null & RSPAMD_PID=$!
}
# Noms de BOUCLE LOCALE (09/12) : Rspamd demande « localhost » (AAAA) à l'Unbound de la box, qui y répond
# lui-même (zone locale « localhost » d'Unbound, RFC 6761) : rien ne sort, ce n'est pas un tiers. Seuls ces noms exacts
# sont acceptés (localhost, *.localhost, localhost.localdomain, ip6-localhost, ip6-loopback), comptés à part ; aucun
# autre nom n'est ouvert, et les paquets hors boucle locale restent un échec.
nom_boucle_locale() { grep -qE '^(localhost|[a-z0-9-]+\.localhost|localhost\.localdomain|ip6-localhost|ip6-loopback)$' <<<"$1"; }
# Noms INVERSES des plages PRIVÉES (10/12 : Rspamd demande « 1.0.99.10.in-addr.arpa ») : l'Unbound de la
# box les sert LUI-MÊME (zones locales « static » par défaut, RFC 6303 : 10.in-addr.arpa, 16..31.172.in-addr.arpa,
# 168.192.in-addr.arpa, d.f.ip6.arpa ; vu au banc par list_local_zones ; faux DNS : 0 question pendant la série).
# Acceptés comme la boucle locale, comptés à part, SEULEMENT si « unblock-lan-zones » n'est pas posé dans la
# configuration d'Unbound (sinon ils partiraient vers l'amont : tiers).
UNBOUND_CONF_BOX=${UNBOUND_CONF_BOX:-/etc/ianpf/unbound.conf}
nom_inverse_prive() {
  [ -r "$UNBOUND_CONF_BOX" ] && ! grep -qE '^[[:space:]]*unblock-lan-zones:[[:space:]]*"?yes' "$UNBOUND_CONF_BOX" || return 1
  grep -qE '^(([0-9]{1,3}\.){0,3}10\.in-addr\.arpa|([0-9]{1,3}\.){0,2}(1[6-9]|2[0-9]|3[01])\.172\.in-addr\.arpa|([0-9]{1,3}\.){0,2}168\.192\.in-addr\.arpa|([0-9a-f]\.){0,30}d\.f\.ip6\.arpa)$' <<<"$1"
}
rspamd_fin() {   # $1 = série ; écrit sortie-internet.txt ; renvoie le nombre de défauts
  [ "${SANS_GARDE:-0}" = 1 ] && { echo 0; return; }
  [ -n "$RSPAMD_PID" ] && { kill "$RSPAMD_PID" 2>/dev/null; wait "$RSPAMD_PID" 2>/dev/null; }; RSPAMD_PID=""
  local f=$D/dns-$1-rspamd.txt noms n att tiers="" hors="" boucle="" inv="" cx nb
  noms=$(grep -oE '[A-Z]+\? [^ ]+' "$f" 2>/dev/null | awk '{print $2}' | tr 'A-Z' 'a-z' | sed 's/\.$//' | sort -u)
  att=$(dns_attendus "$1")
  for n in $noms; do
    if grep -qE "$RSPAMD_LISTES" <<<"$n"; then tiers="$tiers $n"
    elif nom_boucle_locale "$n"; then boucle="$boucle $n"
    elif nom_inverse_prive "$n"; then boucle="$boucle $n"; inv="$inv $n"
    # shellcheck disable=SC2086
    elif ! nom_attendu "$n" $att; then hors="$hors $n"; fi
  done
  # paquets hors boucle locale (oifname != lo) : toute ligne IP dont la destination n'est ni 127.x ni ::1
  cx=$(grep -E ' IP6? ' "$f" 2>/dev/null | grep -vE '> (127\.[0-9.]+|::1)\.' | grep -c .)
  nb=$(( $(printf '%s\n' $tiers | grep -c .) + $(printf '%s\n' $hors | grep -c .) + cx ))
  {
    echo "$1 rspamd : noms demandés=$(printf '%s\n' $noms | grep -c .) dont tiers=$(printf '%s\n' $tiers | grep -c .) boucle locale (acceptés)=$(printf '%s\n' $boucle | grep -c .) non déclarés=$(printf '%s\n' $hors | grep -c .) ; paquets hors boucle locale=$cx"
    for n in $inv; do echo "  rspamd : inverse privé servi par l'Unbound de la box (RFC 6303, accepté) $n"; done
    for n in $tiers; do echo "  RSPAMD TIERS (liste ou service externe : aucune exception) $n"; done
    for n in $hors; do echo "  RSPAMD NOM HORS LISTE (non déclaré pour cette série) $n"; done
    [ "$cx" != 0 ] && grep -E ' IP6? ' "$f" | grep -vE '> (127\.[0-9.]+|::1)\.' | head -5 | sed 's/^/  RSPAMD CONNEXION HORS BOUCLE LOCALE /'
  } >> "$D/sortie-internet.txt"
  echo "$nb"
}
# fin rspamd_fin
FL_PID=""
faux_local_on() {   # faux DNS du serveur pour install.sh, même journal que celui de la box (client 127.0.0.1)
  [ "$BLANC" = 1 ] && { x python3 -I banc/faux-dns.py --ecoute "$FAUX_LOCAL" --journal "$D/faux-dns-requetes.txt"; return 0; }
  printf 'nameserver %s\noptions timeout:2 attempts:1\n' "$FAUX_LOCAL" > "$D/resolv-faux.conf"
  python3 -I banc/faux-dns.py --ecoute "$FAUX_LOCAL" --journal "$D/faux-dns-requetes.txt" >> "$D/faux-dns-local.log" 2>&1 &
  FL_PID=$!
  local i
  for i in $(seq 1 20); do
    [ "$(dig +short +time=1 +tries=1 example.com "@$FAUX_LOCAL" 2>/dev/null | head -1)" = 198.51.100.80 ] && return 0
    sleep 0.5
  done
  return 1
}
faux_local_off() { [ -n "$FL_PID" ] && { kill "$FL_PID" 2>/dev/null; wait "$FL_PID" 2>/dev/null; }; FL_PID=""; return 0; }
# P15B-SORTIE : unités passagères lancées par la batterie (systemd-run) placées d'office dans la slice de la batterie
# (banc/systemd-run-banc, en tête du PATH) : couvertes par la même garde DNS, même un essai futur oublié
mkdir -p "$D/.banc-bin"; printf '#!/bin/bash\nexec /bin/bash "%s" "$@"\n' "$SRC/banc/systemd-run-banc" > "$D/.banc-bin/systemd-run"
chmod 755 "$D/.banc-bin/systemd-run"; export PATH="$D/.banc-bin:$PATH"
export SYSTEMD_RUN_BANC_SLICE=$SLICE_BANC
# P16-IMAP (10/12/2026) : 1 paquet vers 142.251.168.109:993 (IMAP de la vraie boîte) jeté pendant
# l'installation (rc=97). Cause : le nettoyeur tournait ENCORE quand les gardes ont été posées (garde_poser, puis
# garde-hote-produit 13:54:17 « règle posée : ianpf-courrier.service ») ; sa session IMAP a été coupée en plein vol
# (journal 13:54:39 « TimeoutError, nouvel essai dans 5 s »), son arrêt (13:55:11) n'a pu fermer proprement la
# connexion côté serveur, et un paquet tardif de ce flux (réponse du noyau de rp-box à une réémission du serveur) a
# été jeté après la remise à zéro. Le nettoyeur est désormais arrêté AVANT toute garde, réseau encore ouvert : sa
# déconnexion se termine des deux côtés ; il reste arrêté pendant toute la batterie (stop seulement : ni disable,
# ni compte, ni jeton, ni configuration touchés ; choix ElectroniSafe).
if [ "$BLANC" != 1 ] && systemctl -q is-active ianpf-courrier.service 2>/dev/null; then
  sorties_noter_initial   # état « active » noté AVANT l'arrêt (rien d'autre n'est arrêté ici)
  grep -qx ianpf-courrier.service "$D/sorties-suspendues.txt" 2>/dev/null || echo ianpf-courrier.service >> "$D/sorties-suspendues.txt"
  courrier_arreter; note "ianpf-courrier arrêté AVANT la pose des gardes (P16-IMAP : déconnexion IMAP terminée réseau ouvert)"
fi
# P18-DNS-HOTE : AVANT la garde, réseau encore ouvert (comme l'arrêt du nettoyeur ci-dessus) :
#   1. les 7 dépôts sont résolus une fois (depots_resoudre : dig direct, rien confié à systemd-resolved) ;
#   2. l'Unbound de la box passe au faux DNS. Le 11/12/2026 : ses forward-addr (86.54.11.1, 9.9.9.9), routés par l'hôte
#      (rp-box up0 -> rp-up -> eno2), étaient jetés entre la pose de la garde et le premier « faux-dns-banc.sh on »
#      (00:55:10 -> 00:55:53) et imputés à l'installation. Échec ici : refait avant chaque série (série non jouée, rc=92).
if [ "${SANS_GARDE:-0}" != 1 ]; then
  depots_resoudre
  note "dépôts résolus AVANT la garde : $(grep -v '^#' "$D/depots-adresses.txt" 2>/dev/null | awk -F'|' '$2$3 != "" {n++} END {print n+0}')/$(printf '%s\n' $DEPOTS | grep -c .) nom(s) avec adresse (depots-adresses.txt)"
  x env FAUX_DNS_JOURNAL="$D/faux-dns-requetes.txt" bash banc/faux-dns-banc.sh on >> "$D/faux-dns.log" 2>&1 \
    || note "faux-dns : ERREUR avant la garde (faux-dns.log) ; refait avant chaque série"
fi
garde_poser
[ "${SANS_GARDE:-0}" = 1 ] || [ "$BLANC" = 1 ] || nft list table inet batterie_garde >/dev/null 2>&1 \
  || note "garde-sortie ERREUR : table nft non posée (toutes les séries échoueront tant qu'elle manque)"
# P15B-SORTIE : batterie hors de sa slice, ou garde DNS de la slice non posée = AUCUNE série (rien ne doit pouvoir
# résoudre un vrai nom sans être jeté et compté)
if [ "${SANS_GARDE:-0}" != 1 ] && [ "$BLANC" != 1 ]; then
  case "$CG" in "/$SLICE_BANC_CG"/*) ;; *) maj_hote_remettre; arret_sortir slice-banc "batterie hors de $SLICE_BANC ($CG) : lancer par « --detacher » ou « systemd-run --slice=$SLICE_BANC »" ;; esac
  nft list chain inet batterie_garde sortie 2>/dev/null | grep -q 'counter name "dns_cg".* drop' \
    || { maj_hote_remettre; arret_sortir garde-dns "garde DNS de la slice NON posée (règle « dns_cg drop » absente)"; }
fi
# portail réel : aucun nom déclaré attendu (refus de démarrer sinon), adresses actuelles, relevé des connexions de l'hôte
pd=$(portail_declare)
if [ -n "$pd" ]; then maj_hote_remettre; arret_sortir portail-declare "nom du portail réel déclaré attendu ($pd) — interdit dans toute série"; fi
PORTAIL_IPS=$(portail_adresses)
if [ "$BLANC" != 1 ] && [ "${SANS_GARDE:-0}" != 1 ]; then
  rspamd_poser || note "rspamd : relevé de ses requêtes NON posé (rp-box ou _rspamd absent) : contrôle « aucun tiers » de Rspamd absent"
fi
if [ "$BLANC" != 1 ] && [ "${SANS_GARDE:-0}" != 1 ]; then
  if [ -z "$PORTAIL_IPS" ]; then note "portail réel : adresses introuvables, contrôle par NOM seulement"
  else portail_poser || note "portail réel : relevé des connexions NON posé (contrôle par NOM seulement)"
       note "portail réel : adresses relevées $(printf '%s ' $PORTAIL_IPS)"; fi
fi
# P15B-SORTIE (10/12/2026) : capture de la SORTIE de eno2 pendant toute la batterie (en-têtes seulement, hors SSH
# d'administration et interface du banc), liée à l'unité de la batterie (arrêtée avec elle, même tuée). Posée APRÈS la
# résolution unique des adresses du portail. Analysée après chaque série : tout paquet sorti non voulu = ARRÊT 97.
CAPTURE=0
if [ "$BLANC" != 1 ] && [ "${SANS_GARDE:-0}" != 1 ]; then
  if bash banc/capture-sortie.sh poser "$D" "$(basename "$CG")" > "$D/capture-sortie.txt" 2>&1; then CAPTURE=1; CAP_DEPUIS=$(date +%s)
  else maj_hote_remettre; arret_sortir capture-sortie "capture de la sortie de eno2 NON posée (capture-sortie.txt)"; fi
fi

# ---------------------------------------------------------------- CAPI CrowdSec coupée pendant TOUTE la batterie
# Réversible : état d'avant noté UNE fois (capi-avant.json, reprise comprise), « ianpf-crowdsec-capi non » (surcouche
# config.yaml.local, identifiants gardés), état remis à la fin (« oui » seulement si des identifiants existaient : jamais
# d'enregistrement par la batterie).
CAPI=/opt/ianpf/bin/ianpf-crowdsec-capi
capi_couper() {
  local f=$D/capi-avant.json
  if [ ! -s "$f" ]; then
    if [ -x "$CAPI" ]; then x "$CAPI" etat > "$f" 2>/dev/null || echo '{"choix": "inconnu"}' > "$f"
    else echo '{"choix": "absent (version sans ianpf-crowdsec-capi)"}' > "$f"; fi
  fi
  [ -x "$CAPI" ] && x "$CAPI" non && note "CAPI CrowdSec coupée ($1) ; avant : $(tr -d '\n' < "$f")"
}
capi_remettre() {
  local f=$D/capi-avant.json
  grep -q '"choix": "oui"' "$f" 2>/dev/null || { note "CAPI CrowdSec : laissée désactivée (état d'avant : $(tr -d '\n' < "$f" 2>/dev/null))"; return 0; }
  if grep -q '"identifiants": true' "$f" && x "$CAPI" oui; then note "CAPI CrowdSec : état d'avant remis (oui)"
  else note "CAPI CrowdSec : état d'avant « oui » NON remis (identifiants absents : à réactiver par l'interface)"; fi
}
# MINUTERIES-BANC (10/12/2026) : le CrowdSec du banc a été inscrit et relié à la CAPI (CrowdSec SAS) du 07/12 08:58 au
# 09/12 15:55 (inscription par le postinst du paquet, debconf crowdsec/capi par défaut « true »). Au banc, la CAPI n'est
# JAMAIS reprise (capi_remettre n'est plus appelé) : elle est VÉRIFIÉE coupée au début et en fin de batterie, choix
# « non » ET « cscli capi status » qui dit « must be configured » (credentials_path vide). Sinon : ARRÊT (début) ou
# ligne comptée rc=98 (fin). Les identifiants existants du banc ne sont jamais effacés (preuve).
capi_verifier() {   # <moment> ; code 0 si coupée
  [ "$BLANC" = 1 ] && return 0
  local ns="" st ch f=$D/capi-$1.txt
  ip netns list 2>/dev/null | grep -q '^rp-box\b' && ns="ip netns exec rp-box"
  ch=$([ -x "$CAPI" ] && "$CAPI" etat 2>/dev/null | tr -d '\n')
  st=$(timeout 60 $ns "${CSCLI_BANC:-cscli}" capi status 2>&1)
  # 16/12 : banc NEUF (aucune box installée au début) : l'outil de la box est absent, seul l'avis de
  # CrowdSec compte au DÉBUT ; après l'installation et en fin de batterie, le choix « non » reste exigé
  local neuf=0; [ ! -x "$CAPI" ] && [ "$1" = debut ] && neuf=1 && ch="${ch:-absent (aucune box installée au début de la batterie)}"
  { echo "# $(date '+%F %T') CAPI ($1)"; echo "etat : ${ch:-?}"; echo "## cscli capi status"; echo "$st"; } > "$f"
  if { [ $neuf = 1 ] || printf '%s' "$ch" | grep -q '"choix": "non"'; } && printf '%s' "$st" | grep -qi 'must be configured'; then
    note "capi-banc-$1 rc=0 0s ok=1 ko=0 CAPI CrowdSec coupée (choix non ; cscli capi status : must be configured)"; return 0
  fi
  note "capi-banc-$1 rc=98 0s ok=0 ko=1 ARRÊT : CAPI CrowdSec NON coupée au banc (capi-$1.txt)"; return 1
}
# CrowdSec et son videur tournent VRAIMENT après l'installation (sinon : ARRÊT de la batterie)
crowdsec_verifier() {   # écrit crowdsec-apres-installation.txt ; renvoie 0 si tout va bien
  [ "$BLANC" = 1 ] && { x cscli metrics; x cscli bouncers list; x nft list tables; return 0; }
  local ns="" f=$D/crowdsec-apres-installation.txt e=0 b
  ip netns list 2>/dev/null | grep -q '^rp-box\b' && ns="ip netns exec rp-box"
  {
    echo "# $(date '+%F %T') — CrowdSec après l'installation (espace réseau : ${ns:-hôte})"
    echo "## cscli metrics"; timeout 60 $ns cscli metrics 2>&1 | head -40 || true
    echo "## cscli bouncers list"; timeout 60 $ns cscli bouncers list 2>&1 || true
    echo "## tables nft"; $ns nft list tables 2>&1 || true
  } > "$f"
  timeout 60 $ns cscli metrics >/dev/null 2>&1 || { note "crowdsec : « cscli metrics » en échec (API locale muette)"; e=1; }
  b=$(timeout 60 $ns cscli bouncers list -o json 2>/dev/null | python3 -c 'import json,sys
try: print(len(json.load(sys.stdin) or []))
except Exception: print(0)')
  [ "${b:-0}" -ge 1 ] || { note "crowdsec : aucun videur enregistré (cscli bouncers list)"; e=1; }
  $ns nft list tables 2>/dev/null | grep -q crowdsec || { note "crowdsec : table nft du videur absente (espace ${ns:+rp-box}${ns:-hôte})"; e=1; }
  # 09/12/2026 : videur dans l'espace de l'HÔTE (unité d'espace réseau écrasée) -> API locale injoignable, table côté hôte
  local nsc nsb
  nsc=$(systemctl show -p NetworkNamespacePath --value crowdsec 2>/dev/null)
  nsb=$(systemctl show -p NetworkNamespacePath --value crowdsec-firewall-bouncer 2>/dev/null)
  [ "$nsb" = "$nsc" ] || { note "crowdsec : videur dans un AUTRE espace réseau que crowdsec (videur « ${nsb:-hôte} », crowdsec « ${nsc:-hôte} »)"; e=1; }
  if [ -n "$ns" ] && nft list tables 2>/dev/null | grep -qE '^table ip6? crowdsec'; then
    note "crowdsec : table du videur côté HÔTE (elle doit être dans rp-box seulement)"; e=1
  fi
  sleep 15   # le videur tire ses décisions toutes les 10 s (update_frequency)
  timeout 60 $ns cscli bouncers list -o json 2>/dev/null | python3 -c 'import datetime, json, sys
b = json.load(sys.stdin) or []
def recent(t):
    try:
        d = datetime.datetime.strptime(str(t)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return False
    return (datetime.datetime.now(datetime.timezone.utc) - d).total_seconds() < 600
sys.exit(0 if any(recent(x.get("last_pull")) for x in b) else 1)' 2>/dev/null \
    || { note "crowdsec : le videur n'a pas tiré ses décisions de l'API locale depuis 10 min (last_pull)"; e=1; }
  systemctl is-active --quiet crowdsec && systemctl is-active --quiet crowdsec-firewall-bouncer \
    || { note "crowdsec : service crowdsec ou crowdsec-firewall-bouncer arrêté"; e=1; }
  return $e
}
capi_couper "début de batterie"
capi_verifier debut || { maj_hote_remettre; arret_sortir capi-banc "CAPI CrowdSec NON coupée au début de la batterie (capi-debut.txt)"; }
# MINUTERIES-BANC : tout ce qui télécharge est arrêté et désactivé AVANT la première série (contrôlé, compté)
telechargements_banc debut; [ $? = 2 ] && { maj_hote_remettre; arret_sortir minuteries-banc "téléchargements du banc NON arrêtés au début (minuteries-banc-debut.txt)"; }

# ---------------------------------------------------------------- débit avec / sans M5
SANS_M5="--set stream.memcap=64mb --set stream.reassembly.memcap=256mb --set stream.reassembly.depth=1mb --set stream.memcap-policy=ignore --set stream.reassembly.memcap-policy=ignore --set flow.memcap-policy=ignore"
debit_m5() {
  local c=${COEURS_M5:-2} m rc=0
  for m in avec sans; do
    if [ "$m" = sans ]; then SE=$SANS_M5; else SE=""; fi
    COEURS="$c" SURICATA_EXTRA="$SE" x timeout 3600 bash banc/mesure-debit.sh "$D/debit-m5-$m" >> "$D/mesure-debit-m5.log" 2>&1 || rc=$?
  done
  {
    echo "# Débit inspecté avec / sans les plafonds de réassemblage de Suricata (M5) — $c cœurs, $(date '+%F %T')"
    echo
    echo "« sans » = valeurs par défaut de Suricata (stream 64 Mo, réassemblage 256 Mo, profondeur 1 Mo, politique ignore)."
    echo
    echo "| Flux | Avec M5 | Sans M5 |"
    echo "|---|---|---|"
    for f in tcp http https; do
      lire_debit() { grep -E "^DEBIT\[$c-coeurs $f\]" "$D/debit-m5-$1/debit.txt" 2>/dev/null | head -1 | sed -E 's/^DEBIT\[[^]]*\] *//; s/ *\|.*//'; }
      echo "| $f | $(lire_debit avec) | $(lire_debit sans) |"
    done
  } > "$D/debit-m5.md"
  return $rc
}

# ---------------------------------------------------------------- séries
BOX_IP=$(sed -n 's/^BOX_IP=//p' /etc/ianpf/ianpf.conf 2>/dev/null | tr -d '"')
DOM_MAIL=$(sed -n 's/^DOMAINE_MAIL=//p' /etc/ianpf/ianpf.conf 2>/dev/null | tr -d '"')
H6=${PASSERELLE_HOTE6:-$(ip -n rp-box -6 addr show scope global 2>/dev/null | awk '/inet6/{sub(/\/.*/, "", $2); print $2; exit}')}
# LISTES (10/12/2026 : ianpf-listes a téléchargé ET Open et 127 450 domaines hors de la garde pendant
# l'installation). AVANT toute série : (1) jeu de référence Suricata et listes de référence remis et VÉRIFIÉS, cache de
# l'incident déplacé (jamais supprimé) ; (2) garde PRÉVENTIVE (toute unité ianpf-* dans rp-box, exclusions nommées) ;
# (3) garde CONTINUE côté serveur (sortie par l'interface du serveur d'une unité du produit = jetée, échec immédiat).
# Une seule de ces étapes ratée = batterie NON jouée.
# P14B-PREUVES (10/12/2026) : une mesure tuée avant sa remise (reprise de batterie) laissait Suricata sur 2 files
# sur 24 (surcharge /run de banc/mesure-debit.sh) : le trafic des autres files passait SANS inspection, preuves
# F1-F3/G1 en échec. Restes retirés AVANT toute série (indépendant de la garde) ; puis, avant chaque série qui suit
# l'installation, inspection complète exigée (banc/restes-mesures.sh assurer), sinon série NON jouée (rc=91).
if [ "$BLANC" != 1 ]; then
  x bash banc/restes-mesures.sh retirer > "$D/restes-mesures.txt" 2>&1 \
    || { maj_hote_remettre; arret_sortir restes-mesures "restes des mesures (Suricata, AllowedCPUs) NON retirés (restes-mesures.txt)"; }
  note "restes des mesures : $(tail -1 "$D/restes-mesures.txt")"
fi
if [ "$BLANC" != 1 ] && [ "${SANS_GARDE:-0}" != 1 ]; then
  x bash banc/listes-reference.sh remettre > "$D/listes-reference.txt" 2>&1 \
    || { maj_hote_remettre; arret_sortir listes-reference "remise à zéro des listes et des règles NON vérifiée (listes-reference.txt)"; }
  x bash banc/garde-preventive.sh poser > "$D/garde-preventive.txt" 2>&1 \
    || { maj_hote_remettre; arret_sortir garde-preventive "garde préventive non posée (garde-preventive.txt)"; }
  x bash banc/garde-hote-produit.sh demarrer "$D" > "$D/garde-hote-produit.txt" 2>&1 \
    || { bash banc/garde-preventive.sh retirer >> "$D/garde-preventive.txt" 2>&1
         maj_hote_remettre; arret_sortir garde-hote-produit "garde côté serveur non posée (garde-hote-produit.txt)"; }
  if ! x bash banc/essai-sortie-preventive.sh "$D" > "$D/essai-sortie-preventive.txt" 2>&1; then
    bash banc/garde-hote-produit.sh arreter "$D" >> "$D/garde-hote-produit.txt" 2>&1
    bash banc/garde-preventive.sh retirer >> "$D/garde-preventive.txt" 2>&1
    maj_hote_remettre; arret_sortir garde-preventive-preuve "garde préventive NON prouvée (essai-sortie-preventive.txt)"
  fi
  note "garde préventive prouvée : $(tail -1 "$D/essai-sortie-preventive.txt")"
fi
sorties_noter_initial   # 09/12/2026 : état AVANT toute série (installation comprise), remis tel quel à la fin
for p in $LISTE; do
  arret_sortie && break   # ARRÊT-PROPRE : demandé avant cette série
  fait "$p" && continue
  x /opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1
  # faux DNS du banc (banc/faux-dns-banc.sh) : l'Unbound de la box ne joint que le faux Internet, y compris pendant
  # l'installation (aucun résolveur public ; apt résout par les résolveurs du serveur). Posé AVANT la
  # remise à zéro des compteurs.
  FAUX_KO=0   # 09/12/2026 : faux DNS absent = la box résout par DNS4EU / Quad9 (jeté par la garde) -> série non jouée
  x env FAUX_DNS_JOURNAL="$D/faux-dns-requetes.txt" bash banc/faux-dns-banc.sh on >> "$D/faux-dns.log" 2>&1 \
    || { FAUX_KO=1; note "faux-dns ERREUR avant $p (voir faux-dns.log) : série NON jouée (rc=92), la box résoudrait par de vrais résolveurs"; }
  [ "$p" = installation ] && garde_depots oui   # épinglage des dépôts (résolus avant la garde, P18 : aucune requête ici)
  # choix ElectroniSafe (09/12/2026) : nettoyeur des boîtes (ancienne version) ARRÊTÉ avant l'installation (stop seulement : ni
  # disable, ni configuration) ; install.sh le reprend suspendu ; sorties_reprendre le relance à la fin
  if [ "$p" = installation ] && [ "$BLANC" != 1 ] && systemctl -q is-active ianpf-courrier.service 2>/dev/null; then
    grep -qx ianpf-courrier.service "$D/sorties-suspendues.txt" 2>/dev/null || echo ianpf-courrier.service >> "$D/sorties-suspendues.txt"
    courrier_arreter; note "ianpf-courrier arrêté avant l'installation (laissé arrêté en fin de batterie au banc : MINUTERIES-BANC)"
  fi
  sorties_suspendre  # une preuve ou l'installation a pu les relancer (installation : aussi juste après install.sh)
  garde_zero
  dns_debut "$p"
  portail_debut
  rspamd_debut "$p"
  INSP_KO=0   # P14B-PREUVES : toute file nft sans lecteur = trafic non inspecté -> série non jouée (rc=91)
  if [ "$p" != installation ] && [ "$BLANC" != 1 ] && [ "$FAUX_KO" != 1 ] && systemctl cat ianpf-suricata.service >/dev/null 2>&1; then
    echo "== avant $p ($(date '+%T'))" >> "$D/restes-mesures.txt"
    x bash banc/restes-mesures.sh assurer >> "$D/restes-mesures.txt" 2>&1 \
      || { INSP_KO=1; note "inspection INCOMPLÈTE avant $p (restes-mesures.txt) : série NON jouée (rc=91)"; }
  fi
  t0=$(date +%s); rc=0; res=""; tot_force=""; iok=0; iko=0; DNS_VOLONTAIRE=0; DNS_NOMS_VOLONTAIRES=""
  [ "$FAUX_KO" = 1 ] && [ "$BLANC" != 1 ] && p_joue=__faux_dns_absent__ || p_joue=$p
  [ "$INSP_KO" = 1 ] && [ "$p_joue" = "$p" ] && p_joue=__inspection_incomplete__
  sortie_serie_debut "$p"   # RÈGLE BATTERIE : $D/<série>/sortie.log reçoit tout ce que la série écrit (stdout ET stderr)
  # GARDE HORS DOSSIER (17/12/2026) : cas réel, un essai hors ligne joué en root (essai-maj-adapter) a posé des fichiers
  # d'ajout dans le vrai /etc/systemd/system du serveur. Toute série est gardée SAUF celles nommées, avec leur raison,
  # dans banc/garde-hors-dossier-exceptions.txt (installation, preuves, mesures, rejeux : elles règlent VOLONTAIREMENT
  # le produit installé). Changement = série en échec (rc=85), essai et chemins dans hors-dossier.txt ; rien n'est remis.
  GHD=""
  if [ "$BLANC" != 1 ] && garde_hd_serie_gardee "$p"; then
    # p32n1 (18/12) : relevé HORS PRODUIT (garde_hd_avant_serie) : une preuve peut changer l'état du produit installé
    GHD="$D/hors-dossier-avant.$p"; garde_hd_avant_serie "$GHD" 2>>"$D/hors-dossier.txt" || GHD=ECHEC
  fi
  {
  case $p_joue in
    __faux_dns_absent__) rc=92; res="faux DNS absent : série non jouée" ;;
    __inspection_incomplete__) rc=91; tot_force="ok=0 ko=1"; res="inspection Suricata incomplète (files nft sans lecteur, restes-mesures.txt) : série non jouée" ;;
    installation)
      if [ -z "${INSTALLER_CMD:-}" ]; then
        # seul cas possible ici : SANS_INSTALLATION=1 (sinon refus au démarrage, code 88)
        res="NON PROBANTE : aucune installation (SANS_INSTALLATION=1) ; version testée $VERSION_INST (empreinte $EMP_INST), sources $SRC (empreinte $EMP_SRC)"
        [ "$BLANC" = 1 ] || { rc=89; iko=$((iko+1)); }
      else
        a0=$(compte_empreinte)
        # install.sh (ianpf-signatures, ianpf-listes, freshclam…) résout dans l'espace réseau du SERVEUR : son
        # /etc/resolv.conf est remplacé, pour lui SEUL (espace de montage privé), par le faux DNS local ; les 7 dépôts
        # restent épinglés dans /etc/hosts. Faux DNS absent = installation non lancée (rc=93).
        if faux_local_on; then
          x timeout 7200 unshare -m --propagation private bash -c 'mount --bind "$1" /etc/resolv.conf && exec bash -c "$2"' \
            _ "$D/resolv-faux.conf" "$INSTALLER_CMD" > "$D/$p.log" 2>&1; rc=$?
          if [ "$rc" = 0 ]; then iok=$((iok+1)); else iko=$((iko+1)); fi   # contrôle 1 : install.sh rend 0
        else
          rc=93; iko=$((iko+1)); echo "faux DNS local ($FAUX_LOCAL) absent : installation NON lancée (voir faux-dns-local.log)" > "$D/$p.log"
        fi
        faux_local_off
        if systemctl -q is-active ianpf-courrier.service 2>/dev/null; then
          note "ianpf-courrier RELANCÉ par install.sh alors qu'il était suspendu (défaut) : arrêté de nouveau"; [ "$rc" = 0 ] && rc=96
        fi
        sorties_suspendre   # install.sh vient de relancer minuteries et services (catégories…)
        telechargements_banc apres-installation || [ "$rc" != 0 ] || rc=98   # install.sh --banc n'en active aucun
        capi_verifier apres-installation || { [ "$rc" != 0 ] || rc=98; }
        res="admin.json avant=$a0 après=$(compte_empreinte)"
        # contrôle 6 (10/12/2026) : la version installée EST celle des sources testées (empreintes égales)
        VERSION_INST=$(readlink /opt/ianpf 2>/dev/null || echo aucune); EMP_INST=$(empreinte_sources installee "$VERSION_INST")
        # P18 : à blanc, EMP_SRC n'est pas calculé (set -u arrêtait la batterie à blanc ici, rc=1, aussi sur 74d7107)
        if [ "$BLANC" = 1 ] || [ "$EMP_INST" = "${EMP_SRC:-}" ]; then iok=$((iok+1)); res="$res ; sources installées = $SRC (${EMP_SRC:-à blanc})"
        else
          iko=$((iko+1)); [ "$rc" = 0 ] && rc=87
          res="$res ; SOURCES INSTALLÉES DIFFÉRENTES de $SRC (installée $VERSION_INST : $EMP_INST, sources : $EMP_SRC ; empreinte-installee.txt)"
          x diff <(python3 -I banc/empreinte-sources.py sources "$SRC" --liste) <(python3 -I banc/empreinte-sources.py installee "$VERSION_INST" --liste) \
            > "$D/empreinte-installee.txt" 2>&1
        fi
      fi
      # Faux DNS + les paquets du BANC (preuve-switch : snmpd snmp ; preuve-adresses : dnsmasq-base ;
      # preuve-systeme : rsyslog rsyslog-gnutls snmpd snmp certbot pebble) viennent d'Ubuntu, hors liste blanche : ils
      # ne sont PAS téléchargés ici. Contrôle seulement ; absent = série en échec (rc=95), à installer avant la batterie.
      PB=${PAQUETS_BANC:-snmpd snmp dnsmasq-base rsyslog rsyslog-gnutls certbot pebble}
      manque_b=""
      for pq in $PB; do dpkg-query -W -f='${Status}' "$pq" 2>/dev/null | grep -q 'install ok installed' || manque_b="$manque_b $pq"; done
      [ -n "$manque_b" ] && [ "$BLANC" != 1 ] && [ "$rc" = 0 ] && rc=95
      if [ -z "$manque_b" ]; then iok=$((iok+1)); else iko=$((iko+1)); fi   # contrôle 2 : paquets du banc présents
      # CAPI toujours coupée (l'installation pose le choix enregistré, « non » ici) ; CrowdSec vérifié
      if [ "$rc" = 0 ]; then
        capi_couper "après l'installation"
        crowdsec_verifier && iok=$((iok+1)) || { iko=$((iko+1)); rc=94; res="$res ; CROWDSEC NE TOURNE PAS (crowdsec-apres-installation.txt)"; }
        # 09/12/2026 : installation notée verte alors que ianpf-pare-feu et ianpf-agent redémarraient en boucle
        services_verifier && iok=$((iok+1)) || { iko=$((iko+1)); rc=94; res="$res ; SERVICES DU PRODUIT EN ÉCHEC OU INSTABLES (services-apres-installation.txt)"; }
        # 09/12/2026 : /etc/ianpf en 0755 sans setgid, carte mail en root:root — droits contrôlés après l'installation
        droits_verifier apres-installation && iok=$((iok+1)) || { iko=$((iko+1)); rc=94; res="$res ; DROITS DE /etc/ianpf, /var/lib/ianpf, /run/ianpf EN DÉRIVE (droits-apres-installation.txt)"; }
      fi
      # COMPTE OBLIGATOIRE : l'installation compte ses contrôles (install.sh, paquets du banc, CrowdSec, services, droits)
      tot_force="ok=$iok ko=$iko"
      if [ -n "$manque_b" ]; then res="$res ; paquets du banc MANQUANTS (à installer avant la batterie : sudo apt-get install$manque_b)"
      else res="$res ; paquets du banc : tous présents"; fi ;;
    preuve-routeur)
      # P16S-ENO2 (b) : routes blackhole posées AVANT le banc routeur, retirées après son démontage + 3 s (paquets en vol)
      routes_banc poser > "$D/routes-banc.txt" 2>&1 || echo "routes blackhole du banc NON posées" >> "$D/routes-banc.txt"
      x bash banc/banc-routeur.sh up > "$D/banc-routeur-up.log" 2>&1
      x timeout 3600 bash banc/preuve-routeur.sh "$D/$p.md" > "$D/$p.log" 2>&1; rc=$?
      x bash banc/banc-routeur.sh down > "$D/banc-routeur-down.log" 2>&1
      [ "$BLANC" = 1 ] || sleep 3
      routes_banc retirer >> "$D/routes-banc.txt" 2>&1
      res="$(compte "$D/$p.md") espaces_rt_restants=$(ip netns list 2>/dev/null | grep -c '^rt-')" ;;
    essai-redefinitions|essai-acme-port|essai-sys-suite|essai-passerelle-mail-fermee|essai-sortie-json|essai-antivirus)   # hors ligne : rien sur le réseau (sortie-json : règle SORTIE JSON, 10/12/2026)
      x sudo -u serveur-1 python3 "banc/$p.py" > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-porte-m1|essai-maj-chaine)   # P31-ORPHELINS (16/12/2026) : hors ligne, chacun construit une porte complète (trop long
      # pour la porte elle-même, qui s'appellerait en boucle) ; espace réseau VIDE et jetable : rien ne peut sortir.
      # maj-chaine joue MAJ-9 en root puis quitte lui-même ses droits ; porte-m1 tourne sous le compte serveur-1.
      if [ "$p" = essai-maj-chaine ]; then x unshare -n bash banc/essai-maj-chaine.sh > "$D/$p.log" 2>&1; rc=$?
      else x unshare -n sudo -u serveur-1 bash banc/essai-porte-m1.sh > "$D/$p.log" 2>&1; rc=$?; fi
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-preuve-antivirus-a-blanc)   # hors ligne, compte sans droits : preuve-antivirus déroulée à blanc (ordre, trap)
      x sudo -u serveur-1 bash banc/essai-preuve-antivirus-a-blanc.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-sortie-json-root)   # ANTIVIRUS INACTIF / SORTIE JSON (10/12/2026) : les 2 modes JSON root, sur la version installée
      x python3 -I banc/essai-sortie-json.py --root > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-elevation)
      # P17S-ENO2 (11/12/2026) : 3 ping de l'HÔTE (192.168.2.233 -> 192.168.5.2, id 627-629) sont sortis
      # par eno2 : chaque connexion RÉUSSIE de l'essai (adresse fictive 192.168.5.2, 3 fois) passe par
      # noter_adresse_admin -> mac_actuelle -> mac_de, qui sonde l'adresse par ping ; la configuration de l'essai n'a
      # pas de NETNS (box = hôte), le ping partait donc de l'hôte. L'essai n'a besoin d'aucun réseau (sockets Unix) :
      # il tourne dans un espace réseau VIDE et jetable (unshare -n : seul lo, éteint) ; rien ne peut en sortir.
      x unshare -n sudo -u serveur-1 python3 banc/essai-elevation.py service > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-audit-corrections)
      x sudo -u serveur-1 python3 banc/essai-audit-corrections.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    preuve-rspamd-tiers)   # Rspamd installé, courriel avec liens, 3 analyses dans un espace réseau VIDE
      x timeout 900 bash banc/preuve-rspamd-tiers.sh "$D/preuve-rspamd-tiers" /etc/rspamd > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-videur-conf)   # hors ligne : yaml du videur (09/12/2026) relu par le VRAI « crowdsec-firewall-bouncer -t »
      # VIDEUR -t (10/12) : en ROOT, dans l'espace de l'hôte = contexte du produit (install.sh étape 6, ianpf-apres-paquets
      # via dpkg). Sous serveur-1, « -t » (netlink) échouait toujours : 3 faux refus les 09/12 et 10/12/2026. Journal, état et
      # agent : dossier temporaire de l'essai (ENV_ESSAI), jamais ceux de la box ; « -t » ne pose aucune table (vérifié).
      x python3 banc/essai-videur-conf.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-faux-dns-unbound)   # hors ligne, compte sans droits : faux DNS forcé dans Unbound, relu par le VRAI unbound-checkconf
      x sudo -u serveur-1 bash banc/essai-faux-dns-unbound.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-courrier-tiers)   # hors ligne, compte sans droits (case « listes de tiers » du courrier, réversible)
      x sudo -u serveur-1 bash banc/essai-courrier-tiers.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-noms-attendus)   # hors ligne, compte sans droits (contrôle par nom, noms attendus par série)
      x sudo -u serveur-1 bash banc/essai-noms-attendus.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-suricata-ppa)   # hors ligne, compte sans droits (suricata-update embarqué par le PPA, 09/12/2026)
      x sudo -u serveur-1 bash banc/essai-suricata-ppa.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-stats-optin)   # hors ligne, compte sans droits (compteurs anonymes volontaires)
      x sudo -u serveur-1 python3 -I banc/essai-stats-optin.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-vpn-regressions)   # hors ligne, compte sans droits (régressions du 09/12/2026 : V1, S2, S13, R2, 8)
      x sudo -u serveur-1 python3 -I banc/essai-vpn-regressions.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-detection-inactive)   # hors ligne, compte sans droits (09/12/2026 : Suricata jamais aveugle en silence)
      x sudo -u serveur-1 python3 -I banc/essai-detection-inactive.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-detection-demarrage)   # hors ligne, compte sans droits (0.4.1 : démarrage jamais « en panne », vraie panne rouge)
      x sudo -u serveur-1 python3 -I banc/essai-detection-demarrage.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-incident-windows)   # hors ligne, compte sans droits (22/12 : récepteur et surveillant des postes Windows, en mémoire)
      x sudo -u serveur-1 python3 -B -I banc/essai-incident-windows.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-maj-securite)   # hors ligne, compte sans droits (22/12 : canal des correctifs de sécurité, faux miroir local)
      x sudo -u serveur-1 python3 -I banc/essai-maj-securite.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-debannir)   # hors ligne, compte sans droits (09/12 : bouton « Débannir », box + videur CrowdSec)
      x sudo -u serveur-1 python3 -I banc/essai-debannir.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-isolement-partiel)   # hors ligne, compte sans droits (ISOLEMENT : un isolement qui fuit est signalé)
      x sudo -u serveur-1 python3 -I banc/essai-isolement-partiel.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-relance-paquets)   # hors ligne, compte sans droits (FENÊTRE ET REDÉMARRAGES : relance après paquets, un par un)
      x sudo -u serveur-1 bash banc/essai-relance-paquets.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    mesure-dns-releve)   # BANC (10/12/2026) : relève du DNS filtrant sans coupure (so-reuseport), coupure et mémoire
      x bash banc/mesure-dns-releve.sh "$D/$p" > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-sortie-p15b)   # hors ligne, compte sans droits (P15B-SORTIE : noms sur demande seulement, capture, arrêt 97)
      x sudo -u serveur-1 bash banc/essai-sortie-p15b.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-garde-dns-hote)   # P15B-SORTIE : essai VOLONTAIRE de la garde DNS de la slice (voir essai_garde_dns)
      essai_garde_dns > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-listes-garde)   # hors ligne, compte sans droits (LISTES, 10/12/2026 : aucun téléchargement hors de la box)
      x sudo -u serveur-1 bash banc/essai-listes-garde.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-maj-retour-duree)   # hors ligne, compte sans droits (PREUVE-MAJ : retour automatique < 90 s, garde DNS, Unbound non relancé)
      x sudo -u serveur-1 bash banc/essai-maj-retour-duree.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-ports-netns)   # root, espaces de noms jetables : vraies interfaces veth eth*/eno*/enp*s*, renommage et remplacement réels
      x timeout 600 bash banc/essai-ports-netns.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-logrotate-copies)   # hors ligne, compte sans droits (15/12, P29-LOGROTATE : aucune copie dans /etc/logrotate.d)
      x sudo -u serveur-1 bash banc/essai-logrotate-copies.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-ports-admin)   # hors ligne, compte sans droits (15/12, P26-ADMIN : jamais la carte d'administration en cours)
      x sudo -u serveur-1 python3 -I banc/essai-ports-admin.py > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-ports)   # hors ligne, compte sans droits (13/12, P26-PORTS : cartes eth*/eno*/enp*s*/ens*, 2 à 6 ports, re-détection)
      x sudo -u serveur-1 bash banc/essai-ports.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-maj-ppa)   # hors ligne, compte sans droits (09/12 : mise à jour du PPA / packagecloud rejouée, crochet dpkg)
      x sudo -u serveur-1 bash banc/essai-maj-ppa.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-dans-netns)   # espaces privés (unshare -m), aucun réseau : commandes d'un service déjà dans l'espace de la box
      x timeout 300 bash banc/essai-dans-netns.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-box-non-reliee)   # espaces privés vides (unshare -m -n), faux DNS : aucun nom ElectroniSafe sans liaison
      x timeout 900 bash banc/essai-box-non-reliee.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-droits-etc)   # hors ligne, compte sans droits (droits de /etc/ianpf, 09/12/2026)
      x sudo -u serveur-1 bash banc/essai-droits-etc.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-hub-base)   # hors ligne, compte sans droits (hub CrowdSec = ianpf/base)
      x sudo -u serveur-1 bash banc/essai-hub-base.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-crowdsec-capi)   # hors ligne, compte sans droits
      x sudo -u serveur-1 bash banc/essai-crowdsec-capi.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-rpz-recharger)   # hors ligne, compte sans droits (P8 suite : zones DNS rechargées à chaud, jamais de coupure)
      x sudo -u serveur-1 bash banc/essai-rpz-recharger.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-unbound-memo)   # hors ligne, compte sans droits (P8 : contrôle d'unbound-checkconf sauté seulement si rien n'a changé)
      x sudo -u serveur-1 bash banc/essai-unbound-memo.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-crowdsec-netns)   # hors ligne, compte sans droits (09/12/2026 : cscli dans l'espace de la box, transit CrowdSec incomplet)
      x sudo -u serveur-1 bash banc/essai-crowdsec-netns.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-installation-hors-ligne)   # hors ligne, compte sans droits
      x sudo -u serveur-1 bash banc/essai-installation-hors-ligne.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-durcissement-unites)   # ZONE-CIBLES-RÉSEAU point 3 : PrivateNetwork / IPAddressDeny de CHAQUE unité, sur la box
      # INSTALLÉE (systemctl show, lecture seule), juste après l'installation ; ajoutée le 10/12/2026
      x timeout 300 bash banc/essai-durcissement-unites.sh --box > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-confinement-systemd)
      x timeout 1800 bash banc/essai-confinement-systemd.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    essai-switch-garde-path)   # 18/12 : unités .path de la garde ARP (rafale de switchs.conf) dans un systemd PRIVÉ
      # (espaces pid/montage/réseau/cgroup neufs, /run en tmpfs) : ni le systemd de la box ni /etc/ianpf touchés
      x timeout 300 bash banc/essai-switch-garde-path.sh > "$D/$p.log" 2>&1; rc=$?
      res=$(tail -1 "$D/$p.log" 2>/dev/null) ;;
    rejeu-passerelle-rspamd4|rejeu-passerelle-rspamd4-v6)   # dans l'espace réseau de la box (tcpdump M12 sur ses interfaces)
      h=${PASSERELLE_HOTE:-$BOX_IP}
      if [ "$p" = rejeu-passerelle-rspamd4-v6 ]; then
        # adresse IPv6 de DOCUMENTATION posée par le banc (ianpf-banc.sh ipv6, idempotent), jamais par le produit
        [ -n "${PASSERELLE_HOTE6:-}" ] || x bash banc/ianpf-banc.sh ipv6 > "$D/banc-ipv6.log" 2>&1
        H6=${PASSERELLE_HOTE6:-$(ip -n rp-box -6 addr show scope global 2>/dev/null | awk '/inet6/{sub(/\/.*/, "", $2); print $2; exit}')}
        h=$H6
      fi
      if [ -z "$h" ]; then   # 09/12/2026 : « sautée » rendait rc=0 ; IPv4 ET IPv6 exigées, une série sautée n'est pas une preuve
        rc=96; res="SAUTÉE = ÉCHEC (aucune adresse $( [ "$p" = rejeu-passerelle-rspamd4-v6 ] && echo "IPv6 globale (ianpf-banc.sh ipv6)" || echo BOX_IP) pour la box)"
      else
        # 10/12/2026 : envois depuis le FAUX INTERNET (expéditeur extérieur), écoute M12 sur la box
        SRC_ENVOI=198.51.100.25; [ "$p" = rejeu-passerelle-rspamd4-v6 ] && SRC_ENVOI=2001:db8:100::25
        x timeout 1800 ip netns exec rp-box python3 banc/rejeu-passerelle-rspamd4.py --hote "$h" \
          --rcpt "${PASSERELLE_RCPT:-essai@${DOM_MAIL:-exemple-interne.test}}" --client-ns rp-net --source "$SRC_ENVOI" > "$D/$p.log" 2>&1; rc=$?
        res="hote=$h $(tail -1 "$D/$p.log" 2>/dev/null)"
      fi ;;
    preuve-rejeu-courrier)   # rejeu de l'agent courrier : joué s'il est livré, sinon signalé
      if [ -f banc/preuve-rejeu-courrier.sh ]; then
        x timeout 3600 bash banc/preuve-rejeu-courrier.sh "$D/$p.md" > "$D/$p.log" 2>&1; rc=$?
        res=$(compte "$D/$p.md")
      else
        rc=96; res="ABSENT : banc/preuve-rejeu-courrier.sh pas encore livré par l'agent courrier"
      fi ;;
    preuve-alerte-inspection)   # BANC (P14B-GARDE-IDS 10/12) : inspection arrêtée -> 2 alertes, feu rouge, bandeau, courriel reçu
      x timeout 1800 bash banc/preuve-alerte-inspection.sh "$D/$p.md" > "$D/$p.log" 2>&1; rc=$?
      res=$(compte "$D/$p.md") ;;
    preuve-listes-protegees)   # BANC (LISTES-PROTÉGÉES 10/12) : liste avec LAN, passerelle, DNS amont, /8 -> écartés, réseau et Internet intacts, alerte
      x timeout 900 bash banc/preuve-listes-protegees.sh "$D/$p.md" > "$D/$p.log" 2>&1; rc=$?
      res=$(compte "$D/$p.md") ;;
    preuve-crowdsec-protege)   # BANC (CROWDSEC-PROTÉGÉ 10/12) : décision passerelle / DNS amont jamais appliquée, écartée et journalisée ; témoin appliqué
      x timeout 900 bash banc/preuve-crowdsec-protege.sh "$D/$p.md" > "$D/$p.log" 2>&1; rc=$?
      res=$(compte "$D/$p.md") ;;
    preuve-gel-suricata)   # BANC (GEL-SURICATA 10/12) : Suricata arrêté / figé sous trafic -> Internet < 60 s, alerte, remise ; strict
      x timeout 2400 bash banc/preuve-gel-suricata.sh "$D/$p.md" > "$D/$p.log" 2>&1; rc=$?
      res=$(compte "$D/$p.md") ;;
    preuve-mesure-sans-trace)   # BANC (MESURE-SANS-TRACE 10/12) : mesure tuée (SIGKILL) -> état remis seul, < 30 s
      [ "${SANS_DEBIT:-0}" = 1 ] && continue
      x timeout 1200 bash banc/preuve-mesure-sans-trace.sh "$D/$p.md" > "$D/$p.log" 2>&1; rc=$?
      res=$(compte "$D/$p.md") ;;
    mesure-debit)
      [ "${SANS_DEBIT:-0}" = 1 ] && continue
      COEURS="${COEURS_DEBIT:- }" x timeout 3600 bash banc/mesure-debit.sh "$D/debit" > "$D/$p.log" 2>&1; rc=$?
      res=$(grep -E '^DEBIT\[auto-coeurs (tcp|http|https)\]' "$D/debit/debit.txt" 2>/dev/null | sed 's/ |.*//' | tr '\n' ' ')
      n=$(grep -cE '^DEBIT\[auto-coeurs (tcp|http|https)\]' "$D/debit/debit.txt" 2>/dev/null)
      tot_force="ok=${n:-0} ko=$(( 3 - ${n:-0} ))" ;;   # 3 mesures attendues (tcp, http, https)
    mesure-debit-m5)
      [ "${SANS_DEBIT:-0}" = 1 ] && continue
      debit_m5; rc=$?
      n=$(grep -cE '^\| (tcp|http|https) \| [^|]*[0-9][^|]* \| [^|]*[0-9][^|]* \|$' "$D/debit-m5.md" 2>/dev/null)
      tot_force="ok=${n:-0} ko=$(( 3 - ${n:-0} ))"   # 3 lignes attendues, mesurées avec ET sans M5
      res="tableau debit-m5.md" ;;
    *)
      # preuve-maj construit TROIS versions complètes (r1, r2, r4 : contrôle 3 + passage de fin Y-B10 rejoué) : ~3 x 35 min
      to=3600; [ "$p" = preuve-maj ] && to=10800
      x timeout "$to" bash "banc/$p.sh" "$D/$p.md" > "$D/$p.log" 2>&1; rc=$?
      [ "$p" = preuve-stats ] && cp /var/lib/ianpf/preuve-stats.md "$D/$p.md" 2>/dev/null
      res=$(compte "$D/$p.md") ;;
  esac
  } >> "$SORTIE_SERIE" 2>&1
  # Y-B10 (vérification de 30a9359) : la série passe le contrôle « tube fermé » de la porte (batterie sous systemd :
  # SIGPIPE ignoré, le symptôme y est né) ; ligne trouvée = série en échec (rc=86), nommée
  if [ "$BLANC" != 1 ] && ! ghd_t=$(garde_hd_tubes "$p" "$SORTIE_SERIE"); then
    res="$res $ghd_t"; [ "$rc" = 0 ] && rc=86
  fi
  # RÈGLE BATTERIE : journal et rapport recopiés en entier ; série sans sortie = ÉCHEC (rc=86), même si rc=0
  if ! sortie_serie_finir "$p" && [ "$BLANC" != 1 ]; then
    res="$res SÉRIE SANS SORTIE ($p/sortie.log absent ou vide)"; [ "$rc" = 0 ] && rc=86
  fi
  if [ "$GHD" = ECHEC ]; then
    echo "HORS-DOSSIER $p : relevé d'avant impossible (garde non jouée = refus)" >> "$D/hors-dossier.txt"
    res="$res HORS-DOSSIER (relevé d'avant impossible, hors-dossier.txt)"; [ "$rc" = 0 ] && rc=85
  elif [ -n "$GHD" ]; then
    # X-B13 (vérification de 1c4adb8) : une série gardée qui change PUIS REMET doit remettre EXACTEMENT type, droits,
    # propriétaire et contenu (niveau « contenu » : un ctime ne se remet pas)
    # p32n1 : niveau « hors-produit » (= contenu, sans l'état du produit ni ses unités ianpf-* ; ianpf-banc* gardées)
    if ! ghd=$(garde_hd_apres "$p" "$GHD" hors-produit); then
      printf '%s\n' "$ghd" >> "$D/hors-dossier.txt"
      res="$res HORS-DOSSIER : $(head -1 <<<"$ghd" | sed 's/^HORS-DOSSIER [^ ]* : //') (hors-dossier.txt)"
      [ "$rc" = 0 ] && rc=85
    fi
    rm -f "$GHD"
  fi
  # P15B-SORTIE : capture de la sortie de eno2 depuis le début de la série (dépôts permis pendant l'installation seule)
  ncap=0
  if [ "$CAPTURE" = 1 ]; then
    perm=""; [ "$p" = installation ] && perm=$(for e in depots4 depots6; do x nft list set inet batterie_garde $e 2>/dev/null; done \
      | tr -d '\n' | grep -oE 'elements = \{[^}]*\}' | tr -d '{}=,' | sed 's/elements//g')
    if ! cap=$(bash banc/capture-sortie.sh analyser "$D" "$t0" $perm 2>&1); then
      ncap=$(sed -n 's/^sortie=//p' <<<"$cap" | tail -1); ncap=${ncap:-1}; [ "$ncap" = 0 ] && ncap=1
      { echo "$p CAPTURE eno2 : $ncap paquet(s) sorti(s) non voulu(s) (aucune exception possible)"; grep -v '^sortie=' <<<"$cap"; } >> "$D/sortie-internet.txt"
    fi
  fi
  [ "$p" = installation ] && { garde_depots non; CAP_DEPUIS=$(date +%s); }   # relevé de fin : après les dépôts permis
  read -r nj ns <<<"$(garde_lire "$p")"
  nd=$(dns_fin "$p")
  nrs=$(rspamd_fin "$p")
  if [ "${nrs:-1}" != 0 ]; then res="$res RSPAMD-TIERS=$nrs (sortie-internet.txt)"; sortie_97 "RSPAMD-TIERS=$nrs"; fi
  npr=$(portail_reel "$p")
  if [ "${npr:-1}" != 0 ]; then res="$res PORTAIL RÉEL CONTACTÉ=$npr (sortie-internet.txt)"; sortie_97 "PORTAIL RÉEL CONTACTÉ=$npr"; fi
  ARRET_HOTE=0; ARRET_SORTIE=0; SORTIE_CAUSE=""
  if [ "$BLANC" != 1 ] && [ "${SANS_GARDE:-0}" != 1 ] && ! ghp=$(bash banc/garde-hote-produit.sh bilan "$D"); then
    echo "$p PRODUIT-HORS-RP-BOX : $ghp" >> "$D/sortie-internet.txt"
    res="$res PRODUIT-HORS-RP-BOX ($ghp, produit-hors-rp-box.txt)"; sortie_97 "PRODUIT-HORS-RP-BOX"; ARRET_HOTE=1
  fi
  hg=$(services_hors_garde "$t0")
  if [ -n "$hg" ]; then
    echo "$p SERVICES-HORS-GARDE (espace réseau du serveur, hors relevé) : $hg" >> "$D/sortie-internet.txt"
    res="$res SERVICES-HORS-GARDE=$hg"; sortie_97 "SERVICES-HORS-GARDE"
  fi
  if [ "${nd:-1}" != 0 ]; then res="$res NOMS-DNS-HORS-LISTE=$nd (sortie-internet.txt)"; sortie_97 "NOMS-DNS-HORS-LISTE=$nd"; fi
  if [ "${ncap:-0}" != 0 ]; then res="$res CAPTURE-ENO2=$ncap (sortie-internet.txt)"; sortie_97 "CAPTURE-ENO2=$ncap"; fi
  if [ "${DNS_ENTRE:-0}" != 0 ]; then res="$res DNS-ENTRE-SÉRIES=$DNS_ENTRE (sortie-internet.txt)"; sortie_97 "DNS-ENTRE-SÉRIES=$DNS_ENTRE"; fi
  [ "${nj:-1}" != 0 ] && res="$res JETÉS=$nj paquets vers Internet (listés dans sortie-internet.txt)"
  [ "${ns:-1}" != 0 ] && res="$res SORTIS=$ns paquets hors liste (sortie-internet.txt)"
  # 09/12/2026 : l'installation TOLÉRAIT les paquets jetés (ET Open, ClamAV… partaient alors vers de vrais
  # résolveurs) -> 9 paquets IMAP jetés sans échec. Depuis le faux DNS (NXDOMAIN, aucune connexion) et l'épinglage des
  # dépôts, plus RIEN n'est attendu jeté : un paquet jeté OU sorti fait échouer TOUTE série, installation comprise.
  if [ "${ns:-1}" != 0 ] || [ "${nj:-1}" != 0 ]; then sortie_97 "JETÉS=${nj:-?} SORTIS=${ns:-?}"; fi
  # 09/12/2026 : « preuves » notée rc=0 avec ko=22 (le script finissait sans rendre ses échecs). Les
  # échecs sont COMPTÉS ici, indépendamment du code de sortie : ❌ du tableau + lignes ECHEC du journal de la série.
  # Un seul échec = série en échec (rc=95 si le script avait rendu 0 : défaut du script, signalé).
  ne=$(echecs_serie "$p")
  if [ "${ne:-0}" != 0 ]; then
    res="$res ECHECS=$ne"
    [ "$rc" = 0 ] && { rc=95; res="$res (le script rendait 0 malgré ses échecs : défaut de la série)"; }
  fi
  # COMPTE OBLIGATOIRE (09/12/2026 : « essai-tiers-zero rc=0 ok= ko= » ; « 1 en attente » notée verte). Toute ligne du
  # journal COMMENCE par « ok=N ko=M » ; sans total lisible avec N >= 1 : rc=93 « série sans compte ». Un essai en
  # attente, sauté ou « skip » = ÉCHEC (SAUTES=N).
  tot=${tot_force:-$(total_serie "$p")}
  res=$(printf '%s' "$res" | sed -E 's/(^| )ok=[0-9]* ko=[0-9]*( |$)/ /; s/^ +//')
  res="${tot:-ok= ko=} $res"
  if ! a_un_total "$res"; then res="$res SÉRIE SANS COMPTE (aucun total « ok=N ko=M » lisible, N >= 1)"; [ "$rc" = 0 ] && rc=93; fi
  nsa=$(sautes_serie "$p")
  # SECCOMP (09/12/2026) : un service confiné dont les commandes sont tuées échoue EN SILENCE. 0 processus tué attendu.
  nsc=$(seccomp_tues "$t0" "$p")
  if [ "${nsc:-0}" != 0 ]; then res="$res SECCOMP-TUES=$nsc (seccomp.txt)"; [ "$rc" = 0 ] && rc=98; fi
  if [ "${nsa:-0}" != 0 ]; then res="$res SAUTES=$nsa (essai en attente ou sauté = échec)"; [ "$rc" = 0 ] && rc=95; fi
  note "$p rc=$rc $(( $(date +%s) - t0 ))s $res"
  # 09/12 : une installation ratée laisse l'ANCIENNE version ; jouer les preuves dessus ne prouverait rien.
  if [ "$p" = installation ] && [ "$rc" != 0 ] && [ "$BLANC" != 1 ]; then arret installation-arret "installation en échec, aucune autre série jouée"; break; fi
  # LISTES-RÉFÉRENCE (10/12/2026) : l'empreinte ne prouve pas que la zone se charge. Après l'installation : zone
  # CHARGÉE par Unbound, nom d'essai et noms de la référence en NXDOMAIN via la box ; sinon aucune autre série.
  if [ "$p" = installation ] && [ "$BLANC" != 1 ] && [ "${SANS_GARDE:-0}" != 1 ]; then
    if bash banc/listes-reference.sh verifier-dns > "$D/listes-reference-dns.txt" 2>&1; then
      note "listes de référence en service : $(grep -c '^OK' "$D/listes-reference-dns.txt") contrôles DNS réussis"
    else
      arret listes-reference-dns "listes de référence NON servies par la box (listes-reference-dns.txt)"; break
    fi
  fi
  if [ "$ARRET_HOTE" = 1 ]; then arret produit-hors-rp-box "ARRÊT IMMÉDIAT : une unité du produit est sortie hors de rp-box (produit-hors-rp-box.txt)"; break; fi
  if [ "$ARRET_SORTIE" = 1 ]; then arret sortie-internet "ARRÊT IMMÉDIAT 97 : sortie vers Internet constatée pendant « $p » ($SORTIE_CAUSE ; sortie-internet.txt)"; break; fi
  arret_sortie && break   # ARRÊT-PROPRE : la série en cours a fini (ou a été tuée au bout du délai)
done
FIN_SERIES=1   # ARRÊT-PROPRE : la remise en état de fin se joue en entier, même après un ARRÊT demandé
[ -n "$DNS_PID" ] && kill "$DNS_PID" 2>/dev/null
faux_local_off
x /opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1
x systemctl --failed --no-legend > "$D/services-en-echec.txt"
# 09/12/2026 : la reprise des sorties réelles (nettoyeur de la vraie boîte, minuteries, CAPI) se faisait
# SOUS la garde -> leurs paquets étaient jetés et auraient pu être comptés. Ordre : compte de la garde FIGÉ (noté),
# garde et épinglage retirés, faux DNS retiré (vrais résolveurs), PUIS reprise des sorties réelles.
if [ "${CAPTURE:-0}" = 1 ]; then   # P15B-SORTIE : relevé de toute la batterie après l'installation (entre les séries et remise de fin comprises), retrait + sha256
  bash banc/capture-sortie.sh analyser "$D" "${CAP_DEPUIS:-0}" > "$D/capture-fin.txt" 2>&1     || note "capture-fin rc=97 0s ok=0 ko=1 CAPTURE eno2 (après l'installation, entre les séries et remise comprises) : $(sed -n 's/^sortie=//p' "$D/capture-fin.txt" | tail -1) paquet(s) sorti(s) non voulu(s) (capture-fin.txt)"
  capture_retirer; note "capture de la sortie de eno2 : $(tail -1 "$D/capture-sortie.txt")"
fi
garde_lire "fin-de-batterie (après la dernière série, avant la reprise : informatif)" > /dev/null
[ "${SANS_GARDE:-0}" = 1 ] || x nft delete table inet batterie_garde 2>/dev/null
routes_banc retirer 2>/dev/null   # P16S-ENO2 (b) : routes temporaires retirées à la remise en état (même après un arrêt)
[ "${SANS_GARDE:-0}" = 1 ] || x nft delete table inet batterie_portail 2>/dev/null
[ "${SANS_GARDE:-0}" = 1 ] || x ip netns exec rp-box nft delete table inet batterie_rspamd 2>/dev/null
[ -n "$RSPAMD_PID" ] && kill "$RSPAMD_PID" 2>/dev/null
hosts_retirer
# LISTES : gardes du serveur retirées AVANT la reprise des sorties réelles (seulement ce que la batterie a posé)
if [ "$BLANC" != 1 ] && [ "${SANS_GARDE:-0}" != 1 ]; then
  bash banc/garde-hote-produit.sh bilan "$D" > "$D/garde-hote-produit-bilan.txt" 2>&1
  bash banc/garde-hote-produit.sh arreter "$D" >> "$D/garde-hote-produit.txt" 2>&1
  bash banc/garde-preventive.sh retirer >> "$D/garde-preventive.txt" 2>&1
fi
x bash banc/faux-dns-banc.sh off >> "$D/faux-dns.log" 2>&1   # après la garde : Unbound revient à ses vrais résolveurs
# O19 témoin (09/12/2026) : avec les VRAIS résolveurs amont (faux DNS retiré), les bannir doit être REFUSÉ ; même
# mesure que preuves.sh O19 avant le faux DNS. Compté dans le bilan comme une série (« O19-reel »).
if [ "$BLANC" != 1 ]; then
  o19=$(python3 -I -c 'import sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_commun as C
a = sorted(C.resolveurs_amont()); print(" ".join(a), "|", " ".join(str(C.bannir(ip, "msg.alerte", sig="O19-reel")) for ip in ("86.54.11.1", "185.222.222.222")))' 2>&1 | tail -1)
  # 19/12/2026 : Quad9 remplacé par DNS.SB ; zone « cloud » vers DNS4EU sans filtrage (tous jamais bannis)
  if [ "$o19" = "185.222.222.222 45.11.45.11 86.54.11.1 86.54.11.100 86.54.11.200 | False False" ]; then note "O19-reel rc=0 0s ok=1 ko=0 amont et refus : $o19"
  else note "O19-reel rc=1 0s ok=0 ko=1 amont et refus (attendu « 185.222.222.222 45.11.45.11 86.54.11.1 86.54.11.100 86.54.11.200 | False False ») : $o19"; fi
fi
sorties_reprendre
# MINUTERIES-BANC : rien de ce qui télécharge n'est repris ; arrêté, désactivé, contrôlé (ligne comptée) ; CAPI vérifiée
# coupée, jamais reprise (capi_remettre retiré de la fin de batterie)
telechargements_banc fin
capi_verifier fin
maj_hote_remettre   # PAUSE-MAJ-HÔTE : apt-daily*.timer remis dans l'état noté au début, vérifié, filet annulé
if [ "$BLANC" = 1 ]; then note "fin $(date '+%F %T') (à blanc)"
else note "fin $(date '+%F %T') admin.json $(compte_empreinte)"; fi
DROITS_FIN=0; droits_verifier fin-de-batterie || DROITS_FIN=1
stats_timer_controle   # 09/12/2026 : ianpf-stats.timer relancé par la fin de batterie (ancien code : envoi réel à 2 h 10)
bilan_journal "$J" > "$D/bilan.txt"; BILAN_RC=$?
[ -n "$ARRET_CAUSE" ] && { echo "ARRÊT avant les séries : $ARRET_CAUSE" >> "$D/bilan.txt"; BILAN_RC=1; }
[ "$ARRET_DEMANDE" = 1 ] && { echo "ARRÊT demandé ($ARRET_SIGNAL) : séries suivantes non jouées, remise en état jouée (compté comme un échec)" >> "$D/bilan.txt"; BILAN_RC=1; }
# ARRÊT-PROPRE : remise VÉRIFIÉE — plus aucun reste de mesure (Suricata sur toutes ses files, aucun AllowedCPUs)
if [ "$BLANC" != 1 ]; then
  if bash banc/restes-mesures.sh verifier > "$D/restes-mesures-fin.txt" 2>&1; then echo "restes des mesures en fin de batterie : aucun" >> "$D/bilan.txt"
  else echo "restes des mesures en fin de batterie : PRÉSENTS (restes-mesures-fin.txt)" >> "$D/bilan.txt"; BILAN_RC=1; fi
fi
[ "$BLANC" = 1 ] || echo "droits de /etc/ianpf, /var/lib/ianpf, /run/ianpf en fin de batterie : $([ "$DROITS_FIN" = 0 ] && echo conformes || echo "DÉRIVE (droits-fin-de-batterie.txt)")" >> "$D/bilan.txt"
[ "$DROITS_FIN" = 0 ] || BILAN_RC=1
DETECTION_FIN=0; detection_verifier "$SERIE_DEBUT" || DETECTION_FIN=1
[ "$BLANC" = 1 ] || echo "détection d'intrusion sur la série : $(tail -1 "$D/detection.txt" 2>/dev/null)" >> "$D/bilan.txt"
[ "$DETECTION_FIN" = 0 ] || BILAN_RC=1
PR_TOTAL=$(portail_total "$J"); echo "portail réel : $PR_TOTAL" >> "$D/bilan.txt"
[ "$NON_PROBANT" = 1 ] && { echo "PASSAGE NON PROBANT : aucune installation (SANS_INSTALLATION=1), version testée $VERSION_INST" >> "$D/bilan.txt"; BILAN_RC=1; }
[ "$PR_TOTAL" != 0 ] && BILAN_RC=1
note "$(cat "$D/bilan.txt")"
note FINI
exit "$BILAN_RC"
