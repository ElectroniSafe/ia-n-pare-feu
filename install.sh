#!/bin/bash
# IA-N Pare-feu — installation en une commande.
#   sudo ./install.sh --banc       -> banc d'essai isolé (aucune carte physique touchée)
#   sudo ./install.sh --production -> prépare la box sur les 4 vraies cartes,
#                                     SANS l'activer (voir « ianpf-activer-pont »)
# Testé sur Ubuntu 26.04 LTS (Debian 13 / Ubuntu 24.04 compatibles).
# Licence : GPL-3.0-or-later
set -euo pipefail
# audit (mode banc dans le paquet) : le mode n'est JAMAIS « banc » par défaut ; sans argument, refus
case "${1:-}" in
  --production) MODE=production ;;
  --banc) MODE=banc ;;
  *) echo "Usage : sudo ./install.sh --production   (box réelle)   |   sudo ./install.sh --banc   (banc d'essai isolé)" >&2
     exit 2 ;;
esac
SRC=$(cd "$(dirname "$0")" && pwd)
TS=$(date +%Y%m%d_%H%M%S)
# --- debut P30-MODE (revue de sécurité n° 16, 16/12) : le mode demandé est FIGÉ, et une machine déjà installée dans
# l'AUTRE mode est refusée AVANT toute modification (avant : la configuration existante était rechargée dans les
# mêmes variables MODE/NETNS après remplacement des fichiers -> garanties du banc et de la production mélangées)
readonly MODE_DEMANDE=$MODE
CONF_EXISTANTE=/etc/ianpf/ianpf.conf
if [ -e "$CONF_EXISTANTE" ]; then
  MODE_EXISTANT=$(sed -n 's/^MODE=["'"'"']\{0,1\}\([a-z]*\).*/\1/p' "$CONF_EXISTANTE" | tail -1)
  if [ "$MODE_EXISTANT" != "$MODE_DEMANDE" ]; then
    echo "Refusé : cette machine est déjà installée en mode « ${MODE_EXISTANT:-illisible} », pas « $MODE_DEMANDE ». Rien n'a été modifié." >&2
    echo "Pour changer de mode : désinstaller d'abord (sudo /opt/ianpf/bin/ianpf-desinstaller --tout), puis réinstaller." >&2
    exit 1
  fi
fi
# --- fin P30-MODE
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
# en production, une box sans clé publique des versions ne pourrait jamais recevoir de correctif signé
# audit interne MAJ-7 : la clé de SECOURS est exigée aussi (sans elle, aucune révocation ni rotation à distance)
manque_cle() { [ ! -e "/etc/ianpf/$1" ] && [ ! -f "$SRC/etc/$1" ]; }
if [ $MODE = production ] && { manque_cle cle-versions.pem || manque_cle cle-versions-secours.pem; } && [ "${IANPF_SANS_CLE:-}" != oui ]; then
  echo "Production refusée sans les clés publiques des versions (etc/cle-versions.pem et etc/cle-versions-secours.pem). Rien n'a été modifié." >&2
  echo "Pour un essai seulement : sudo IANPF_SANS_CLE=oui ./install.sh --production" >&2
  exit 1
fi
# audit interne MAJ-1 : en production, le code installé (dont ce script et la clé des versions, ancre de toutes les
# mises à jour suivantes) doit être EXACTEMENT l'étiquette signée v<VERSION>, sans fichier modifié ni ajouté
# 0.4.1 (20/12/2026, vu sur machine neuve) : un premier passage arrêté (paquets d'Ubuntu à installer à part, comme le
# demande ce script) laisse des « __pycache__ » dans l'arbre (python3 -I écrit son cache) ; le passage suivant était
# REFUSÉ par la vérification ci-dessous. Ce cache est effacé avant elle : on ne fait que retirer du code compilé, jamais
# en ajouter (un cache déposé par un tiers est retiré lui aussi).
[ $MODE = production ] && find "$SRC" -xdev -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null
if [ $MODE = production ] && [ "${IANPF_SANS_VERIFICATION:-}" != oui ]; then
  bash "$SRC/outils/verifier-arbre-signe.sh" "$SRC" >/dev/null || {
    echo "Production refusée : rien n'a été modifié. Suivre la commande du README (clone, git verify-tag, git checkout --detach)." >&2
    echo "Pour un essai seulement : sudo IANPF_SANS_VERIFICATION=oui ./install.sh --production" >&2
    exit 1; }
fi
# BAK-REGLE (10/12/2026) : une copie de secours ne remplace JAMAIS une autre. Nom = horloge réelle au moment de la copie
# + PID (+ « _N » si une copie du même fichier existe déjà dans la même seconde) ; copie par « cp -n » en plus.
# P29 (15/12) : PackageKit masqué -> le crochet 20packagekit d'APT (appel D-Bus) écrit « Error: GDBus.Error ... Unit
# packagekit.service is masked » sur l'écran du client à chaque apt. Effet attendu du masquage : cette ligne seule est tue.
sans_bruit_pk() { grep -v 'UnitMasked: Unit packagekit.service is masked' >&2 || true; }
cp_n() {   # P29 : « cp -n » sans l'avertissement de coreutils ≥ 9.3 (« non-portable ») ; repli -n sur les anciens
  cp --update=none "$@" 2>/dev/null || cp -n "$@"
}
bak_nom() {   # <fichier> : nom de copie libre
  local b c n=0; b="$1.bak_$(date +%Y%m%d_%H%M%S)_$$"; c=$b
  while [ -e "$c" ] || [ -L "$c" ]; do n=$((n + 1)); c="${b}_$n"; done
  printf '%s\n' "$c"
}
sauve() { [ -e "$1" ] && cp_n -a "$1" "$(bak_nom "$1")" || true; }
# P29-LOGROTATE (15/12/2026) : un dossier LU EN ENTIER par un service (/etc/logrotate.d) ne doit contenir aucune copie :
# logrotate lisait « rspamd.bak_… » comme une configuration (« duplicate log entry »), échouait TOUTES LES HEURES, et
# chaque installation ou mise à jour ajoutait une copie. L'original d'avant IA-N est gardé UNE fois, hors du dossier,
# dans /var/lib/ianpf-origine/<chemin> (repris par ianpf-desinstaller) ; les anciennes copies y sont déplacées.
ORIGINE=/var/lib/ianpf-origine
sauve_hors() {   # <fichier>
  local o="$ORIGINE$1" b
  mkdir -p "$(dirname "$o")" "$ORIGINE/anciennes-copies"; chmod 700 "$ORIGINE"
  for b in $(ls -1 "$1".bak_* 2>/dev/null | sort); do   # copies laissées par les versions d'avant
    [ -e "$o" ] || cp -a "$b" "$o"                     # la plus ancienne = l'original d'avant IA-N
    mv -f "$b" "$ORIGINE/anciennes-copies/" 2>/dev/null || rm -f "$b"
  done
  [ -e "$o" ] || { [ -e "$1" ] && cp -a "$1" "$o"; }
  return 0
}
# ---------------------------------------------------------------------------------------------------------------
# audit interne DUR-6 / demande D15 : dépôts SIGNÉS des éditeurs pour CrowdSec (+ videur nftables), Suricata (PPA OISF)
# et Rspamd. Accord de l'éditeur le 09/12/2026. Empreintes relevées le 09/12/2026 : docs/SOURCES-PAQUETS.md § 2.3 bis.
# Ordre : 1. télécharger la clé ; 2. empreinte EXACTEMENT celle épinglée, sinon ARRÊT ; 3. trousseau dédié dans
# /etc/apt/keyrings + dépôt deb822 « Signed-By » ; 4. épinglage APT limité aux paquets visés ; 5. installation.
# IANPF_DEPOTS=non : paquets de la distribution seulement (box hors ligne, repli documenté).
IANPF_DEPOTS=${IANPF_DEPOTS:-oui}
# Nettoyeur des boîtes mail SUSPENDU par l'administrateur (arrêté, mais toujours activé ; batterie du banc : sorties
# réelles suspendues) : la nouvelle version le reprend SUSPENDU, jamais relancé par l'installation (09/12/2026).
COURRIER_SUSPENDU=non
if systemctl -q is-enabled ianpf-courrier.service 2>/dev/null    && [ "$(systemctl show -p ActiveState --value ianpf-courrier.service 2>/dev/null)" = inactive ]; then COURRIER_SUSPENDU=oui; fi
SURI_PPA=non   # oui : Suricata vient du PPA de l'OISF, qui embarque suricata-update dans le paquet suricata (voir depots_editeurs)
FPR_CROWDSEC=6A89E3C2303A901A889971D3376ED5326E93CD0C   # primaire packagecloud crowdsec/crowdsec (serveur de clés)
SUB_CROWDSEC=C358C5638A13ACC3A665A9419EB2753BF09DFB77   # sous-clé ; fin = 9EB2753BF09DFB77 (packagecloud.io/app/crowdsec/crowdsec/gpg)
FPR_OISF=121504ADE276E141AD704A75AC10378CF205C960       # PPA OISF suricata-stable (launchpad.net, empreinte complète)
FPR_RSPAMD=3FA347D5E599BE4595CA2576FFA232EDBF21E25E     # « Rspamd packages key » (serveur de clés : à confirmer au dégel)
SUB_RSPAMD=B188282805BCD56103A7147BFE2A076B3EF4A6C1
IANPF_CURL_PROTO=${IANPF_CURL_PROTO:-=https}            # essais hors ligne seulement (file://)
KR=${IANPF_KEYRINGS:-/etc/apt/keyrings}

depot_cle() {   # $1 fichier du trousseau, $2 URL, $3 empreinte primaire, $4 sous-clé exigée (vide = aucune)
  local dest=$1 url=$2 fpr=$3 sous=$4 t lignes
  t=$(mktemp -d "${TMPDIR:-/run}/ianpf-depot.XXXXXX") || return 1
  # 1. téléchargement : HTTPS seul, TLS 1.2+, 64 Kio au plus (une clé publique fait quelques Kio)
  if ! curl -fsSL --proto "$IANPF_CURL_PROTO" --tlsv1.2 --max-time 60 --max-filesize 65536 -o "$t/cle" "$url"; then
    echo "DÉPÔT : clé impossible à télécharger ($url). Installation ARRÊTÉE (IANPF_DEPOTS=non pour la distribution seule)." >&2
    rm -rf "$t"; return 1
  fi
  # 2. empreinte : UNE seule clé primaire, EXACTEMENT celle épinglée (+ sous-clé de signature si exigée)
  lignes=$(gpg --batch --show-keys --with-colons --with-subkey-fingerprints "$t/cle" 2>/dev/null \
    | awk -F: '$1=="pub"{n++; w="P"} $1=="sub"{w="S"} $1=="fpr"&&w!=""{print w, toupper($10); w=""} END{print "N", n+0}')
  if [ "$(awk '$1=="N"{print $2}' <<<"$lignes")" != 1 ] || ! grep -qx "P $fpr" <<<"$lignes" \
     || { [ -n "$sous" ] && ! grep -qx "S $sous" <<<"$lignes"; }; then
    echo "DÉPÔT : empreinte de la clé de $url DIFFÉRENTE de celle épinglée ($fpr${sous:+ / sous-clé $sous})." >&2
    echo "        Clé reçue : $(tr '\n' ' ' <<<"$lignes")" >&2
    echo "        Installation ARRÊTÉE : rien n'a été posé. Vérifier docs/SOURCES-PAQUETS.md § 2.3 bis." >&2
    rm -rf "$t"; return 1
  fi
  # 3. trousseau binaire ne contenant QUE cette clé (export par empreinte depuis un trousseau jetable)
  mkdir -m 700 "$t/g"
  gpg --batch --quiet --homedir "$t/g" --import "$t/cle" 2>/dev/null \
    && gpg --batch --homedir "$t/g" --export "$fpr" > "$t/trousseau" 2>/dev/null && [ -s "$t/trousseau" ] \
    || { echo "DÉPÔT : trousseau impossible à construire pour $url. Installation ARRÊTÉE." >&2; gpgconf --homedir "$t/g" --kill all 2>/dev/null; rm -rf "$t"; return 1; }
  gpgconf --homedir "$t/g" --kill all 2>/dev/null || true
  install -d -m 755 "$KR"
  install -m 644 -o root -g root "$t/trousseau" "$dest"
  rm -rf "$t"
}

# D-INSTALL-1 (décision du 09/12/2026) : l'installation ne télécharge RIEN d'Ubuntu. Aucun « apt-get update » global, aucune
# mise à niveau ; seuls les 3 dépôts des éditeurs sont relus (source par source). « apt-get --print-uris » liste les .deb
# qui seraient téléchargés : une seule adresse hors des dépôts des éditeurs = ARRÊT (obligatoire) ou paquet sauté
# (facultatif), avec la commande à lancer à part par l'administrateur. Rien n'est cherché à la place de l'administrateur.
HOTES_EDITEURS="packagecloud.io packagecloud.s3.amazonaws.com ppa.launchpadcontent.net rspamd.com"
# P19 (11/12/2026) : « absent » = RÉELLEMENT non installé (dpkg : état autre que « ii »). Un paquet nommé ici et DÉJÀ
# installé serait MIS À NIVEAU par « apt-get install » vers le candidat de l'index local : passage 19, gnupg 2.4.8-4ubuntu3.1
# installé, 2.4.8-4ubuntu3.2 dans resolute-updates (index relu par l'hôte, hors produit) -> 9 .deb d'Ubuntu déclarés
# « absents » et installation arrêtée. Un tel paquet est retiré de la demande (gardé tel quel, rien de téléchargé) ; il
# n'y reste que si sa nouvelle version vient d'un dépôt d'éditeur épinglé. Une dépendance installée qu'Ubuntu devrait
# mettre à niveau pour un paquet absent est dite « à mettre à niveau » (jamais « absente ») et arrête comme avant.
apt_installe() { [ "$(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null)" = "ii " ]; }
apt_simuler() {   # options et paquets ; écrit « hôte paquet » par .deb à télécharger dans APT_URIS, rend le code d'apt
  local s rc=0
  s=$(LC_ALL=C DEBIAN_FRONTEND=noninteractive apt-get install --print-uris -qq -y --no-install-recommends "$@" 2>&1) || rc=$?
  APT_SIM=$s
  APT_URIS=$(sed -n "s#^'\([a-z+]*\)://\([^/:']*\)[^']*' \([^ _]*\)_.*#\2 \3#p" <<<"$s")
  [ "$rc" = 0 ] && ! grep -q '^E:' <<<"$s"
}
apt_sans_ubuntu() {   # $1 = obligatoire | facultatif ; la suite = options et paquets de « apt-get install »
  local mode=$1 sim hors p h n paquets="" gardes="" absents="" anciens="" a=()
  shift
  # 1. paquets nommés DÉJÀ installés qu'apt mettrait à niveau depuis Ubuntu : retirés de la demande (gardés tels quels)
  if apt_simuler "$@"; then
    for p in "$@"; do
      case $p in -*|*=*) a+=("$p"); continue ;; esac
      if apt_installe "${p%%:*}" && awk -v p="${p%%:*}" -v e=" $HOTES_EDITEURS " \
           '$2 == p && index(e, " " $1 " ") == 0 {t = 1} END {exit !t}' <<<"$APT_URIS"; then
        gardes="$gardes $p"
      else a+=("$p"); fi
    done
    if [ -n "$gardes" ]; then
      echo "  déjà installés, gardés dans leur version (aucune mise à niveau d'Ubuntu) :$gardes"
      set -- ${a[@]+"${a[@]}"}
    fi
  fi
  for p in "$@"; do case $p in -*|*=*) ;; *) paquets="$paquets $p" ;; esac; done
  [ -n "$paquets" ] || return 0
  # 2. simulation de la demande restante
  if ! apt_simuler "$@"; then
    sim=$APT_SIM
    if [ "$mode" = facultatif ]; then echo "  (facultatif, absent des listes locales : $paquets)"; return 0; fi
    echo "PAQUETS : dépendances introuvables dans les listes APT locales :$paquets" >&2
    grep '^E:' <<<"$sim" | head -5 | sed 's/^/          /' >&2
    echo "          L'installation ne met PAS Ubuntu à jour et ne va pas chercher ces paquets (décision D-INSTALL-1)." >&2
    echo "          À faire à part, puis relancer install.sh : sudo apt-get update && sudo apt-get install$paquets" >&2
    return 1
  fi
  hors=$(while read -r h n; do [ -n "$n" ] || continue
           case " $HOTES_EDITEURS " in *" $h "*) ;; *) echo "$n" ;; esac; done <<<"$APT_URIS" | sort -u | tr '\n' ' ')
  for n in $hors; do if apt_installe "$n"; then anciens="$anciens$n "; else absents="$absents$n "; fi; done
  if [ -n "$hors" ]; then
    if [ "$mode" = facultatif ]; then echo "  (facultatif, non installé : à télécharger depuis Ubuntu : $hors)"; return 0; fi
    if [ -n "$absents" ]; then
      echo "PAQUETS : paquets d'Ubuntu absents de la machine : $absents" >&2
    fi
    if [ -n "$anciens" ]; then
      echo "PAQUETS : paquets d'Ubuntu installés qu'il faudrait METTRE À NIVEAU pour$paquets : $anciens" >&2
    fi
    echo "          L'installation ne les télécharge pas (décision D-INSTALL-1 : seuls les dépôts signés des éditeurs)." >&2
    if [ -n "$absents" ]; then
      echo "          À installer à part, puis relancer install.sh : sudo apt-get install --no-install-recommends $absents" >&2
    fi
    if [ -n "$anciens" ]; then
      echo "          À mettre à niveau à part, puis relancer install.sh : sudo apt-get install --only-upgrade $anciens" >&2
    fi
    return 1
  fi
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$@" >/dev/null 2> >(sans_bruit_pk)
}
# relecture des index d'UN dépôt d'éditeur (jamais les index d'Ubuntu)
apt_update_source() {   # $1 = fichier .sources du dépôt
  apt-get update -q -o Dir::Etc::sourcelist="$1" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 >/dev/null 2> >(sans_bruit_pk)
}

depots_editeurs() {
  [ "$IANPF_DEPOTS" = oui ] || { echo "  dépôts des éditeurs : non (paquets de la distribution)"; return 0; }
  . /etc/os-release
  local serie=${VERSION_CODENAME:-} S=/etc/apt/sources.list.d P=/etc/apt/preferences.d/ianpf-depots RS=non
  apt_sans_ubuntu obligatoire curl gnupg ca-certificates || return 1
  depot_cle "$KR/crowdsec_crowdsec-archive-keyring.gpg" https://packagecloud.io/crowdsec/crowdsec/gpgkey "$FPR_CROWDSEC" "$SUB_CROWDSEC" || return 1
  printf 'Types: deb\nURIs: https://packagecloud.io/crowdsec/crowdsec/any/\nSuites: any\nComponents: main\nSigned-By: %s\n' \
    "$KR/crowdsec_crowdsec-archive-keyring.gpg" > $S/ianpf-crowdsec.sources
  if [ "${ID:-}" = ubuntu ]; then
    depot_cle "$KR/oisf-suricata-stable.gpg" "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$FPR_OISF" "$FPR_OISF" "" || return 1
    printf 'Types: deb\nURIs: https://ppa.launchpadcontent.net/oisf/suricata-stable/ubuntu/\nSuites: %s\nComponents: main\nSigned-By: %s\n' \
      "$serie" "$KR/oisf-suricata-stable.gpg" > $S/ianpf-suricata.sources
    SURI_PPA=oui
  else
    echo "  Suricata : pas de dépôt OISF pour ${ID:-?} : paquet de la distribution (voir docs/SOURCES-PAQUETS.md § 2.4)"
  fi
  case "$serie" in
    resolute|noble|jammy|trixie|bookworm)
      depot_cle "$KR/rspamd.gpg" https://rspamd.com/apt-stable/gpg.key "$FPR_RSPAMD" "$SUB_RSPAMD" || return 1
      printf 'Types: deb\nURIs: https://rspamd.com/apt-stable/\nSuites: %s\nComponents: main\nSigned-By: %s\n' \
        "$serie" "$KR/rspamd.gpg" > $S/ianpf-rspamd.sources; RS=oui ;;
    *) echo "  Rspamd : série « $serie » absente de rspamd.com/apt-stable : paquet de la distribution" ;;
  esac
  # 4. épinglage : SEULS ces paquets viennent des dépôts des éditeurs ; tout autre paquet de ces dépôts est REFUSÉ
  cat > "$P" <<'EOF'
# IA-N Pare-feu (audit DUR-6) : dépôts des éditeurs limités à leurs paquets. Ne pas élargir sans revue.
Package: crowdsec crowdsec-firewall-bouncer-nftables
Pin: origin packagecloud.io
Pin-Priority: 990

Package: *
Pin: origin packagecloud.io
Pin-Priority: -1

Package: suricata
Pin: origin ppa.launchpadcontent.net
Pin-Priority: 990

Package: *
Pin: origin ppa.launchpadcontent.net
Pin-Priority: -1

Package: rspamd
Pin: origin rspamd.com
Pin-Priority: 990

Package: *
Pin: origin rspamd.com
Pin-Priority: -1
EOF
  chmod 644 "$P" $S/ianpf-*.sources
  # correctifs automatiques depuis ces dépôts aussi (sinon ils ne seraient jamais mis à jour seuls)
  printf 'Unattended-Upgrade::Origins-Pattern {\n  "site=packagecloud.io";\n  "site=ppa.launchpadcontent.net";\n  "site=rspamd.com";\n};\n' \
    > /etc/apt/apt.conf.d/52ianpf-depots
  local f
  for f in $S/ianpf-crowdsec.sources $S/ianpf-suricata.sources $S/ianpf-rspamd.sources; do
    [ -e "$f" ] || continue
    apt_update_source "$f" || { echo "DÉPÔT : relecture de $(basename "$f") en échec (signature ou réseau). Installation ARRÊTÉE." >&2; return 1; }
  done
  # 5. installation. Ancien videur d'Ubuntu retiré (pas purgé : sa configuration reste) ; configurations :
  #    CrowdSec et videur gardent la NÔTRE (profils, listes blanches) ; Suricata et Rspamd prennent celle du paquet
  #    (le produit n'écrit que /etc/ianpf/suricata.yaml et /etc/rspamd/{local,override}.d)
  dpkg -s crowdsec-firewall-bouncer >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get remove -y -q crowdsec-firewall-bouncer >/dev/null 2> >(sans_bruit_pk)
  # 0.4.1 (20/12/2026) : sur une machine NEUVE, le postinst de crowdsec (1.8.3) démarre le service alors que
  # « cscli setup unattended » est sauté (CROWDSEC_SETUP_UNATTENDED_DISABLE) : aucune source de journaux, crowdsec
  # s'arrête (« no datasource enabled »), dpkg échoue et l'installation s'arrête. Source d'AMORCE posée avant le paquet,
  # seulement si CrowdSec n'est pas déjà installé ; retirée dès que nos vraies sources sont écrites (étape CrowdSec).
  if ! dpkg-query -W -f='${Status}' crowdsec 2>/dev/null | grep -q '^install ok installed'; then
    mkdir -p /etc/crowdsec/acquis.d
    printf 'source: journalctl\njournalctl_filter:\n  - "_SYSTEMD_UNIT=ssh.service"\nlabels:\n  type: syslog\n' \
      > /etc/crowdsec/acquis.d/ianpf-amorce.yaml
  fi
  apt_sans_ubuntu obligatoire -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold crowdsec crowdsec-firewall-bouncer-nftables || return 1
  RS_PAQUET=; [ "$RS" = oui ] && RS_PAQUET=rspamd   # nom en variable : la SBOM ne lit que des noms de paquets
  # Passage 5 (09/12/2026) : suricata du PPA (1:8.0.8-0ubuntu3) EMBARQUE /usr/bin/suricata-update (1.3.8, dans
  # /usr/lib/suricata/python) sans déclarer Replaces/Conflicts ; le paquet Ubuntu suricata-update (1.3.7) possède le même
  # fichier -> dpkg refuse le dépaquetage. Le paquet Ubuntu est donc ENLEVÉ (pas purgé, aucune configuration propre) dans
  # la MÊME transaction APT (« suricata-update- ») : apt l'enlève avant de dépaqueter suricata (vérifié par apt-get -s).
  # Jamais --force-overwrite. Le suricata d'Ubuntu ne fait que le RECOMMANDER : rien d'autre n'en dépend.
  SURI_RETRAIT=
  if [ "$SURI_PPA" = oui ] && dpkg-query -W -f='${Status}' suricata-update 2>/dev/null | grep -q '^install ok'; then
    echo "  suricata-update d'Ubuntu enlevé : remplacé par celui qu'embarque le paquet suricata du PPA de l'OISF"
    SURI_RETRAIT=suricata-update-
  fi
  apt_sans_ubuntu obligatoire -o Dpkg::Options::=--force-confnew \
    suricata $SURI_RETRAIT $RS_PAQUET || return 1
  if [ "$SURI_PPA" = oui ] && ! dpkg -S /usr/bin/suricata-update 2>/dev/null | grep -q '^suricata:'; then
    echo "DÉPÔT : /usr/bin/suricata-update n'appartient pas au paquet suricata du PPA. Installation ARRÊTÉE." >&2; return 1
  fi
  # contrôle : chaque paquet vient bien du dépôt attendu (sinon : épinglage inopérant -> ARRÊT)
  local p o
  for p in crowdsec:packagecloud.io crowdsec-firewall-bouncer-nftables:packagecloud.io \
           $([ "${ID:-}" = ubuntu ] && echo suricata:ppa.launchpadcontent.net) $([ "$RS" = oui ] && echo rspamd:rspamd.com); do
    o=$(apt-cache policy "${p%%:*}" | awk '/\*\*\*/{getline; print; exit}')
    grep -q "${p#*:}" <<<"$o" || { echo "DÉPÔT : ${p%%:*} ne vient pas de ${p#*:} ($o). Installation ARRÊTÉE." >&2; return 1; }
  done
  echo "  dépôts des éditeurs : $(dpkg-query -W -f '${Package} ${Version}  ' crowdsec crowdsec-firewall-bouncer-nftables suricata rspamd 2>/dev/null)"
}

# P29-CARTES (15/12) : production, première installation : assez de cartes Ethernet AVANT tout changement (une pour
# Internet, une pour les PC). Avant, le refus venait après les paquets et la configuration (installation à moitié faite).
if [ $MODE = production ] && [ ! -e /etc/ianpf/ianpf.conf ]; then
  PROP0=$(python3 -I "$SRC"/agent/ianpf_ports.py proposer 2>/dev/null || true)
  if [ -z "$(sed -n 's/^PORT_WAN=//p' <<<"$PROP0")" ] || [ -z "$(sed -n 's/^PORT_LAN=//p' <<<"$PROP0")" ]; then
    echo "Cartes réseau trouvées :" >&2
    python3 -I "$SRC"/agent/ianpf_ports.py inventaire 2>/dev/null | sed 's/^/  /' >&2
    echo "REFUS : il faut au moins 2 cartes Ethernet (une vers la box Internet, une vers les PC), sans compter une carte" >&2
    echo "d'administration séparée. Ajoutez une carte (USB ou PCIe) puis relancez. Rien n'a été changé sur cette machine." >&2
    exit 1
  fi
fi
echo "== 1/7 Paquets (dépôts officiels de la distribution)"
[ -e /usr/sbin/policy-rc.d ] && mv -f /usr/sbin/policy-rc.d /usr/sbin/policy-rc.d.ianpf-avant
remettre_policy() { rm -f /usr/sbin/policy-rc.d; [ -e /usr/sbin/policy-rc.d.ianpf-avant ] && mv -f /usr/sbin/policy-rc.d.ianpf-avant /usr/sbin/policy-rc.d; return 0; }
trap 'rc=$?; remettre_policy; [ "${RSPAMD_ARRETE:-}" = oui ] && systemctl start rspamd 2>/dev/null; exit $rc' EXIT
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d
# Passage 6 (09/12/2026) : needrestart (crochet APT d'Ubuntu) relançait rspamd et ianpf-suricata par « systemctl
# restart » APRÈS chaque apt-get, SANS passer par policy-rc.d -> Rspamd 4.3.2 démarré avec la configuration du paquet
# (listes de tiers, maps.rspamd.com, fuzzy) avant que local.d ne soit posé. Suspendu pour toute l'installation : les
# services sont relancés par l'étape 7, avec la configuration IA-N.
export NEEDRESTART_SUSPEND=1
# D-RSPAMD-SURBL : Rspamd arrêté AVANT la mise à niveau (l'ancien processus garde l'ancienne configuration en mémoire) ;
# relancé à l'étape 7 (LISTE), local.d et unité posés. Courrier entre-temps : Postfix diffère (milter_default_action=tempfail).
if systemctl -q is-active rspamd 2>/dev/null; then
  RSPAMD_ARRETE=oui
  systemctl stop rspamd 2>/dev/null && echo "  rspamd arrêté jusqu'à la fin de l'installation (configuration IA-N posée avant son démarrage)"
fi
# Passage 11b (10/12/2026) : apt-news.service, esm-cache.service (Ubuntu Pro -> Canonical) et packagekit démarrés
# PLUSIEURS FOIS pendant l'installation, par les crochets d'APT : /etc/apt/apt.conf.d/20apt-esm-hook.conf
# (APT::Update::Pre-Invoke : « systemctl start --no-block apt-news.service esm-cache.service ») et 20packagekit
# (DPkg::Post-Invoke / APT::Update::Post-Invoke-Success : appel D-Bus qui ACTIVE packagekit.service). « disable »
# n'empêche pas un démarrage explicite ni une activation D-Bus : ces unités sont MASQUÉES, AVANT le premier apt.
# Les crochets restent en place (fichiers du paquet, non modifiés) et ne font plus rien : « systemctl start » d'une
# unité masquée échoue (« || true » du crochet), l'activation D-Bus de PackageKit aussi (le crochet l'ignore). Le
# crochet « AptCli::Hooks::Upgrade » (apt-esm-json-hook) lit le cache local d'Ubuntu Pro seulement (aucun réseau).
# Réversible : « systemctl unmask apt-news.service esm-cache.service packagekit.service ».
TIERS_APT_MASQUES="apt-news.service esm-cache.service packagekit.service packagekit-offline-update.service"
tiers_zero_apt() {
  local u
  for u in $TIERS_APT_MASQUES; do
    systemctl stop "$u" >/dev/null 2>&1 || true
    systemctl mask "$u" >/dev/null 2>&1 || true
  done
  return 0
}
tiers_zero_apt
echo "  tiers : apt-news, esm-cache (Ubuntu Pro) et PackageKit masqués avant tout apt (crochets d'APT sans effet)"
# audit interne DUR-6 / D15 : dépôts signés des éditeurs (CrowdSec, Suricata OISF, Rspamd) AVANT le grand apt-get install
# D-CAPI-1 (RGPD, 09/12/2026) : le paquet crowdsec ne s'enregistre JAMAIS seul auprès de la CAPI (CrowdSec SAS) ;
# partage décidé par l'administrateur seulement (ianpf-crowdsec-capi oui, case non cochée par défaut)
echo "crowdsec crowdsec/capi boolean false" | debconf-set-selections
# CAPI-PAQUET (10/12/2026) : le postinst de crowdsec ne pose la question crowdsec/capi (défaut du gabarit : true ->
# « cscli capi register ») que si crowdsec/lapi vaut true ; lapi est préréglée aussi, à true (API locale voulue), pour
# que le chemin soit toujours celui-ci. debconf-set-selections marque la réponse « vue » (sans -u) : avec
# DEBIAN_FRONTEND=noninteractive (installer_paquets) comme en interactif, db_input ne repose pas la question et db_get
# rend la valeur préréglée (banc, 10/12 : « debconf-show crowdsec » -> « * crowdsec/capi: false »).
# Ordre vérifié par banc/essai-capi-paquet.sh : préréglage AVANT tout apt qui installe crowdsec.
echo "crowdsec crowdsec/lapi boolean true" | debconf-set-selections
# Hub CrowdSec (décision B du 09/12/2026) : le postinst de crowdsec 1.8.3 lance « cscli setup unattended », qui installe
# crowdsecurity/linux (geoip-enrich, whitelist-good-actors : données sur hub-data.crowdsec.net). Variable OFFICIELLE lue par
# cscli (« cscli setup unattended --help ») : l'installation automatique est sautée. Héritée par apt -> dpkg -> postinst.
export CROWDSEC_SETUP_UNATTENDED_DISABLE=1
# remise en ordre après dpkg (bin/ianpf-apres-paquets, DPkg::Post-Invoke) : sautée pendant l'installation elle-même
export IANPF_INSTALLATION=1
# box déjà équipée (mise à jour) : éléments hors ianpf/base retirés AVANT le paquet, pour que « cscli hub upgrade » du
# postinst ne tire aucune donnée (local, aucun réseau)
if command -v cscli >/dev/null 2>&1; then
  IANPF_HUB_BASE="$SRC/etc/crowdsec/ianpf-base.yaml" bash "$SRC/bin/ianpf-crowdsec-hub" nettoyer >/dev/null 2>&1 || true
fi
# reprise après une installation interrompue (passage 5 du 09/12/2026 : rspamd « iU », déballé non configuré) : les
# paquets en attente sont configurés AVANT toute autre transaction (local, aucun réseau ; services bloqués par
# policy-rc.d). Suricata et Rspamd prennent la configuration du paquet (comme à l'installation), les autres gardent la leur.
if [ -n "$(dpkg --audit 2>/dev/null)" ]; then
  echo "  reprise : paquets déballés mais non configurés (installation précédente interrompue) : configuration"
  for p in suricata rspamd; do
    if dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -qE 'unpacked|half-configured|triggers-awaited|triggers-pending'; then
      DEBIAN_FRONTEND=noninteractive dpkg --configure --force-confdef --force-confnew "$p" || true
    fi
  done
  DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold \
    || { echo "Reprise : « dpkg --configure -a » en échec. Installation ARRÊTÉE." >&2; exit 1; }
fi
depots_editeurs || { echo "Dépôts des éditeurs : échec, installation arrêtée (rien d'autre n'a été modifié dans APT)." >&2; exit 1; }
# D-COU-1 (COU-22) : paquets du courrier absents AVANT IA-N, notés une seule fois (première installation) ; la
# désinstallation n'arrête et ne désactive que ceux-là
mkdir -p /var/lib/ianpf
if [ ! -e /var/lib/ianpf/paquets-courrier-ianpf ]; then
  for p in postfix rspamd clamav-daemon clamav-freshclam redis-server; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || echo "$p"
  done > /var/lib/ianpf/paquets-courrier-ianpf
  chmod 600 /var/lib/ianpf/paquets-courrier-ianpf
fi
# P31-FRESHCLAM (16/12, vu au serveur-1 : box désinstallée, clamav-freshclam toujours actif et activé au démarrage) :
# ÉTAT des services du courrier AVANT IA-N (activé au démarrage ? en marche ?), noté une seule fois (première
# installation), même quand le paquet était déjà là ; la désinstallation le remet (remettre_services_courrier)
noter_services_courrier() {   # <fichier> : « service activation marche » par ligne ; « absent » si l'unité manque
  local p e a
  for p in postfix rspamd clamav-daemon clamav-freshclam redis-server; do
    # set -e + pipefail : is-enabled / is-active rendent un code non nul pour « disabled », « inactive », unité absente
    e=$(systemctl is-enabled "$p" 2>/dev/null | head -1 || true); a=$(systemctl is-active "$p" 2>/dev/null | head -1 || true)
    printf '%s %s %s\n' "$p" "${e:-absent}" "${a:-inactive}"
  done > "$1"
  chmod 600 "$1"
}
[ -e /var/lib/ianpf/services-courrier-avant ] || noter_services_courrier /var/lib/ianpf/services-courrier-avant
echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections
echo "postfix postfix/mailname string ianpf.local" | debconf-set-selections
# videur nftables du dépôt de l'éditeur (D15) sinon celui de la distribution ; les deux sont déclarés dans la SBOM
BOUNCER_PAQUET=crowdsec-firewall-bouncer; [ "$IANPF_DEPOTS" = oui ] && BOUNCER_PAQUET=crowdsec-firewall-bouncer-nftables
# suricata-update : paquet à part avec le suricata de la distribution (qui ne fait que le RECOMMANDER : demandé
# explicitement, ianpf-signatures en a besoin) ; embarqué dans suricata avec le PPA de l'OISF (jamais les deux)
SURI_MAJ_PAQUET=suricata-update
if [ "$SURI_PPA" = oui ] || dpkg -S /usr/bin/suricata-update 2>/dev/null | grep -q '^suricata:'; then SURI_MAJ_PAQUET=; fi
apt_sans_ubuntu obligatoire \
  nftables conntrack suricata $SURI_MAJ_PAQUET crowdsec \
  $BOUNCER_PAQUET unbound unbound-anchor \
  rspamd redis-server clamav-daemon clamav-freshclam postfix python3-yaml python3-fastapi python3-uvicorn \
  python3-jinja2 jq curl qrencode openssl wireguard-tools inotify-tools tcpdump bridge-utils dnsutils ieee-data btrfs-progs samba chrony python3-cryptography snmp \
  ppp dnsmasq-base iproute2 \
  strongswan-swanctl charon-systemd libstrongswan-standard-plugins python3-argon2 \
  rsyslog rsyslog-gnutls snmpd certbot \
  tesseract-ocr tesseract-ocr-fra tesseract-ocr-eng python3-pil publicsuffix zstd \
  || { echo "Installation ARRÊTÉE (paquets, voir ci-dessus)." >&2; exit 1; }
# PDF des rapports (brique Système) : facultatif, seulement s'il est disponible
apt_sans_ubuntu facultatif python3-weasyprint || true
apt_sans_ubuntu facultatif samba-vfs-modules || true
remettre_policy; trap - EXIT
# sortie avant l'étape 7 (échec, ou « production préparée ») : Rspamd, arrêté à l'étape 1, est relancé ; le courrier ne reste pas bloqué
trap 'rc=$?; [ "${RSPAMD_ARRETE:-}" = oui ] && systemctl start rspamd 2>/dev/null; exit $rc' EXIT
if [ $MODE = banc ]; then
  apt_sans_ubuntu obligatoire samba smbclient swaks nmap hping3 || { echo "Installation ARRÊTÉE (outils du banc)." >&2; exit 1; }
  # nettoyeur de boîtes mail : serveur IMAP et signature DKIM de test (banc seulement)
  apt_sans_ubuntu obligatoire dovecot-imapd python3-dkim || { echo "Installation ARRÊTÉE (outils du banc)." >&2; exit 1; }
  systemctl disable --now dovecot >/dev/null 2>&1 || true   # la preuve lance sa propre instance
fi
# les services d'origine sont remplacés par ceux de IA-N Pare-feu (aucun port ouvert par surprise)
# (strongswan : IPsec désactivé par défaut, lancé par ianpf-vpn seulement s'il est activé ; snmpd : instance dédiée
#  ianpf-snmpd ; certbot.timer : remplacé par ianpf-certificat.timer)
for s in suricata unbound smbd nmbd crowdsec-firewall-bouncer strongswan snmpd; do systemctl disable --now $s >/dev/null 2>&1 || true; done
systemctl disable --now certbot.timer >/dev/null 2>&1 || true
# VPN : modules noyau (l'unité ianpf-vpn n'a pas le droit de les charger)
printf 'wireguard\nxfrm_interface\n' > /etc/modules-load.d/ianpf-vpn.conf
modprobe wireguard 2>/dev/null || true; modprobe xfrm_interface 2>/dev/null || true

echo "== 2/7 Fichiers"
# migration du premier prototype (nom de travail « rempart ») : on l'arrête et on l'efface
if ls /etc/systemd/system/rempart-*.service >/dev/null 2>&1; then
  for u in /etc/systemd/system/rempart-*.service /etc/systemd/system/rempart-*.timer; do
    [ -e "$u" ] && systemctl disable --now "$(basename "$u")" >/dev/null 2>&1; rm -f "$u"; done
  rm -f /etc/systemd/system/*.service.d/rempart.conf /etc/logrotate.d/rempart /etc/crowdsec/acquis.d/rempart.yaml
  ip netns list 2>/dev/null | grep -q '^rp-' && /opt/rempart/banc/rempart-banc.sh down >/dev/null 2>&1
  nft delete table ip rempart_banc_sortie 2>/dev/null || true
  [ -d /etc/rempart ] && cp_n -a /etc/rempart "$(bak_nom /etc/rempart)" && rm -rf /etc/rempart /opt/rempart
  systemctl daemon-reload
fi
mkdir -p /opt/ianpf-versions /etc/ianpf/regles /etc/ianpf/tls /var/lib/ianpf/maj/depot /var/log/ianpf/suricata
# Suricata analyse le trafic venu d'Internet : il ne garde pas les droits root après son démarrage
id ianpf-suricata >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ianpf-suricata
# cache Hyperscan de Suricata (démarrage plus court, donc moins de secondes sans inspection) : écrit par Suricata
# APRÈS l abandon des droits root, il doit donc lui appartenir (constaté le 08/12 : « Failed to create Hyperscan cache »)
install -d -m 750 -o root -g root /var/lib/suricata/cache; install -d -m 750 -o ianpf-suricata -g ianpf-suricata /var/lib/suricata/cache/sgh
chgrp ianpf-suricata /var/lib/suricata/cache; chmod 750 /var/lib/suricata/cache
# 751 : Suricata (sans root) traverse le dossier ; personne d'autre ne peut le lister ni lire ses fichiers
chmod 751 /var/log/ianpf; chown -R ianpf-suricata:ianpf-suricata /var/log/ianpf/suricata; chmod 750 /var/log/ianpf/suricata
find /var/log/ianpf -type f -exec chmod o-rwx {} + 2>/dev/null || true
chmod 755 /opt/ianpf-versions; chmod 700 /var/lib/ianpf/maj/depot
mkdir -p /var/lib/ianpf/portail; chmod 700 /var/lib/ianpf/portail
# N4 (vérification du 17/12) : sauvegarde ouverte, son résumé et la copie d'avant restauration dans un dossier root 0700
# HORS de portée du service du portail (InaccessiblePaths) ; écrit seulement par les unités d'opération lancées par le
# service d'actions. Restes d'une version précédente (ancien emplacement) : proposition et résumé effacés, copie
# d'avant déplacée. tmpfiles.d : filet du NETTOYAGE QUOTIDIEN de systemd-tmpfiles (âge 1 h relevé une fois par jour,
# PF-B8) ; la purge à l'heure vient des opérations du portail et de l'affichage de la page Portail. La même règle est
# reposée par bin/ianpf-adapter après une mise à jour par ianpf-maj (PF-M4).
install -d -m 700 -o root -g root /var/lib/ianpf-restauration
rm -f /var/lib/ianpf/portail/restauration-proposee.json /var/lib/ianpf/portail/restauration-proposee.json.tmp
if [ -f /var/lib/ianpf/portail/avant-restauration.tar.gz ] && [ ! -L /var/lib/ianpf/portail/avant-restauration.tar.gz ]; then
  if [ -e /var/lib/ianpf-restauration/avant-restauration.tar.gz ]; then rm -f /var/lib/ianpf/portail/avant-restauration.tar.gz
  else mv -T /var/lib/ianpf/portail/avant-restauration.tar.gz /var/lib/ianpf-restauration/avant-restauration.tar.gz; fi
fi
printf 'd /var/lib/ianpf-restauration 0700 root root 1h\nx /var/lib/ianpf-restauration/derniere-restauree.json\nx /var/lib/ianpf-restauration/avant-restauration.tar.gz\n' > /etc/tmpfiles.d/ianpf-restauration.conf
# mode routeur : mots de passe PPPoE (fichiers root 600, jamais lisibles par l'interface)
install -d -m 700 -o root -g root /etc/ianpf/secrets
# assistant IA : clé de chiffrement des clés d'API des services en ligne (AES-256-GCM, root 0600, jamais exportée ;
# transmise au service ianpf-ia par LoadCredential). Posée une fois, jamais écrasée (les clés chiffrées en dépendent).
[ -s /etc/ianpf/secrets/ia-cle ] || (umask 077; python3 -c "import os;print(os.urandom(32).hex())" > /etc/ianpf/secrets/ia-cle)
chmod 600 /etc/ianpf/secrets/ia-cle
# IA locale en un clic (agent/ianpf_ia_locale.py) : utilisateur DÉDIÉ sans root, sans shell ; RIEN n'est téléchargé
# ici : moteur et modèle arrivent seulement sur le clic « Installer l'IA locale » (empreintes épinglées vérifiées)
id ianpf-ollama >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/ianpf-ia-locale/maison --shell /usr/sbin/nologin --user-group ianpf-ollama
# dossiers VIDES posés ici : l'unité durcie d'installation les exige au démarrage (ReadWritePaths) et le service
# d'actions (ProtectSystem=strict) ne peut pas les créer ; rien n'y est téléchargé avant le clic
install -d -o root -g root -m 0755 /opt/ianpf-ia-locale
install -d -o root -g ianpf-ollama -m 0750 /var/lib/ianpf-ia-locale
# assistant IA (audit interne IA-3) : compte SANS ROOT ianpf-ia (aucun shell, aucun groupe partagé). Il ne lit aucun
# fichier root : la configuration, le journal et l'état des garde-fous lui sont DONNÉS par ianpf-action sur la
# socket des effets (liste fermée « lire ») ; ses propres fichiers sont dans /var/lib/ianpf/ia (à lui seul).
id ianpf-ia >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-ia
install -d -o ianpf-ia -g ianpf-ia -m 0700 /var/lib/ianpf/ia
# D-IA3 : fichiers de l'assistant posés par une ancienne version dans /var/lib/ianpf -> son dossier, à son compte
# (fichiers ordinaires seulement, jamais un lien ; un fichier déjà présent à la nouvelle place n'est pas écrasé)
for f in /var/lib/ianpf/ia-*.json /var/lib/ianpf/ia-*.jsonl /var/lib/ianpf/ia-sel; do
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  n=/var/lib/ianpf/ia/${f##*/}
  if [ -e "$n" ]; then rm -f -- "$f"; else mv -T -- "$f" "$n" && chown ianpf-ia:ianpf-ia -- "$n" && chmod 0600 -- "$n"; fi
done
# ianpf-action (root, CAP_DAC_OVERRIDE, ReadWritePaths=/var/lib/ianpf) lit et écrit ce dossier sans en changer les droits
# DHCP de la box (désactivé par défaut) : utilisateur sans droit.
# Audit interne ROO-1 : le DOSSIER est à root (root:ianpf-dhcp 0750) ; le seul fichier du compte dnsmasq est « baux »
# (dnsmasq le réécrit sur place). Root n'agit donc plus dans un dossier qu'un autre compte peut remanier
# (lien, tube nommé posés à la place de « hotes » ou « actif »).
id ianpf-dhcp >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-dhcp
install -d -o root -g ianpf-dhcp -m 0750 /var/lib/ianpf-dhcp
for f in /var/lib/ianpf-dhcp/* /var/lib/ianpf-dhcp/.[!.]*; do   # restes d'une version précédente : ni lien ni tube
  [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; } && rm -rf -- "$f"
done
[ -f /var/lib/ianpf-dhcp/baux ] || install -m 0640 -o ianpf-dhcp -g ianpf-dhcp /dev/null /var/lib/ianpf-dhcp/baux
chown ianpf-dhcp:ianpf-dhcp /var/lib/ianpf-dhcp/baux; chmod 0640 /var/lib/ianpf-dhcp/baux
for f in hotes actif hotes.tmp actif.tmp baux.tmp; do
  [ -f /var/lib/ianpf-dhcp/$f ] && chown root:ianpf-dhcp /var/lib/ianpf-dhcp/$f
done
# VPN : utilisateur du portail des utilisateurs (aucun shell, aucun groupe partagé avec ianpf-ui) ; données root 0700
id ianpf-vpnp >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-vpnp
install -d -m 700 /etc/ianpf/vpn /etc/ianpf/vpn/attente /etc/ianpf/vpn/sites /etc/ianpf/vpn/ipsec /var/lib/ianpf/vpn
[ -e /etc/ianpf/vpn/ipsec/swanctl-ianpf.conf ] || install -m 600 /dev/null /etc/ianpf/vpn/ipsec/swanctl-ianpf.conf
mkdir -p /etc/swanctl/conf.d /etc/strongswan.d
ln -sfn /etc/ianpf/vpn/ipsec/swanctl-ianpf.conf /etc/swanctl/conf.d/ianpf.conf
install -m 644 "$SRC"/etc/strongswan-charon-ianpf.conf /etc/strongswan.d/charon-ianpf.conf
# nettoyeur de boîtes mail : utilisateur dédié sans droits ; clé du coffre root 600 (remise par LoadCredential)
id ianpf-courrier >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-courrier
install -d -m 700 -o root -g root /etc/ianpf/courrier
# interrupteur de l'autodéfense par l'IA (conf.json, « suspendue ») : root seul, lecture seule pour ianpf-ia
install -d -m 700 -o root -g root /etc/ianpf/autodefense
[ -s /etc/ianpf/courrier/cle ] || ( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/ianpf/courrier/cle )
chown root:root /etc/ianpf/courrier/cle; chmod 600 /etc/ianpf/courrier/cle
[ -f /etc/ianpf/courrier-marques-local.json ] || printf '{"version": 1, "marques": []}\n' > /etc/ianpf/courrier-marques-local.json
chmod 644 /etc/ianpf/courrier-marques-local.json
# points de montage des listes lues par ianpf-courrier (/run est vidé à chaque démarrage : tmpfiles.d)
printf 'd /run/ianpf-courrier-listes 0755 root root -\n' > /etc/tmpfiles.d/ianpf-courrier.conf
install -d -m 755 /run/ianpf-courrier-listes
RE_VERSION='^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[a-z0-9]{1,16})?$'
# version installée : fichier VERSION du dépôt, sinon version de développement datée
VERSION_SRC=$(head -1 "$SRC/VERSION" 2>/dev/null | tr -d '\r\n ' || true)
[[ $VERSION_SRC =~ $RE_VERSION ]] || VERSION_SRC="0.0.0-dev$(date +%y%m%d%H%M)"

# (a) conversion d'un /opt/ianpf ordinaire : deux renommages, aucun service arrêté.
#     Entre les deux, /opt/ianpf manque quelques microsecondes ; les services en cours gardent
#     leurs fichiers ouverts et les unités redémarrées plus bas retrouvent le chemin.
if [ -d /opt/ianpf ] && [ ! -L /opt/ianpf ]; then
  V0=$(head -1 /opt/ianpf/VERSION 2>/dev/null | tr -d '\r\n ' || true)
  [[ $V0 =~ $RE_VERSION ]] || V0=0.0.0-initiale
  ln -s "/opt/ianpf-versions/$V0" "/opt/ianpf.lien.$$"
  if mv -T /opt/ianpf "/opt/ianpf-versions/$V0"; then
    mv -T "/opt/ianpf.lien.$$" /opt/ianpf || { mv -T "/opt/ianpf-versions/$V0" /opt/ianpf; echo "conversion annulée" >&2; exit 1; }
  else
    rm -f "/opt/ianpf.lien.$$"; echo "conversion de /opt/ianpf impossible" >&2; exit 1
  fi
fi
ANCIENNE=$(basename "$(readlink /opt/ianpf 2>/dev/null)" 2>/dev/null || true)

# (b) la nouvelle version est préparée À CÔTÉ, jamais dans la version en service
NOUV=$(mktemp -d /opt/ianpf-versions/.install.XXXXXX)
cp -r "$SRC"/bin "$SRC"/agent "$SRC"/ui "$SRC"/banc "$SRC"/regles "$NOUV"/; cp -r "$SRC"/etc "$NOUV"/etc-modeles
[ -f "$SRC/LICENCE" ] && cp "$SRC/LICENCE" "$NOUV"/
echo "$VERSION_SRC" > "$NOUV/VERSION"
find "$NOUV" -name __pycache__ -prune -exec rm -rf {} +
find "$NOUV" -type f -name '*.bak*' -delete    # copies de sauvegarde d'un arbre de travail : jamais installées
# fins de ligne Unix pour les seuls fichiers TEXTE (audit interne MAJ-12 : un binaire n'est jamais réécrit)
find "$NOUV" -type f -exec grep -Il . {} + 2>/dev/null | while IFS= read -r f; do sed -i 's/\r$//' "$f"; done
chmod +x "$NOUV"/bin/ianpf-* "$NOUV"/banc/*.sh; chmod 644 "$NOUV"/bin/ianpf-conf.sh "$NOUV"/banc/*.py "$NOUV"/agent/*.py
chmod 755 "$NOUV"; chown -R root:root "$NOUV"; chmod -R go-w "$NOUV"
# audit interne MAJ-12 : empreintes de ce qui a été posé, pour contrôler l'intégrité de la box après coup
( cd "$NOUV" && find . -type f ! -name EMPREINTES-INSTALLATION -print0 | sort -z | xargs -0 sha256sum ) > "$NOUV/EMPREINTES-INSTALLATION"
chmod 644 "$NOUV/EMPREINTES-INSTALLATION"
DEST=/opt/ianpf-versions/$VERSION_SRC
[ -e "$DEST" ] && mv -T "$DEST" "$DEST.ancien.$TS"      # réinstallation de la même version
mv -T "$NOUV" "$DEST"
# (c) bascule atomique du lien
ln -s "$DEST" "/opt/ianpf.lien.$$" && mv -Tf "/opt/ianpf.lien.$$" /opt/ianpf
rm -rf "$DEST.ancien.$TS"
# (d) état, plancher anti-retour et ménage (2 versions au plus) : confiés à ianpf-maj
/opt/ianpf/bin/ianpf-maj enregistrer "$VERSION_SRC" "$ANCIENNE"
cp /opt/ianpf/regles/ianpf.rules /etc/ianpf/regles/
# clé publique de signature des versions : posée une fois, jamais écrasée en silence
for k in cle-versions.pem cle-versions-secours.pem; do
  if [ ! -e "/etc/ianpf/$k" ] && [ -f "$SRC/etc/$k" ]; then
    install -m 644 -o root -g root "$SRC/etc/$k" "/etc/ianpf/$k"
  fi
done
# ABO2 (11/12/2026) : clé PUBLIQUE des licences de l'éditeur (etc/cle-licences-editeur.pem). Posée = signature des
# licences OBLIGATOIRE (agent/ianpf_abonnement.py). Copiée à chaque installation (root 644) ; des sources sans elle ne
# retirent jamais celle déjà posée (la vérification ne recule pas). Même copie par bin/ianpf-adapter à la mise à jour.
if [ -f "$SRC/etc/cle-licences-editeur.pem" ] && [ ! -L "$SRC/etc/cle-licences-editeur.pem" ]; then
  install -m 644 -o root -g root "$SRC/etc/cle-licences-editeur.pem" /etc/ianpf/cle-licences-editeur.pem
elif [ ! -e /etc/ianpf/cle-licences-editeur.pem ]; then
  echo "  !! clé publique des licences absente : vérification par signature inactive"
fi
# audit interne MAJ-7 : liste de révocation livrée par l'éditeur, FUSIONNÉE (jamais d'empreinte retirée)
if [ -f "$SRC/etc/cles-revoquees.txt" ]; then
  touch /etc/ianpf/cles-revoquees.txt
  tr -d '\r' < "$SRC/etc/cles-revoquees.txt" | sed 's/#.*//; s/[[:space:]]//g' | grep -iE '^sha256:[0-9a-fA-F]{64}$' \
    | sed -E 's/^.{7}/SHA256:/; s/^(SHA256:)(.*)$/\1\L\2/' | while IFS= read -r e; do
      grep -qixF "$e" /etc/ianpf/cles-revoquees.txt || echo "$e" >> /etc/ianpf/cles-revoquees.txt
    done
  chown root:root /etc/ianpf/cles-revoquees.txt; chmod 644 /etc/ianpf/cles-revoquees.txt
fi
if [ ! -e /etc/ianpf/cle-versions.pem ]; then
  echo "  !! clé publique des versions absente : les mises à jour signées seront refusées"
else   # MAJ-1 : empreinte de l'ancre posée, à comparer avec celle publiée par l'éditeur (site, notice papier)
  echo "  Clé des versions : SHA256:$(openssl pkey -pubin -in /etc/ianpf/cle-versions.pem -outform DER 2>/dev/null | sha256sum | cut -c1-64)"
  echo "  -> doit être IDENTIQUE à l'empreinte publiée par ElectroniSafe hors du dépôt (site, notice papier)"
fi
touch /etc/ianpf/regles/ia-validees.rules
chmod 750 /etc/ianpf
[ -e /etc/ianpf/menaces-locales.txt ] || cp "$SRC"/etc/menaces-locales.txt /etc/ianpf/
# modèles des briques : posés une fois, jamais écrasés (ce sont ensuite les réglages de l'administrateur)
[ -f /etc/ianpf/services.json ] || install -m 640 -o root "$SRC"/etc/services.json /etc/ianpf/services.json        # mode routeur, règles lisibles
[ -f /etc/ianpf/categories.json ] || install -m 640 -o root "$SRC"/etc/categories.json /etc/ianpf/categories.json  # filtrage web
[ -f /etc/ianpf/qos.json ] || install -m 600 -o root -g root /opt/ianpf/etc-modeles/qos.json /etc/ianpf/qos.json  # QoS (« actif » : false)
# résolveurs DoH connus (liste livrée avec la version : remplacée à chaque installation)
install -m 644 "$SRC"/etc/doh-ip.txt /etc/ianpf/doh-ip.txt
# blocage par pays : politique vide (rien de bloqué) posée une fois, jamais écrasée
[ -e /etc/ianpf/pays.json ] || install -m 640 -o root -g root "$SRC"/etc/pays.json /etc/ianpf/pays.json
install -d -m 755 /var/lib/ianpf/pays
if [ ! -e /etc/ianpf/ianpf.conf ]; then
  cp "$SRC"/etc/ianpf.conf /etc/ianpf/ianpf.conf
  # audit interne DUR-2 : valeurs d'exemple de la passerelle mail posées au BANC seulement (le modèle est fermé et vide)
  if [ $MODE = banc ]; then
    # le modèle livré est en production : valeurs du banc posées ICI seulement
    sed -i -e 's/^MODE=.*/MODE=banc/' -e 's/^NETNS=.*/NETNS=rp-box/' -e 's/^PONT=.*/PONT=br-rp/' /etc/ianpf/ianpf.conf
    sed -i -e 's/^MAIL_PASSERELLE=.*/MAIL_PASSERELLE=oui/' -e 's/^DOMAINE_MAIL=.*/DOMAINE_MAIL=exemple-interne.test/' \
      -e 's/^SERVEUR_MAIL=.*/SERVEUR_MAIL=10.99.0.30/' /etc/ianpf/ianpf.conf
  fi
  if [ $MODE = production ]; then
    sed -i -e 's/^MODE=.*/MODE=production/' -e 's/^NETNS=.*/NETNS=/' -e 's/^PONT=.*/PONT=br0/' \
      /etc/ianpf/ianpf.conf
    # P26-ADMIN (15/12) : choix PROPOSÉ, jamais la carte de l'administration en cours (session SSH, réseau du bureau) ;
    # Internet = carte de la route par défaut (hors administration), sinon la 1re branchée ; PC = la suivante branchée.
    # Le choix se confirme ou se change dans l'assistant de mise en service (étape « Réseau »), avant le pont.
    echo "Cartes réseau trouvées :"
    python3 -I "$SRC"/agent/ianpf_ports.py inventaire | sed 's/^/  /'
    PROP=$(python3 -I "$SRC"/agent/ianpf_ports.py proposer)
    P_WAN=$(sed -n 's/^PORT_WAN=//p' <<<"$PROP"); P_LAN=$(sed -n 's/^PORT_LAN=//p' <<<"$PROP")
    P_CAM=$(sed -n 's/^PORT_CAM=//p' <<<"$PROP"); P_SRV=$(sed -n 's/^PORT_SRV=//p' <<<"$PROP")
    for v in "$P_WAN" "$P_LAN" "$P_CAM" "$P_SRV"; do [[ -z $v || $v =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo "carte invalide : $v" >&2; exit 1; }; done
    [ -n "$P_WAN" ] && [ -n "$P_LAN" ] || { echo "Production : au moins 2 cartes Ethernet (Internet et PC) sont nécessaires." >&2; exit 1; }
    sed -i -e "s/^PORT_WAN=.*/PORT_WAN=$P_WAN/" -e "s/^PORT_LAN=.*/PORT_LAN=$P_LAN/" \
      -e "s/^PORT_CAM=.*/PORT_CAM=$P_CAM/" -e "s/^PORT_SRV=.*/PORT_SRV=$P_SRV/" /etc/ianpf/ianpf.conf
    # revue de sécurité n° 5 : carte de l'administration en cours (hors pont) notée, seule ouverte hors pont par les pare-feux
    P_ADM=""
    for c in $(python3 -I "$SRC"/agent/ianpf_ports.py admin 2>/dev/null); do
      [[ $c =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || continue
      case " $P_WAN $P_LAN $P_CAM $P_SRV " in *" $c "*) continue ;; esac
      P_ADM=$c; break
    done
    grep -q '^ADMIN_CARTE=' /etc/ianpf/ianpf.conf || echo "ADMIN_CARTE=" >> /etc/ianpf/ianpf.conf
    sed -i "s/^ADMIN_CARTE=.*/ADMIN_CARTE=$P_ADM/" /etc/ianpf/ianpf.conf
    echo "Choix proposé : Internet=$P_WAN PC=$P_LAN caméras=${P_CAM:-aucune} serveurs=${P_SRV:-aucune} administration=${P_ADM:-aucune carte à part} (à confirmer dans l'assistant)"
    echo "Production : adresse, réseau et passerelle seront relevés seuls par ianpf-activer-pont (jour du branchement)."
  fi
fi
sed -i 's/\r$//' /etc/ianpf/ianpf.conf
# P26-PORTS (13/12) : installation, réinstallation par-dessus et mise à jour : ports configurés vérifiés ; carte renommée
# ou remplacée = re-détectée (adresse matérielle, sinon première carte libre), ianpf.conf + pont corrigés, alerte ;
# adresses matérielles notées pour le prochain changement. Port Internet ou PC introuvable = installation arrêtée.
if [ $MODE = production ]; then
  rcp=0; IANPF_CONF=/etc/ianpf/ianpf.conf bash "$SRC"/bin/ianpf-ports verifier --reparer || rcp=$?
  case $rcp in
    0|3) IANPF_CONF=/etc/ianpf/ianpf.conf bash "$SRC"/bin/ianpf-ports enregistrer ;;
    *) echo "Production : port Internet ou PC introuvable (voir ci-dessus) ; brancher les cartes puis relancer." >&2; exit 1 ;;
  esac
fi
# audit interne DUR-2 : box de production posée avec l'ancien modèle (valeurs du banc) -> passerelle mail refermée
if [ $MODE = production ] && grep -Eq '^DOMAINE_MAIL="?exemple-interne\.test"?$' /etc/ianpf/ianpf.conf \
   && grep -Eq '^SERVEUR_MAIL="?10\.99\.0\.30"?$' /etc/ianpf/ianpf.conf; then
  sed -i -e 's/^MAIL_PASSERELLE=.*/MAIL_PASSERELLE=non/' -e 's/^DOMAINE_MAIL=.*/DOMAINE_MAIL=/' -e 's/^SERVEUR_MAIL=.*/SERVEUR_MAIL=/' \
    /etc/ianpf/ianpf.conf
  echo "  passerelle mail : valeurs d'exemple du banc retirées, passerelle FERMÉE (à activer dans ianpf.conf si voulue)"
fi
grep -q '^SAUVEGARDE_GARDER_JOUR_J=' /etc/ianpf/ianpf.conf || cat >> /etc/ianpf/ianpf.conf <<'EOF'

# Sauvegardes intouchables (partage SMB de la box + instantanés btrfs en lecture seule)
# Production : disque DÉDIÉ (ex. /dev/disk/by-id/ata-XXXX) ; vide = module en attente.
SAUVEGARDE_DISQUE=
# Banc : taille de l'image /var/lib/ianpf/sauvegardes.img (Go, fichier creux)
SAUVEGARDE_IMAGE_GO=8
# Conservation (RGPD : durées bornées, à reporter au registre des traitements)
SAUVEGARDE_GARDER_TOUT_H=24      # tous les instantanés (15 min) pendant N heures  [1..168]
SAUVEGARDE_GARDER_HEURE_J=7      # puis 1 par heure jusqu'à N jours                 [1..90]
SAUVEGARDE_GARDER_JOUR_J=30      # puis 1 par jour jusqu'à N jours, ensuite effacé  [1..365]
# Alerte « disque presque plein » au-delà de N % (une fois par 24 h au plus)
SAUVEGARDE_SEUIL_PLEIN=85
EOF
grep -q '^APPAT_PREFIXE=' /etc/ianpf/ianpf.conf || echo "APPAT_PREFIXE=$(python3 -c "import secrets,string;print(''.join(secrets.choice(string.ascii_lowercase) for _ in range(8)))")-" >> /etc/ianpf/ianpf.conf
grep -q '^STATS_ANONYMES=' /etc/ianpf/ianpf.conf || printf '\n# Statistiques ANONYMES (installations, actives, totaux du jour) : oui|non, voir README\nSTATS_ANONYMES=non\nSTATS_URL=\n' >> /etc/ianpf/ianpf.conf
# D-STATS-1 (décision du 09/12/2026) : compteurs anonymes = participation VOLONTAIRE. Une box qui n'a jamais fait de
# choix explicite (STATS_CHOIX vide ou absent) passe à « non » ; seul un « oui » posé par l'administrateur est gardé.
grep -q '^STATS_CHOIX=' /etc/ianpf/ianpf.conf || printf 'STATS_CHOIX=\n' >> /etc/ianpf/ianpf.conf
# Un « oui » posé AVANT ce marqueur par l'administrateur (page Réglages ou Transparence : évènement msg.config
# « STATS_ANONYMES=oui » de l'auteur administrateur, le dernier des choix STATS_ANONYMES du journal) est gardé et daté.
if ! grep -Eq '^STATS_CHOIX="?[0-9]{4}-' /etc/ianpf/ianpf.conf && grep -Eq '^STATS_ANONYMES="?oui' /etc/ianpf/ianpf.conf; then
  QUAND=$(python3 -I - <<'PY' 2>/dev/null
import json, re
dernier = None
for f in ("/var/lib/ianpf/evenements.jsonl.1", "/var/lib/ianpf/evenements.jsonl"):
    try:
        lignes = open(f, encoding="utf-8", errors="replace")
    except OSError:
        continue
    for l in lignes:
        if "STATS_ANONYMES=" not in l:
            continue
        try:
            e = json.loads(l)
        except ValueError:
            continue
        q = str((e.get("params") or {}).get("quoi", ""))
        m = re.findall(r"STATS_ANONYMES=(oui|non)", q)
        if e.get("cle") == "msg.config" and e.get("auteur") == "administrateur" and m:
            dernier = (m[-1], str(e.get("t", "")))
if dernier and dernier[0] == "oui" and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", dernier[1]):
    print(dernier[1])
PY
)
  if [ -n "$QUAND" ]; then
    sed -i "s/^STATS_CHOIX=.*/STATS_CHOIX=\"$QUAND\"/" /etc/ianpf/ianpf.conf
    echo "  compteurs anonymes : « oui » choisi par l'administrateur le $QUAND -> gardé"
  fi
fi
if ! grep -Eq '^STATS_CHOIX="?[0-9]{4}-' /etc/ianpf/ianpf.conf; then
  grep -Eq '^STATS_ANONYMES="?oui' /etc/ianpf/ianpf.conf && echo "  compteurs anonymes : aucun choix de l'administrateur enregistré -> désactivés (D-STATS-1)"
  sed -i 's/^STATS_ANONYMES=.*/STATS_ANONYMES=non/' /etc/ianpf/ianpf.conf
fi
# passage 11b : marque du choix daté (ConditionPathExists= de ianpf-stats.service), recalculée depuis la configuration
install -d -m 755 /var/lib/ianpf
if grep -Eq '^STATS_ANONYMES="?oui' /etc/ianpf/ianpf.conf && grep -Eq '^STATS_CHOIX="?[0-9]{4}-' /etc/ianpf/ianpf.conf; then
  sed -n 's/^STATS_CHOIX="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/ianpf/ianpf.conf | head -1 > /var/lib/ianpf/stats-oui
  chmod 644 /var/lib/ianpf/stats-oui
else
  rm -f /var/lib/ianpf/stats-oui
fi
grep -q '^PORTAIL_URL=' /etc/ianpf/ianpf.conf || printf '\n# Portail ElectroniSafe (facultatif) : HTTPS seulement, serveurs dans l UE.\n# Vide = aucun portail proposé ; rien ne part tant que la box n est pas reliée (page /portail).\nPORTAIL_URL=\n' >> /etc/ianpf/ianpf.conf
grep -q '^DOH_IP_BLOQUE=' /etc/ianpf/ianpf.conf || printf '
# DNS chiffré vers les grands résolveurs publics : oui | etendu (liste publique plus large) | non
DOH_IP_BLOQUE=oui
' >> /etc/ianpf/ianpf.conf
grep -q '^SWITCH_COUPURE=' /etc/ianpf/ianpf.conf || printf '
# Coupure du port du switch d une machine isolee (SNMP) : oui|non
SWITCH_COUPURE=non
SWITCH_MAX_MAC_PORT=3
' >> /etc/ianpf/ianpf.conf
grep -q '^INVENTAIRE_JOURS=' /etc/ianpf/ianpf.conf || printf '\n# Inventaire : appareil absent depuis N jours efface (RGPD)\nINVENTAIRE_JOURS=30\nMAJ_URL=\n' >> /etc/ianpf/ianpf.conf
grep -q '^POSTES_PORT=' /etc/ianpf/ianpf.conf || printf '\n# Agent IA-N des postes Windows : port HTTPS des battements (interieur seulement)\nPOSTES_PORT="8444"\n' >> /etc/ianpf/ianpf.conf
. "$SRC"/bin/ianpf-conf.sh; ianpf_charger_conf
# P30-MODE : la configuration rechargée ne change JAMAIS le mode demandé (MODE_DEMANDE est en lecture seule)
[ "$MODE" = "$MODE_DEMANDE" ] || { echo "Refusé : la configuration dit MODE=$MODE, l'installation demandée est « $MODE_DEMANDE »." >&2; exit 1; }

echo "== 3/7 Règles d'intrusion (ET Open) et listes de menaces"
# D-INSTALL-3 : échec sans blocage (règles présentes gardées, évènement « listes non à jour depuis … »)
# Passage 10 (09/12/2026) : règles dans un dossier À NOUS (/var/lib/ianpf/suricata-regles, root:ianpf-suricata 750) ;
# le paquet suricata du PPA referme /var/lib/suricata à son compte « suricata » (Suricata, sous ianpf-suricata, n'y
# lisait plus rien, sans erreur). « socle » pose d'abord le jeu de RÉFÉRENCE embarqué (ou reprend le jeu ET déjà
# téléchargé) : jamais zéro règle, même hors ligne ; « suricata » le remplace par ET Open complet s'il est validé.
/opt/ianpf/bin/ianpf-signatures socle 2>/dev/null || true
# LISTES (passage 13, 10/12/2026) : plus AUCUN téléchargement lancé directement par install.sh (ET Open, ClamAV,
# listes de menaces) : il partait de l'espace réseau du SERVEUR, hors de la box (au banc : hors de la garde). La
# première mise à jour est lancée explicitement en fin d'installation, par l'unité ianpf-listes (espace réseau de la
# box), chez un client seulement (voir « première mise à jour des listes » plus bas).
/opt/ianpf/bin/ianpf-suricata-conf
# Suricata (sans root après démarrage) relit ses règles : dossier /etc/ianpf traversable seulement,
# tout le reste de /etc/ianpf reste fermé aux autres comptes
chmod o+x /etc/ianpf; chmod 755 /etc/ianpf/regles; chmod 644 /etc/ianpf/suricata.yaml /etc/ianpf/regles/*.rules
find /etc/ianpf -mindepth 1 -maxdepth 1 ! -name regles ! -name suricata.yaml ! -name 'cle-versions*.pem' \
  ! -name menaces-locales.txt ! -name courrier-marques-local.json -exec chmod o-rwx {} +
# lues par le nettoyeur de boîtes mail (utilisateur ianpf-courrier) : aucune donnée personnelle
chmod 644 /etc/ianpf/menaces-locales.txt /etc/ianpf/courrier-marques-local.json 2>/dev/null || true
[ -s /var/lib/ianpf/rpz-menaces.zone ] || printf '$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\nc2-test.banc-ianpf.example CNAME .\n' > /var/lib/ianpf/rpz-menaces.zone
# filtrage web par catégories : le fichier inclus par Unbound doit exister (« server: » seul = aucune catégorie)
install -d -m 755 /var/lib/ianpf/categories
[ -s /var/lib/ianpf/categories/unbound-categories.conf ] || printf 'server:\n' > /var/lib/ianpf/categories/unbound-categories.conf
# audit B11 : signatures ClamAV tenues à jour en production (au banc : mise à jour manuelle, pas de trafic réel)
# FRESHCLAM (10/12/2026) : choix de l'exploitant (écran Courrier, réglage /etc/ianpf/antivirus-maj, défaut oui) ;
# « non » = clamav-freshclam arrêté et désactivé, signatures figées (alerte après 7 jours). Au banc : jamais lancé.
/opt/ianpf/bin/ianpf-antivirus-maj appliquer || echo "  !! antivirus : choix des mises à jour non appliqué" >&2
# Passage 6 (09/12/2026) : « unbound-anchor » interroge les SERVEURS RACINE en direct (indices intégrés, sans tenir
# compte de resolv.conf) depuis l'hôte : 69 paquets vers a/b/c…root-servers.net jetés par la garde. L'ancre n'est
# créée que si elle manque, HORS LIGNE (espace réseau vide : ancre intégrée, KSK 20326 et 38696) ; Unbound la tient
# ensuite à jour lui-même (auto-trust-anchor-file, RFC 5011) par ses résolveurs amont.
if [ ! -s /var/lib/unbound/root.key ]; then
  install -d -m 755 /var/lib/unbound
  unshare -n unbound-anchor -a /var/lib/unbound/root.key >/dev/null 2>&1 || true
  [ -s /var/lib/unbound/root.key ] || echo "  !! ancre DNSSEC de la racine non créée (/var/lib/unbound/root.key)" >&2
fi
chown unbound: /var/lib/unbound/root.key 2>/dev/null || true

# TIERS ZÉRO (09/12/2026) : rien n'appelle un tiers sans que le client l'ait choisi. Le système d'Ubuntu contacte par
# défaut Canonical et d'autres services sans rapport avec la protection : COUPÉS ici (réversible, fichiers sauvés en
# .bak_, liste et raisons dans docs/SOURCES-PAQUETS.md § 6). Restent, nécessaires : dépôts de sécurité (APT,
# unattended-upgrades), heure (chrony), résolveurs DNS amont, signatures (ET Open, ClamAV) et hub CrowdSec (§ 5).
tiers_zero_systeme() {
  local u
  # messages du jour (motd.ubuntu.com) et « apt news » d'Ubuntu Pro
  if [ -f /etc/default/motd-news ]; then sauve /etc/default/motd-news; sed -i 's/^ENABLED=.*/ENABLED=0/' /etc/default/motd-news; fi
  command -v pro >/dev/null 2>&1 && { pro config set apt_news=false >/dev/null 2>&1 || true; }
  # rapports de plantage (apport, whoopsie -> daisy.ubuntu.com) : jamais envoyés hors de la box
  if [ -f /etc/default/apport ]; then sauve /etc/default/apport; sed -i 's/^enabled=.*/enabled=0/' /etc/default/apport; fi
  # concours de popularité des paquets (popcon.ubuntu.com)
  if [ -f /etc/popularity-contest.conf ]; then
    sauve /etc/popularity-contest.conf; sed -i 's/^PARTICIPATE=.*/PARTICIPATE="no"/' /etc/popularity-contest.conf
  fi
  # proposition de nouvelle version d'Ubuntu (changelogs.ubuntu.com/meta-release) : la box change de version par NOS
  # mises à jour, jamais d'elle-même
  if [ -f /etc/update-manager/release-upgrades ]; then
    sauve /etc/update-manager/release-upgrades; sed -i 's/^Prompt=.*/Prompt=never/' /etc/update-manager/release-upgrades
  fi
  # minuteries : messages (motd-news), Ubuntu Pro (contracts.canonical.com, esm-cache), plantages, update-notifier
  # (paquets de données, changelogs), micrologiciels (fwupd : LVFS)
  for u in motd-news.timer ua-timer.timer esm-cache.service apport.service apport-autoreport.timer apport-autoreport.path \
           whoopsie.service whoopsie.path update-notifier-download.timer update-notifier-motd.timer fwupd-refresh.timer; do
    systemctl disable --now "$u" >/dev/null 2>&1 || true   # unité absente : sans effet
  done
  tiers_zero_apt   # passage 11b : masquées (déjà fait avant le premier apt ; sans effet si c'est déjà le cas)
  # snapd (magasin de Canonical) : arrêté s'il n'y a AUCUN snap ; sinon rien n'est touché (signalé)
  if command -v snap >/dev/null 2>&1; then
    if [ "$(snap list 2>/dev/null | grep -vc '^Name' || true)" = 0 ]; then
      for u in snapd.snap-repair.timer snapd.service snapd.socket snapd.seeded.service; do
        systemctl disable --now "$u" >/dev/null 2>&1 || true
      done
    else
      echo "  !! snapd : des snaps sont installés, magasin de Canonical laissé actif (à revoir par l'administrateur)" >&2
    fi
  fi
  return 0
}
tiers_zero_systeme
echo "  tiers : messages Ubuntu, Ubuntu Pro, rapports de plantage, popcon, update-notifier, fwupd, snapd (sans snap) coupés"

echo "== 4/7 DNS filtrant, passerelle mail"
# AppArmor d'Unbound : on AJOUTE la lecture des fichiers IA-N Pare-feu (rien n'est retiré)
# P17S (11/12/2026) : texte du profil dans etc/apparmor-unbound-ianpf (un seul modèle, aussi posé par
# bin/ianpf-adapter après une mise à jour : sans lui, une box mise à jour ne lisait pas les 16 parts de P17R)
install -m 644 /opt/ianpf/etc-modeles/apparmor-unbound-ianpf /etc/apparmor.d/local/usr.sbin.unbound
apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound 2>/dev/null || true
# audit interne ROO-2 : le suivi des catégories lit ce journal par un GROUPE (plus par CAP_DAC_READ_SEARCH) ;
# logrotate le tronque sur place (copytruncate) : propriétaire et droits restent ceux-ci
getent group ianpf-dnslog >/dev/null || groupadd --system ianpf-dnslog
touch /var/log/ianpf/unbound.log; chown unbound:ianpf-dnslog /var/log/ianpf/unbound.log; chmod 0640 /var/log/ianpf/unbound.log
# AppArmor de WireGuard : lecture des clés de la box (ajout, rien n'est retiré)
echo "  /etc/ianpf/vpn/{,**} r," > /etc/apparmor.d/local/wg
apparmor_parser -r /etc/apparmor.d/wg 2>/dev/null || true
# AppArmor de swanctl (IPsec) : /etc/swanctl/conf.d/ianpf.conf est un lien vers la configuration générée ; sans
# cette ligne, swanctl ne lit pas la cible (« DENIED … swanctl-ianpf.conf ») et charge 0 connexion
if [ -f /etc/apparmor.d/usr.sbin.swanctl ]; then
  echo "  /etc/ianpf/vpn/ipsec/swanctl-ianpf.conf r," > /etc/apparmor.d/local/usr.sbin.swanctl
  apparmor_parser -r /etc/apparmor.d/usr.sbin.swanctl 2>/dev/null || true
fi
RV=${RESEAU_VPN:-10.98.0.0/24}; [[ $RV =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/([89]|[12][0-9]|30)$ ]] || RV=10.98.0.0/24
sed -e "s#@BOX_IP@#$BOX_IP#" -e "s#@BOX_RESEAU@#$BOX_RESEAU#" -e "s#@RESEAU_VPN@#$RV#" "$SRC"/etc/unbound-ianpf.conf > /etc/ianpf/unbound.conf
[ "$MODE" = banc ] || sed -i '/# --- banc/,/# --- fin banc/d' /etc/ianpf/unbound.conf
mkdir -p /etc/rspamd/local.d
for f in "$SRC"/etc/rspamd/local.d/*; do
  case "$f" in *.bak_*) continue ;; esac   # jamais une copie de secours des sources
  sauve /etc/rspamd/local.d/$(basename "$f"); cp "$f" /etc/rspamd/local.d/
done
# audit interne DUR-6 / D15-ter (décision RGPD 09/12/2026) : Rspamd ne joint RIEN hors de la boucle locale (fuzzy UDP
# 11335, cartes maps.rspamd.com coupés en plus des modules). Il ne parle qu'à Unbound (127.0.0.1:53, listes DNS
# comprises), Redis (127.0.0.1:6379), clamd (socket Unix /run/clamav/clamd.ctl) et Postfix (127.0.0.1:11332).
mkdir -p /etc/systemd/system/rspamd.service.d
cat > /etc/systemd/system/rspamd.service.d/ianpf-reseau.conf <<'EOF'
# IA-N Pare-feu (audit DUR-6, décision RGPD 09/12/2026) : Rspamd ne joint rien hors de la boucle locale
[Service]
IPAddressDeny=any
IPAddressAllow=localhost
# D-RSPAMD-SURBL : cartes d'origine (maps.rspamd.com : listes blanches, redirecteurs, freemail, types MIME…) lues dans un
# dossier local VIDE au lieu d'être téléchargées (aucune requête DNS/HTTP vers rspamd.com)
Environment=RSPAMD_MAPS_MIRROR=file:///usr/share/ianpf/rspamd-cartes
EOF
install -d -m 755 /usr/share/ianpf/rspamd-cartes
systemctl daemon-reload 2>/dev/null || true
# D-RSPAMD-SURBL (RGPD, 09/12/2026) : listes de réputation de tiers (Spamhaus, SURBL, URIBL…) coupées par défaut
# (local.d/rbl.conf) ; le choix enregistré de l'administrateur (case de l'écran Courrier) est remis
/opt/ianpf/bin/ianpf-courrier-tiers appliquer || echo "  !! Rspamd : choix des listes de tiers non appliqué" >&2
rspamadm configtest >/dev/null 2>&1 || echo "  !! Rspamd : « rspamadm configtest » en échec (modèles local.d) : à vérifier" >&2
systemctl try-restart rspamd 2>/dev/null || true   # (arrêté à l'étape 1 : démarré à l'étape 7 seulement)
sauve /etc/postfix/main.cf
# audit M10 : valeurs d'exemple (domaine, serveur interne) seulement au banc ; en production, sans DOMAINE_MAIL ni
# SERVEUR_MAIL, la passerelle ne relaie RIEN (relay_domains vide)
if [ "$MODE" = banc ]; then DOM=${DOMAINE_MAIL:-exemple-interne.test}; DEST=${SERVEUR_MAIL:-10.99.0.30}
else DOM=${DOMAINE_MAIL:-}; DEST=${SERVEUR_MAIL:-}; fi
[[ $DOM =~ ^[A-Za-z0-9.-]{1,253}$ ]] || DOM=""; [[ $DEST =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || DEST=""
# audit interne DUR-2 : passerelle ouverte seulement si MAIL_PASSERELLE=oui ET domaine ET serveur valides (banc : toujours)
if { [ "${MAIL_PASSERELLE:-non}" = oui ] || [ "$MODE" = banc ]; } && [ -n "$DOM" ] && [ -n "$DEST" ]; then
  postconf -e "relay_domains = $DOM" "transport_maps = inline:{ $DOM=smtp:[$DEST]:25 }" "inet_interfaces = all"
else
  postconf -e "relay_domains =" "transport_maps =" "inet_interfaces = loopback-only"
fi
# M10 : destinataire inconnu refusé AVANT DATA (vérifié auprès du serveur interne : pas de rétrodiffusion), rien
# d'autre que le domaine relayé (default/relay_transport = error), VRFY coupé, HELO obligatoire
postconf -e "mydestination =" "smtpd_milters = inet:127.0.0.1:11332" \
  "non_smtpd_milters = inet:127.0.0.1:11332" "milter_default_action = tempfail" \
  "milter_protocol = 6" "smtpd_recipient_restrictions = reject_unauth_destination reject_unverified_recipient" \
  "unverified_recipient_reject_code = 550" "address_verify_negative_refresh_time = 10m" \
  "default_transport = error" "relay_transport = error" "disable_vrfy_command = yes" "smtpd_helo_required = yes" \
  "message_size_limit = 52428800" "smtp_dns_support_level = disabled"
postconf -X disable_dns_lookups 2>/dev/null || true
# --- D-COU-1 (audit courrier) : début du bloc Postfix COU-10/13/14 (extrait par banc/essai-passerelle-mail-fermee.py)
# COU-10 : aucune boîte locale (root@[IP de la box] refusé : la vérification d'adresse échoue -> 550 au RCPT)
postconf -e "local_transport = error:5.1.1 pas de boite locale" "local_recipient_maps =" "alias_maps =" \
  "alias_database =" "mailbox_size_limit = 10485760"
# COU-13 : débits par client, nombre de destinataires, erreurs, place disque minimale
postconf -e "smtpd_client_connection_rate_limit = 30" "smtpd_client_message_rate_limit = 60" \
  "smtpd_client_recipient_rate_limit = 120" "smtpd_recipient_limit = 100" "smtpd_hard_error_limit = 5" \
  "smtpd_soft_error_limit = 3" "smtpd_error_sleep_time = 5s" "queue_minfree = 2147483648" "anvil_rate_time_unit = 60s"
# COU-14 : un From du domaine relayé venu d'Internet est refusé (Postfix) ; carte lue par Rspamd (IANPF_FROM_INTERNE).
# Exceptions : serveurs d'envoi déclarés (MAIL_SERVEURS_ENVOI, adresses IPv4, vide par défaut)
DOMC=""; [ "${MAIL_PASSERELLE:-non}" = oui ] || [ "$MODE" = banc ] && DOMC=$DOM
mkdir -p /etc/postfix
{ [ -n "$DOMC" ] && printf '%s REJECT expediteur du domaine interne venu de l exterieur\n' "$DOMC"; true; } > /etc/postfix/ianpf-expediteur-interne
: > /etc/postfix/ianpf-serveurs-envoi.cidr
for ip in ${MAIL_SERVEURS_ENVOI:-}; do
  [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && printf '%s/32 OK\n' "$ip" >> /etc/postfix/ianpf-serveurs-envoi.cidr
done
postmap hash:/etc/postfix/ianpf-expediteur-interne 2>/dev/null || true
# 10/12/2026 (local_addrs) : adresses « locales » pour Rspamd = boucle locale + serveurs d'envoi déclarés, rien d'autre
# (jamais les plages privées entières : DMARC/SPF y seraient sautés). Lue par local.d/options.inc.
{ echo "127.0.0.0/8"; echo "::1/128"
  for ip in ${MAIL_SERVEURS_ENVOI:-}; do [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && echo "$ip/32"; done; true
} > /etc/rspamd/local.d/ianpf-adresses-locales.map
chmod 644 /etc/rspamd/local.d/ianpf-adresses-locales.map
postconf -e "smtpd_sender_restrictions = reject_non_fqdn_sender, reject_unknown_sender_domain, check_client_access cidr:/etc/postfix/ianpf-serveurs-envoi.cidr, check_sender_access hash:/etc/postfix/ianpf-expediteur-interne"
( umask 027; { [ -n "$DOMC" ] && printf '%s\n' "$DOMC"; true; } > /etc/ianpf/mail-domaine-interne.map )
chown root:_rspamd /etc/ianpf/mail-domaine-interne.map 2>/dev/null || true; chmod 640 /etc/ianpf/mail-domaine-interne.map
# --- fin du bloc Postfix COU-10/13/14
# audit B19 : STARTTLS proposé aux serveurs qui envoient, et vers le serveur interne (paire PROPRE à la passerelle,
# autosignée, root seul ; TLS 1.2 au moins). « may » : un expéditeur sans TLS reste accepté (RFC 3207 pour un MX public)
install -d -m 700 -o root -g root /etc/ianpf/tls-mail
if [ ! -s /etc/ianpf/tls-mail/cle.pem ] || [ ! -s /etc/ianpf/tls-mail/cert.pem ]; then
  ( umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -subj "/CN=${DOMAINE_MAIL:-ianpf.local}" -keyout /etc/ianpf/tls-mail/cle.pem -out /etc/ianpf/tls-mail/cert.pem >/dev/null 2>&1 ) || true
fi
chmod 600 /etc/ianpf/tls-mail/cle.pem 2>/dev/null || true
if [ -s /etc/ianpf/tls-mail/cle.pem ]; then
  postconf -e "smtpd_tls_cert_file = /etc/ianpf/tls-mail/cert.pem" "smtpd_tls_key_file = /etc/ianpf/tls-mail/cle.pem" \
    "smtpd_tls_security_level = may" "smtp_tls_security_level = may" \
    "smtpd_tls_protocols = >=TLSv1.2" "smtpd_tls_mandatory_protocols = >=TLSv1.2" "smtp_tls_protocols = >=TLSv1.2" \
    "smtp_tls_mandatory_protocols = >=TLSv1.2"
fi
# D-COU-1 (COU-15) : bannière sans nom de logiciel ; nom tiré du domaine relayé ; TLS vers le serveur interne au choix
# (MAIL_TLS_INTERNE=souple par défaut : rien ne casse ; chiffre = TLS obligatoire ; empreinte = certificat épinglé)
postconf -e 'smtpd_banner = $myhostname ESMTP'
[ -n "$DOM" ] && postconf -e "myhostname = mail.$DOM"
case "${MAIL_TLS_INTERNE:-souple}" in
  chiffre) postconf -e "smtp_tls_security_level = encrypt" ;;
  empreinte)
    if [[ ${MAIL_TLS_EMPREINTE:-} =~ ^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$ ]]; then
      postconf -e "smtp_tls_security_level = fingerprint" "smtp_tls_fingerprint_digest = sha256" \
        "smtp_tls_fingerprint_cert_match = $MAIL_TLS_EMPREINTE"
    else
      echo "  !! MAIL_TLS_INTERNE=empreinte sans MAIL_TLS_EMPREINTE valide (SHA-256 « aa:bb:… ») : TLS laissé en « may »" >&2
    fi ;;
esac
# audit M11 : contrôleur Rspamd SANS exemption « adresse locale » (secure_ip) : mot de passe exigé de tous (haché
# dans la configuration, en clair seulement dans /etc/ianpf/courrier, remis au nettoyeur par LoadCredential) ;
# Redis avec mot de passe (rien d'autre que Rspamd ne s'en sert)
[ -s /etc/ianpf/courrier/rspamd-controleur ] || ( umask 077; head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/ianpf/courrier/rspamd-controleur )
[ -s /etc/ianpf/courrier/redis ] || ( umask 077; head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/ianpf/courrier/redis )
chmod 600 /etc/ianpf/courrier/rspamd-controleur /etc/ianpf/courrier/redis
# audit interne DUR-6 / D15-bis (Rspamd 4.1.4+) : seule une empreinte de forme « $<id>$<sel>$<clé> » est écrite ; sinon
# l'ancien fichier reste et l'installation le signale (jamais de contrôleur ouvert ni fermé par une ligne invalide)
# revue de sécurité n° 26 (16/12) : le mot de passe n'est plus passé en argument (« -p », visible dans /proc/*/cmdline par
# tout compte local) : rspamadm le lit sur un pseudo-terminal (il refuse l'entrée standard ordinaire)
rspamd_empreinte() {
  python3 -I - /etc/ianpf/courrier/rspamd-controleur <<'PYPW'
import os, pty, sys, time
pw = open(sys.argv[1], "rb").read().strip()
pid, fd = pty.fork()
if pid == 0:
    try:
        os.execvp("rspamadm", ["rspamadm", "pw", "-q"])
    finally:
        os._exit(127)
out, envoye, fin = b"", False, time.time() + 30
while time.time() < fin:
    try:
        d = os.read(fd, 4096)
    except OSError:
        break
    if not d:
        break
    out += d
    if not envoye and b":" in out:
        os.write(fd, pw + b"\n"); envoye = True
os.waitpid(pid, 0)
sys.stdout.write(out.decode("utf-8", "replace").replace("\r", ""))
PYPW
}
HCTRL=$( rspamd_empreinte 2>/dev/null \
  | tr -d '\r' | grep -E '^\$[0-9]+\$[A-Za-z0-9+/=._-]{8,}\$[A-Za-z0-9+/=._-]{16,}$' | tail -1)
mkdir -p /etc/rspamd/override.d
if [ -n "$HCTRL" ]; then
  sauve /etc/rspamd/override.d/worker-controller.inc
  ( umask 027; printf '# IA-N Pare-feu (audit M11) : mot de passe exigé de TOUS, aucune adresse exemptée\npassword = "%s";\nenable_password = "%s";\nsecure_ip = "198.18.255.254";\n' "$HCTRL" "$HCTRL" > /etc/rspamd/override.d/worker-controller.inc )
  chgrp _rspamd /etc/rspamd/override.d/worker-controller.inc 2>/dev/null || true
  rspamadm configtest >/dev/null 2>&1 || echo "  !! Rspamd : « rspamadm configtest » en échec après worker-controller.inc : Rspamd non redémarré par ce contrôle, à vérifier" >&2
else
  echo "  !! Rspamd : empreinte du mot de passe du contrôleur mal formée ou absente : worker-controller.inc NON réécrit" >&2
fi
if [ -f /etc/redis/redis.conf ]; then
  sauve /etc/redis/redis.conf
  sed -i -e '/^# IA-N Pare-feu (M11)/d' -e '/^requirepass /d' /etc/redis/redis.conf
  printf '# IA-N Pare-feu (M11)\nrequirepass %s\n' "$(cat /etc/ianpf/courrier/redis)" >> /etc/redis/redis.conf
  printf 'password = "%s";\n' "$(cat /etc/ianpf/courrier/redis)" >> /etc/rspamd/local.d/redis.conf
  chown root:_rspamd /etc/rspamd/local.d/redis.conf 2>/dev/null || true; chmod 640 /etc/rspamd/local.d/redis.conf
fi
usermod -aG clamav _rspamd 2>/dev/null || true
# l'antivirus doit pouvoir lire les plus grosses pièces jointes acceptées (sinon elles passeraient sans analyse).
# D-COU-1 : COU-8 limites + alertes (une pièce trop grosse ou chiffrée n'est plus « saine ») ; COU-11 socket 660 groupe clamav
sauve /etc/clamav/clamd.conf
if [ -f /etc/clamav/clamd.conf ]; then
  for kv in "StreamMaxLength 52M" "MaxFileSize 52M" "MaxScanSize 200M" "AlertExceedsMax yes" "AlertEncrypted yes" \
            "AlertEncryptedArchive yes" "AlertEncryptedDoc yes" "LocalSocketMode 660" "LocalSocketGroup clamav"; do
    sed -i -e "/^${kv%% *}[[:space:]]/d" /etc/clamav/clamd.conf && echo "$kv" >> /etc/clamav/clamd.conf
  done
fi
# P14B-COURRIER (10/12/2026) : la socket de clamd appartient à clamav-daemon.socket (activation par socket, réglée par le
# générateur de clamav à partir de clamd.conf) : LocalSocketMode 660 ne s'applique qu'à sa RE-CRÉATION. Un simple
# redémarrage de clamd la laissait en 666 jusqu'au prochain démarrage du PC (vu au banc : 666 du 07/12 au 10/12 04:55,
# puis 660 sans prévenir). Socket présente et pas en 660 : relue et recréée tout de suite (clamd recharge ses
# signatures, ~20 s). Le nettoyeur de courrier y accède par son groupe (SupplementaryGroups=clamav).
if [ -S /run/clamav/clamd.ctl ] && [ "$(stat -c %a /run/clamav/clamd.ctl 2>/dev/null)" != 660 ]    && systemctl -q is-active clamav-daemon.socket 2>/dev/null; then
  systemctl daemon-reload
  systemctl stop clamav-daemon.service clamav-daemon.socket 2>/dev/null || true
  systemctl start clamav-daemon.socket clamav-daemon.service 2>/dev/null || echo "clamd : socket non recréée (sera en 660 au prochain démarrage)" >&2
fi
# D-COU-1 (COU-23) : journaux Rspamd lisibles par _rspamd et adm seulement
if [ -f /etc/logrotate.d/rspamd ]; then
  sauve_hors /etc/logrotate.d/rspamd
  if grep -qE '^[[:space:]]*create[[:space:]]' /etc/logrotate.d/rspamd; then
    sed -i -E 's/^([[:space:]]*)create[[:space:]].*/\1create 0640 _rspamd adm/' /etc/logrotate.d/rspamd
  else
    sed -i -E '0,/\{/s//{\n    create 0640 _rspamd adm/' /etc/logrotate.d/rspamd
  fi
fi
chmod -R o-rwx /var/log/rspamd 2>/dev/null || true
# D-COU-1 (COU-12) : antivirus attendu par le nettoyeur s'il est installé (injoignable = « non analysé », jamais « sain »)
AV_COURRIER=non; [ -x /usr/sbin/clamd ] && AV_COURRIER=oui

cp "$SRC"/etc/logrotate-ianpf /etc/logrotate.d/ianpf
# audit interne RES-1/RES-2 (demande D8) : plafonds du journal système (1 Go, 30 jours) ; logrotate toutes les heures
# (une inondation ne remplit plus le disque en une journée) ; rsyslog aligné sur 30 jours
mkdir -p /etc/systemd/journald.conf.d /etc/systemd/system/logrotate.timer.d
install -m 0644 "$SRC"/etc/journald-ianpf.conf /etc/systemd/journald.conf.d/ianpf.conf
systemctl restart systemd-journald 2>/dev/null || true
printf '[Timer]\nOnCalendar=\nOnCalendar=hourly\n' > /etc/systemd/system/logrotate.timer.d/ianpf.conf
if [ -f /etc/logrotate.d/rsyslog ]; then
  sauve_hors /etc/logrotate.d/rsyslog
  sed -i -E -e 's/^([[:space:]]*)(weekly|monthly|daily)[[:space:]]*$/\1daily/' \
            -e 's/^([[:space:]]*)rotate[[:space:]]+[0-9]+[[:space:]]*$/\1rotate 30/' \
            -e '/^[[:space:]]*(maxage|maxsize)[[:space:]]/d' /etc/logrotate.d/rsyslog
  sed -i -E 's/^([[:space:]]*)rotate 30$/\1rotate 30\n\1maxage 30\n\1maxsize 200M/' /etc/logrotate.d/rsyslog
fi

# audit interne RES-13 (demande D8) : table des connexions dimensionnée selon la mémoire (32 entrées par Mio, entre
# 65 536 et 1 048 576 ; une entrée ≈ 320 octets, soit ~1 % de la RAM) ; la garde alerte à 80 % d'occupation
RAM_MIO=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 4096)
CT_MAX=$(( RAM_MIO * 32 )); [ "$CT_MAX" -lt 65536 ] && CT_MAX=65536; [ "$CT_MAX" -gt 1048576 ] && CT_MAX=1048576
printf '# IA-N Pare-feu (audit interne RES-13) : selon la mémoire (%s Mio)\nnet.netfilter.nf_conntrack_max = %s\n' "$RAM_MIO" "$CT_MAX" \
  > /etc/sysctl.d/90-ianpf-conntrack.conf
modprobe nf_conntrack 2>/dev/null || true
sysctl -q -p /etc/sysctl.d/90-ianpf-conntrack.conf >/dev/null 2>&1 || true

echo "== 5/7 Services"
UNITS=/etc/systemd/system
NSOPT=""; DEP=""
if [ -n "${NETNS:-}" ]; then
  NSOPT="NetworkNamespacePath=/run/netns/$NETNS"
  DEP=$'Requires=ianpf-banc.service\nAfter=ianpf-banc.service\nPartOf=ianpf-banc.service'
  cat > $UNITS/ianpf-banc.service <<EOF
[Unit]
Description=IA-N Pare-feu - banc d'essai isole (reseaux virtuels)
Before=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/sbin/sysctl -qw net.netfilter.nf_log_all_netns=1
ExecStart=/opt/ianpf/banc/ianpf-banc.sh up
ExecStop=/opt/ianpf/banc/ianpf-banc.sh down
[Install]
WantedBy=multi-user.target
EOF
  cat > $UNITS/ianpf-banc-machines.service <<EOF
[Unit]
Description=IA-N Pare-feu - machines simulees du banc (partage SMB, serveur web, messagerie)
Requires=ianpf-banc.service
After=ianpf-banc.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/ianpf/banc/machines.sh start
ExecStop=/opt/ianpf/banc/machines.sh stop
[Install]
WantedBy=multi-user.target
EOF
fi
# audit filtrage M3 : jeu minimal FERMÉ avant le réseau (production ; au banc, l'espace rp-box n'existe pas encore à
# ce stade et le banc n'est jamais redémarré) ; retiré par ianpf-pare-feu à la fin d'un chargement réussi
if [ -z "${NETNS:-}" ]; then
cat > $UNITS/ianpf-pare-feu-precoce.service <<EOF
[Unit]
Description=IA-N Pare-feu - regles minimales fermees du demarrage (avant le reseau)
DefaultDependencies=no
Before=network-pre.target ianpf-pare-feu.service
Wants=network-pre.target
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/ianpf/bin/ianpf-pare-feu-precoce
[Install]
WantedBy=sysinit.target
EOF
systemctl enable ianpf-pare-feu-precoce >/dev/null 2>&1 || true
fi
cat > $UNITS/ianpf-pare-feu.service <<EOF
[Unit]
Description=IA-N Pare-feu - pare-feu (nftables)
After=ianpf-pare-feu-precoce.service
$DEP
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/ianpf/bin/ianpf-pare-feu
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
# mode routeur (reseau.json « routeur ») : double accès Internet, routage limité aux zones, filet de sécurité
# des essais non confirmés. Mode pont (défaut, fichier absent) : le démon ne fait que relire le fichier (10 s).
cat > $UNITS/ianpf-wan.service <<EOF
[Unit]
Description=IA-N Pare-feu - acces Internet du mode routeur (bascule, routage, retour d'un essai non confirme)
After=ianpf-pare-feu.service
$DEP
[Service]
ExecStart=/opt/ianpf/bin/ianpf-reseau surveiller
# la QoS suit les interfaces du mode routeur (relancé par ianpf-reseau après chaque configuration appliquée)
ExecStartPost=-/bin/systemctl --no-block try-reload-or-restart ianpf-qos.service
Restart=always
RestartSec=5
Nice=5
MemoryMax=96M
TasksMax=32
[Install]
WantedBy=multi-user.target
EOF
# accès PPPoE (activé seulement par ianpf-reseau, une instance par accès « pppoe ») ; le mot de passe
# reste dans /etc/ianpf/secrets (root 600), passé à pppd par un tube
cat > $UNITS/ianpf-pppoe@.service <<EOF
[Unit]
Description=IA-N Pare-feu - acces Internet PPPoE %i
After=network.target ianpf-pare-feu.service
[Service]
Type=simple
ExecStart=/opt/ianpf/bin/ianpf-reseau pppoe %i
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
# priorité de bande passante (CAKE) : l'unité démarre toujours, ne pose rien tant que qos.json dit « actif » : false
cat > $UNITS/ianpf-qos.service <<EOF
[Unit]
Description=IA-N Pare-feu - priorite de bande passante (CAKE, table nft inet ianpf_qos)
After=ianpf-pare-feu.service
$DEP
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/ianpf/bin/ianpf-qos appliquer
ExecReload=/opt/ianpf/bin/ianpf-qos appliquer
ExecStop=/opt/ianpf/bin/ianpf-qos retirer
TimeoutStartSec=180
[Install]
WantedBy=multi-user.target
EOF
# règles lisibles : rechargement quotidien (changement d'heure : plages horaires converties en UTC) ;
# au démarrage, c'est ianpf-pare-feu qui les recharge en fin de chargement
cat > $UNITS/ianpf-regles.service <<EOF
[Unit]
Description=IA-N Pare-feu - regles lisibles : rechargement (changement d'heure)
After=ianpf-pare-feu.service
[Service]
Type=oneshot
ExecStart=/opt/ianpf/bin/ianpf-regles recharger
# ZONE-CIBLES-RÉSEAU point 3 : nft par netlink (pas une socket IP) dans l'espace du serveur ou de la box ; aucune
# adresse IP à joindre (PrivateNetwork impossible : nft doit voir les tables réelles)
IPAddressDeny=any
EOF
cat > $UNITS/ianpf-regles.timer <<EOF
[Unit]
Description=IA-N Pare-feu - regles lisibles : rechargement chaque jour a 03:05
[Timer]
OnCalendar=*-*-* 03:05
AccuracySec=1min
[Install]
WantedBy=timers.target
EOF
cat > $UNITS/ianpf-suricata.service <<EOF
[Unit]
Description=IA-N Pare-feu - detection et prevention d'intrusion (Suricata, files NFQUEUE selon le materiel)
After=ianpf-pare-feu.service
$DEP
[Service]
$NSOPT
RuntimeDirectory=ianpf-suricata
# configuration régénérée à chaque démarrage (« + » : hors bac à sable, écrit /etc/ianpf/suricata.yaml) :
# HOME_NET = BOX_RESEAU + réseaux des zones du mode routeur ; en échec, la configuration précédente sert
ExecStartPre=-+/opt/ianpf/bin/ianpf-suricata-conf
# passage 10 : jamais zéro règle (dossier des règles absent ou vidé -> jeu de référence embarqué, sans réseau)
ExecStartPre=-+/opt/ianpf/bin/ianpf-signatures socle
# une file NFQUEUE par cœur (mode « workers ») : même nombre que la règle nft (source unique ianpf-suricata-files) ;
# file pleine = paquet laissé passer sans inspection par défaut (nfq.fail-open: yes, GEL-SURICATA 10/12/2026), retardé
# ou jeté en inspection stricte (/etc/ianpf/inspection-strict = oui, fail-open: no) ; voir bin/ianpf-suricata-conf
ExecStart=/bin/sh -c 'exec /usr/bin/suricata -c /etc/ianpf/suricata.yaml \$\$(/opt/ianpf/bin/ianpf-suricata-files --q) --user ianpf-suricata --group ianpf-suricata --pidfile /run/ianpf-suricata/suricata.pid --set default-log-dir=/var/log/ianpf/suricata'
# « + » : le signal part avec tous les droits ; sans lui, root privé de CAP_KILL par CapabilityBoundingSet ne peut
# pas signaler Suricata (passé sous ianpf-suricata) : « Operation not permitted », et les règles mises à jour la nuit
# n étaient jamais rechargées (constaté le 08/12)
ExecReload=+/bin/kill -USR2 \$MAINPID
# audit interne (demande D8) : l'inspection est tuée en dernier par le noyau en cas de mémoire pleine
OOMScoreAdjust=-500
Restart=always
RestartSec=5
# arrêté pendant le chargement des règles (~45 s), Suricata ignore SIGTERM : on borne l'attente
# (la file NFQUEUE est en mode « bypass » : le trafic passe, sans inspection, quelques secondes)
TimeoutStopSec=15
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_IPC_LOCK CAP_SETPCAP CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_OVERRIDE CAP_SYS_NICE
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/log/ianpf/suricata /var/lib/suricata /run/ianpf-suricata
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
[Install]
WantedBy=multi-user.target
EOF
# P29-DNS-LOCAL (15/12) : Ubuntu garde le petit DNS local de systemd-resolved sur 127.0.0.53:53 et 127.0.0.54:53 ; Unbound
# (0.0.0.0:53) ne pouvait pas s'y lier : « Address already in use », filtrage DNS JAMAIS démarré chez un client Ubuntu
# (vu le 15/12 sur le serveur-1). En production : cet écouteur local est coupé (fichier à part, rien d'autre de
# resolved ne change) et la box elle-même interroge directement les DNS reçus par DHCP ou réglés
# (/run/systemd/resolve/resolv.conf, tenu à jour par resolved) : apt, listes, portail ne dépendent PAS d'Unbound.
# Désinstallation : fichier retiré, /etc/resolv.conf remis tel qu'il était (lien ou fichier), resolved relancé.
if [ $MODE = production ] && systemctl -q is-active systemd-resolved 2>/dev/null; then
  mkdir -p /etc/systemd/resolved.conf.d "$ORIGINE"; chmod 700 "$ORIGINE"
  if [ ! -e "$ORIGINE/resolv.conf.lien" ] && [ ! -e "$ORIGINE/resolv.conf.fichier" ]; then
    if [ -L /etc/resolv.conf ]; then readlink /etc/resolv.conf > "$ORIGINE/resolv.conf.lien"
    elif [ -e /etc/resolv.conf ]; then cp -a /etc/resolv.conf "$ORIGINE/resolv.conf.fichier"; fi
  fi
  printf '# IA-N Pare-feu (P29-DNS-LOCAL) : Unbound sert le DNS sur le port 53 ; retiré par ianpf-desinstaller\n[Resolve]\nDNSStubListener=no\n' \
    > /etc/systemd/resolved.conf.d/90-ianpf.conf
  systemctl restart systemd-resolved
  ln -sfn ../run/systemd/resolve/resolv.conf /etc/resolv.conf
  echo "  DNS local d'Ubuntu (127.0.0.53) coupé pour Unbound ; la box interroge directement ses DNS (resolv.conf de resolved)"
fi
UNBOUND_TYPE=Type=simple   # P8 : « notify » seulement si l'Unbound installé sait le dire (sinon : jamais « démarré »)
ldd /usr/sbin/unbound 2>/dev/null | grep -q 'libsystemd\.so' && UNBOUND_TYPE=Type=notify
cat > $UNITS/ianpf-unbound.service <<EOF
[Unit]
Description=IA-N Pare-feu - DNS filtrant (Unbound + RPZ)
# section [Unit] : placée sous [Service], systemd l'ignorait (« Unknown key ») et le DNS pouvait rester arrêté
StartLimitIntervalSec=0
$DEP
[Service]
$NSOPT
# ianpf-unbound-conf ne pose qu'une configuration validée par unbound-checkconf (une 3e vérification ici coûtait
# ~10 s de plus à chaque démarrage : retour arrière d'une mise à jour > 90 s, essai P8)
ExecStartPre=/opt/ianpf/bin/ianpf-unbound-conf
ExecStart=/usr/sbin/unbound -d -c /etc/ianpf/unbound.conf
# P8 (passage 10) : Unbound met ~10 s à charger la zone des menaces APRÈS son lancement ; en « simple », systemd le
# disait démarré tout de suite, l'interception DNS se posait et les services suivants partaient sur un DNS muet.
# « notify » (Unbound d'Ubuntu, lié à libsystemd) : démarré = répond. Budget large pour le petit matériel.
$UNBOUND_TYPE
TimeoutStartSec=300
# audit interne (demande D8) : le DNS filtrant est tué en dernier par le noyau en cas de mémoire pleine
OOMScoreAdjust=-500
ExecStartPost=/opt/ianpf/bin/ianpf-dns-interception on
# filtrage web : plages horaires recalées dès le démarrage (sans échec possible du service)
ExecStartPost=-/usr/bin/python3 -I /opt/ianpf/agent/ianpf_categories.py horaires --attendre
ExecStopPost=/opt/ianpf/bin/ianpf-dns-interception off
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
# audit M2 (08/12) : les services root qui ne pilotent rien (agent, surveillant des postes, catégories, connecteur
# portail, statistiques) ne voient ni les sockets root (service d'actions, relais de l'assistance, effets de l'IA,
# portail VPN, nettoyeur mail), ni le compte administrateur, ni le verrou d'authentification, ni les comptes VPN.
# En plus, ianpf-action et le relais refusent tout appelant root rangé dans une unité ianpf-* (cgroup).
SANS_ADMIN='InaccessiblePaths=-/run/ianpf -/run/ianpf-assistance -/run/ianpf-ia -/run/ianpf-vpn -/run/ianpf-courrier
InaccessiblePaths=-/etc/ianpf/admin.json -/etc/ianpf/code-installation -/etc/issue.d/ianpf.issue -/etc/ianpf/vpn -/etc/ianpf/secrets -/var/lib/ianpf/auth-verrou.json
InaccessiblePaths=-/etc/crowdsec'
# audit interne ROO-2/ROO-3 : un uid 0, même sans capacité, reste obéi par systemd. Les services root qui n'ont pas à
# piloter d'unité ne voient donc NI la socket privée de systemd NI le bus système (D-Bus) NI l'interface varlink
# du gestionnaire ; leur /run est en lecture seule (ProtectSystem=strict), donc aucune unité passagère à déposer.
SANS_SYSTEMD='InaccessiblePaths=-/run/systemd/private -/run/systemd/io.systemd.Manager -/run/dbus/system_bus_socket -/var/run/dbus/system_bus_socket'
# Espace de noms : « ip netns exec » (banc seulement, NETNS) exige CAP_SYS_ADMIN, mount et unshare ; en production
# aucun service ci-dessous n'en a besoin.
if [ -n "${NETNS:-}" ]; then
  CAP_NS="CAP_SYS_ADMIN"
  CONFINE_NS="RestrictNamespaces=mnt net"
else
  CAP_NS=""
  CONFINE_NS='RestrictNamespaces=yes
SystemCallFilter=~@mount'
fi
# Services root « réseau » (agent, surveillant des postes) : liste POSITIVE de capacités (plus de CAP_SYS_PTRACE,
# CAP_SYS_MODULE, CAP_SYS_CHROOT… ; CAP_SYS_ADMIN seulement au banc), cgroupfs en lecture seule (impossible de se
# ranger dans un autre cgroup avant d'appeler action.sock), ni ptrace ni open_by_handle_at (contournement des masques).
CONFINE_ROOT="CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN CAP_KILL CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE $CAP_NS
ProtectControlGroups=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
PrivateDevices=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=no
SystemCallArchitectures=native
SystemCallFilter=~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap open_by_handle_at
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
$CONFINE_NS
$SANS_SYSTEMD"
cat > $UNITS/ianpf-agent.service <<EOF
[Unit]
Description=IA-N Pare-feu - agent anti-rancon
After=ianpf-pare-feu.service ianpf-suricata.service
# audit interne (demande D8) : jamais abandonné par systemd après des plantages répétés
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/bin/python3 /opt/ianpf/agent/ianpf_agent.py
Restart=always
RestartSec=5
# audit interne (demande D8) : mémoire et tâches bornées ; tué en DERNIER par le noyau en cas de mémoire pleine
MemoryMax=256M
TasksMax=64
# W-M2 (vérification de 732d921, 17/12) : descripteurs bornés haut (filet contre une fuite : plus jamais 1024)
LimitNOFILE=4096
OOMScoreAdjust=-500
UMask=0077
$SANS_ADMIN
InaccessiblePaths=-/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/tls -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn
# audit interne ROO-3 : système en lecture seule sauf ses dossiers (avant : ProtectSystem=no, /run et /etc écrivables)
ProtectSystem=strict
ReadWritePaths=/etc/ianpf /var/lib/ianpf
ReadWritePaths=-/var/spool/postfix
# DUR-5 (demande résilience) : le lecteur NFLOG de l'agent écrit /var/log/ianpf/pare-feu.log
ReadWritePaths=-/var/log/ianpf
# D-SYS-SW-2 : le crochet de coupure du switch (lancé par l'agent) écrit son snmp.conf 600 temporaire ici
RuntimeDirectory=ianpf-switch
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ProtectHome=yes
PrivateTmp=yes
# NoNewPrivileges reste à « non » : les alertes par courriel passent par sendmail -> postdrop (setgid)
$CONFINE_ROOT
[Install]
WantedBy=multi-user.target
EOF
# interface et assistant IA : bac à sable systemd (système en lecture seule sauf leurs dossiers)
DURCI='NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc/ianpf /var/lib/ianpf /run
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
UMask=0077'
# Interface d'administration : SÉPARATION DES PRIVILÈGES.
#  - ianpf-ui     : utilisateur système dédié (sans shell, sans dossier personnel), aucun droit root,
#                   aucune capacité, aucun accès en écriture à systemd ; seuls dossiers en écriture :
#                   le dépôt des mises à jour. Lit ianpf.conf et sa clé TLS par le groupe ianpf-ui.
#  - ianpf-action : petit service root, socket /run/ianpf/action.sock (root:ianpf-ui 0660, appelant
#                   vérifié par SO_PEERCRED), LISTE FERMÉE d'actions aux paramètres revalidés
#                   (agent/ianpf_action.py). admin.json, ia.json, portail.json, le code d'installation
#                   et les clés de signature des versions ne sont jamais lisibles par ianpf-ui.
id ianpf-ui >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-ui
# Agent IA-N pour postes Windows : récepteur sans droits root (port POSTES_PORT, 8444), surveillant root
id ianpf-postes >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-postes
# pages HTTP (blocage du filtrage web, port 80 ; information des machines isolées) : utilisateur sans droits,
# seule capacité CAP_NET_BIND_SERVICE (durcissement 07/12 : plus de serveur HTTP en root)
id ianpf-blocage >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-blocage
install -d -m 750 -o root -g ianpf-postes /etc/ianpf/postes
install -d -m 750 -o ianpf-postes -g ianpf-postes /var/lib/ianpf/postes
# assistance ElectroniSafe (docs/ASSISTANCE.md) : utilisateur SANS droits de la partie réseau (aucun shell,
# aucun groupe partagé avec ianpf-ui) ; AUCUN compte, clé ou certificat d'ElectroniSafe n'est posé ici.
# Seul le certificat PUBLIC de l'autorité du serveur d'assistance est copié s'il est livré avec la version.
id ianpf-assistance >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-assistance
install -d -m 755 -o root -g root /etc/ianpf/assistance
install -d -m 750 -o root -g ianpf-assistance /var/lib/ianpf/assistance /var/lib/ianpf/assistance/client
[ -f "$SRC"/etc/assistance-ac-serveur.crt ] && install -m 644 -o root -g root "$SRC"/etc/assistance-ac-serveur.crt /etc/ianpf/assistance/ac-serveur.crt
chmod o+x /var/lib/ianpf   # traversée seulement : le récepteur lit /var/lib/ianpf/postes-surveillant.json (0644)
cat > $UNITS/ianpf-action.service <<EOF
[Unit]
Description=IA-N Pare-feu - actions privilegiees de l'interface (liste fermee, /run/ianpf/action.sock)
After=ianpf-pare-feu.service
Before=ianpf-ui.service
[Service]
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_action.py
Restart=always
RestartSec=2
MemoryMax=256M
TasksMax=96
LimitNOFILE=4096
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc/ianpf /var/lib/ianpf /run
ReadWritePaths=-/srv/ianpf-sauvegardes
# N4 : résumé de la sauvegarde ouverte (lu pour l'interface) et purge de la proposition expirée
ReadWritePaths=-/var/lib/ianpf-restauration
# réservations DHCP et marqueur « actif » du DHCP de la box (page Adresses IP)
ReadWritePaths=-/var/lib/ianpf-dhcp
# audit interne DUR-1 : remise en 0600 des identifiants CrowdSec (reparer_droits, chaque minute)
ReadWritePaths=-/etc/crowdsec
# Débannir (09/12/2026) : « cscli allowlists add » écrit dans la base de CrowdSec (liste blanche temporaire
# ianpf-debannies : le videur ne repose pas une adresse débannie par l'administrateur)
ReadWritePaths=-/var/lib/crowdsec
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
CapabilityBoundingSet=~CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_BOOT CAP_SYS_TIME CAP_SYS_PTRACE CAP_MAC_ADMIN CAP_MAC_OVERRIDE CAP_SYSLOG CAP_WAKE_ALARM CAP_BLOCK_SUSPEND CAP_AUDIT_CONTROL CAP_AUDIT_READ CAP_BPF CAP_PERFMON CAP_SYS_PACCT CAP_SYS_TTY_CONFIG CAP_LEASE
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-ui.service <<EOF
[Unit]
Description=IA-N Pare-feu - interface d'administration (HTTPS, utilisateur ianpf-ui sans droits root)
After=network.target ianpf-pare-feu.service ianpf-sauvegardes-montage.service ianpf-action.service
Wants=ianpf-action.service
[Service]
User=ianpf-ui
# audit interne DUR-1 : identifiants de l'API CrowdSec hors de portée
InaccessiblePaths=-/etc/crowdsec
Group=ianpf-ui
# droits des fichiers de l'interface remis par root avant chaque démarrage (« + » : hors bac à sable)
ExecStartPre=+/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_action.py --droits
ExecStart=/usr/bin/python3 -B /opt/ianpf/ui/ianpf_ui.py
Restart=always
RestartSec=2
MemoryMax=256M
TasksMax=64
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
# seuls dossiers en écriture : dépôt des mises à jour (propriété de ianpf-ui)
ReadWritePaths=-/var/lib/ianpf/maj/depot -/var/lib/ianpf/maj/recu
# jamais visibles depuis l'interface, en plus des droits Unix : clés de signature des versions (0644),
# secrets du VPN et du connecteur portail, sauvegardes
InaccessiblePaths=-/etc/ianpf/cle-versions.pem -/etc/ianpf/cle-versions-secours.pem -/etc/ianpf/vpn -/var/lib/ianpf/portail -/var/lib/ianpf-restauration -/var/lib/ianpf/smb-sauvegardes -/var/lib/ianpf/sauvegardes.img -/srv/ianpf-sauvegardes
# mots de passe PPPoE (mode routeur), clés et état des postes Windows : l'interface passe par ianpf-action
InaccessiblePaths=-/etc/ianpf/secrets -/etc/ianpf/postes -/var/lib/ianpf/postes
# brique Système (secrets DNS dynamique / SNMP, compte ACME, réglages) ; journal des connexions VPN ; nettoyeur mail
InaccessiblePaths=-/etc/ianpf/acme -/etc/ianpf/snmp -/etc/ianpf/systeme.json -/var/lib/ianpf/vpn -/etc/ianpf/courrier
# paires TLS du récepteur des postes et du portail VPN (une paire par service, bin/ianpf-certificats)
InaccessiblePaths=-/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-ecran.path <<EOF
[Unit]
Description=IA-N Pare-feu - retire le code de l'ecran apres la mise en service
[Path]
PathExists=/etc/ianpf/admin.json
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-ecran.service <<EOF
[Unit]
Description=IA-N Pare-feu - retire le code de mise en service de l'ecran
[Service]
Type=oneshot
RemainAfterExit=yes
# revue des unités .path (18/12) : admin.json reste en place, seul « RemainAfterExit » empêche un nouveau lancement ;
# un échec de sed (fichier absent) relançait l'unité en boucle jusqu'à « unit-start-limit-hit » : échec toléré
ExecStart=-/bin/sed -i '/Code de mise en service/d' /etc/issue.d/ianpf.issue
# ZONE-CIBLES-RÉSEAU point 3 : un fichier local seulement, aucun réseau
PrivateNetwork=yes
EOF
# assistant IA (audit M3, 08/12) : root SANS AUCUNE CAPACITÉ. Il ne garde de root que la propriété de ses fichiers
# (/var/lib/ianpf, réglages root 0600 lus en propriétaire) ; il ne peut ni toucher nftables / Unbound / systemd, ni
# entrer dans un autre espace de noms (nsenter : CAP_SYS_ADMIN absent + RestrictNamespaces), ni lire un disque brut
# (PrivateDevices), ni joindre une socket root (/run remplacé par un dossier vide : seuls la socket des effets
# /run/ianpf-ia et le résolveur DNS restent visibles, en lecture). Ses effets réseau (isoler, bloquer une adresse ou un
# domaine) et ses notifications sont DEMANDÉS à ianpf-action (socket /run/ianpf-ia/effets.sock, liste fermée,
# garde-fous de ianpf_commun réappliqués là-bas, appelant vérifié par uid ET unité). /etc/ianpf : lecture seule.
# Audit interne IA-3 : uid 0, même sans capacité, pouvait écrire tout l'état root du pare-feu. Le service tourne
# désormais sous le compte SANS ROOT ianpf-ia : il n'écrit que /var/lib/ianpf/ia ; il LIT la configuration, le
# journal et l'état des garde-fous par la même socket (opérations « lire », « verifier », « noter »), jamais
# directement ; /etc/ianpf et le reste de /var/lib/ianpf lui sont fermés par les droits Unix.
cat > $UNITS/ianpf-ia.service <<EOF
[Unit]
Description=IA-N Pare-feu - assistant IA au choix (desactive tant qu'aucune IA n'est choisie)
After=ianpf-agent.service ianpf-action.service
Wants=ianpf-action.service
ConditionPathExists=/etc/ianpf/ia.json
[Service]
ExecStart=/usr/bin/python3 /opt/ianpf/agent/ianpf_ia.py
User=ianpf-ia
# audit interne DUR-1 : identifiants de l'API CrowdSec hors de portée
InaccessiblePaths=-/etc/crowdsec
Group=ianpf-ia
SupplementaryGroups=
Environment=IANPF_IA_EFFETS=/run/ianpf-ia/effets.sock
Environment=IANPF_IA_DOSSIER=/var/lib/ianpf/ia
# clé de déchiffrement des clés d'API (le dossier /etc/ianpf/secrets reste inaccessible au service)
LoadCredential=ia-cle:/etc/ianpf/secrets/ia-cle
Restart=always
RestartSec=30
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/var/lib/ianpf/ia
ReadOnlyPaths=/etc/ianpf
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@mount @privileged @raw-io @reboot @swap @module @clock @cpu-emulation @debug @obsolete
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UMask=0077
TemporaryFileSystem=/run:ro
BindReadOnlyPaths=-/run/ianpf-ia -/run/systemd/resolve -/run/NetworkManager -/run/resolvconf
$SANS_SYSTEMD
InaccessiblePaths=-/etc/ianpf/secrets -/etc/ianpf/acme -/etc/ianpf/snmp -/etc/ianpf/systeme.json -/etc/ianpf/courrier
# autodéfense (docs/IA-AUTONOME.md) : AUCUN chemin vers les sauvegardes, les mises à jour, la désinstallation, les
# comptes, le VPN, le portail ni le service d'actions root (action.sock) ; ni systemd ni D-Bus (aucune unité à piloter)
# (pas /opt/ianpf-versions : /opt/ianpf en est un LIEN, le service ne trouvait plus son propre code et ne démarrait
#  pas ; le code reste en lecture seule par ProtectSystem=strict)
InaccessiblePaths=-/srv/ianpf-sauvegardes -/opt/ianpf/bin/ianpf-sauvegardes -/opt/ianpf/bin/ianpf-maj -/opt/ianpf/bin/ianpf-desinstaller -/opt/ianpf/bin/ianpf-vpn-ajouter
InaccessiblePaths=-/var/lib/ianpf/maj -/var/lib/ianpf/smb-sauvegardes -/var/lib/ianpf/portail -/var/lib/ianpf-restauration -/etc/ianpf/admin.json -/etc/ianpf/portail.json -/etc/ianpf/vpn -/etc/ianpf/tls -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn
InaccessiblePaths=-/var/lib/ianpf/postes -/var/lib/ianpf/auth-verrou.json -/var/lib/ianpf/assistance
[Install]
WantedBy=multi-user.target
EOF
# VPN complet (docs/INTEGRATION-vpn.md) : service root (comptes, droits, sites, IPsec, journal, socket du portail)
# et portail des utilisateurs (ianpf-vpnp, port 8445, jamais ouvert côté Internet). Sans compte : aucune
# interface WireGuard, aucun tunnel ; IPsec (strongSwan) seulement si l'administrateur l'active.
install -m 644 "$SRC"/etc/ianpf-vpn.service "$SRC"/etc/ianpf-vpn-portail.service $UNITS/
cat > $UNITS/ianpf-inventaire.service <<EOF
[Unit]
Description=IA-N Pare-feu - inventaire passif du reseau (ARP, DHCP, table du pont)
After=ianpf-pare-feu.service
$DEP
[Service]
$NSOPT
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_inventaire.py
Restart=always
RestartSec=5
Nice=10
MemoryMax=96M
CPUQuota=25%
TasksMax=16
$DURCI
PrivateDevices=yes
# audit SYS-8 : trames du réseau analysées en root -> secrets invisibles ; CAP_SYS_ADMIN au banc seulement ($CAP_NS)
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN $CAP_NS
InaccessiblePaths=-/etc/ianpf/secrets -/etc/ianpf/admin.json -/etc/ianpf/vpn -/etc/ianpf/courrier -/etc/ianpf/ia.json -/etc/ianpf/code-installation -/etc/crowdsec
RestrictAddressFamilies=AF_PACKET AF_NETLINK AF_UNIX AF_INET AF_INET6
# D-SYS-SW-2 / SYS-8 : appels système bornés (setns compris dans @system-service via @process)
SystemCallFilter=@system-service
ProtectKernelTunables=yes
ProtectControlGroups=yes
[Install]
WantedBy=multi-user.target
EOF
# DHCP de la box (dnsmasq en DHCP seul, port=0) : ignoré tant que le marqueur « actif » n'existe pas
# (activation par la page Adresses IP, refusée si un autre serveur DHCP répond)
cat > $UNITS/ianpf-dhcp.service <<EOF
[Unit]
Description=IA-N Pare-feu - serveur DHCP de la box (dnsmasq, DHCP seul, desactive par defaut)
After=ianpf-pare-feu.service ianpf-unbound.service
$DEP
ConditionPathExists=/var/lib/ianpf-dhcp/actif
[Service]
$NSOPT
ExecStartPre=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_adresses.py --avant-demarrage
ExecStartPre=/usr/sbin/dnsmasq --test --conf-file=/etc/ianpf/dnsmasq-ianpf.conf
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/ianpf/dnsmasq-ianpf.conf
# « + » : signal envoyé hors du bac à sable (sans CAP_KILL, root ne peut pas signaler dnsmasq passé sous
# ianpf-dhcp : « kill: Operation not permitted », réservations jamais relues)
ExecReload=+/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=5
RuntimeDirectory=ianpf-dhcp
MemoryMax=64M
TasksMax=8
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/ianpf-dhcp /var/lib/ianpf /etc/ianpf
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
# CAP_DAC_OVERRIDE / CAP_CHOWN : ExecStartPre (root) régénère la configuration et écrit dans /var/lib/ianpf-dhcp
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_OVERRIDE
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX AF_PACKET
# audit interne ROO-1/ROO-4 : un dnsmasq compromis ne voit ni les secrets ni les sockets root
$SANS_ADMIN
InaccessiblePaths=-/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/tls -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn -/etc/ianpf/courrier -/etc/ianpf/autodefense -/etc/ianpf/snmp -/etc/ianpf/acme
[Install]
WantedBy=multi-user.target
EOF
# veille des adresses : conflits d'adresses, DHCP pirate, relais DHCP, noms locaux <nom>.lan (passive)
cat > $UNITS/ianpf-adresses.service <<EOF
[Unit]
Description=IA-N Pare-feu - veille des adresses (conflits, DHCP pirate, relais DHCP, noms locaux)
After=ianpf-pare-feu.service ianpf-inventaire.service
$DEP
[Service]
$NSOPT
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_adresses.py --veille
Restart=always
RestartSec=5
Nice=10
MemoryMax=96M
CPUQuota=20%
TasksMax=16
$DURCI
ReadWritePaths=/var/lib/ianpf-dhcp
PrivateDevices=yes
# audit interne ROO-1 : secrets et sockets root invisibles pour la veille des adresses
$SANS_ADMIN
InaccessiblePaths=-/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/tls -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn -/etc/ianpf/courrier
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_ADMIN CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
RestrictAddressFamilies=AF_PACKET AF_NETLINK AF_UNIX AF_INET AF_INET6
[Install]
WantedBy=multi-user.target
EOF
# AA-B4 (vérifications de 9646e3b et c7475cb, 17/12/2026) : état et journal des statistiques dans LEUR dossier (root
# 0700) ; l'unité n'écrit plus que là. Fichiers d'une version d'avant : DÉPLACÉS (AC-B2, vérification de a68fa54 :
# renommage, aucune copie figée ; l'ancien n'est repris que s'il est plus récent).
install -d -m 700 -o root -g root /var/lib/ianpf/stats
# AD-B1 (vérification de 5f42abc, RGPD) : pas de marque stats-oui (refus d'avant cette version, ou « oui » sans choix
# daté remis à « non » plus haut, D-STATS-1) : identifiant et journal EFFACÉS (anciens et nouveaux noms), jamais migrés
if [ -f /var/lib/ianpf/stats-oui ]; then
  python3 -I /opt/ianpf/agent/ianpf_stats.py migrer >/dev/null 2>&1 || echo "  !! statistiques anonymes : reprise des anciens fichiers non faite (ianpf_stats.py migrer)"
else
  python3 -I /opt/ianpf/agent/ianpf_stats.py effacer >/dev/null 2>&1 || echo "  !! statistiques anonymes refusées : identifiant et journal NON effacés (ianpf_stats.py effacer)"
fi
# AB-B2 / AC-M1 (vérifications de c7475cb et a68fa54) : contrôle QUOTIDIEN des droits (minuteur ; dérive = évènement)
install -m 644 /opt/ianpf/etc-modeles/ianpf-verif-droits.service $UNITS/ianpf-verif-droits.service
install -m 644 /opt/ianpf/etc-modeles/ianpf-verif-droits.timer $UNITS/ianpf-verif-droits.timer
cat > $UNITS/ianpf-stats.service <<EOF
[Unit]
Description=IA-N Pare-feu - statistiques anonymes (si acceptees)
After=network-online.target
# passage 11b : sans « oui » daté de l'administrateur (marque tenue par ianpf-action), l'unité ne s'exécute même pas
ConditionPathExists=/var/lib/ianpf/stats-oui
$DEP
[Service]
# LISTES (10/12/2026) : sortie Internet dans l'espace réseau de la box (au banc : rp-box, sous la garde ; chez un
# client NSOPT est vide : même espace réseau qu'avant)
$NSOPT
Type=oneshot
ExecStart=/usr/bin/python3 /opt/ianpf/agent/ianpf_stats.py quotidien
# audit interne ROO-3 : AUCUNE capacité (statistiques anonymes : lecture de l'état, un envoi HTTPS), /run invisible
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/ianpf/stats
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @mount @debug open_by_handle_at
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
TemporaryFileSystem=/run:ro
BindReadOnlyPaths=-/run/systemd/resolve -/run/NetworkManager -/run/resolvconf
UMask=0077
$SANS_ADMIN
EOF
cat > $UNITS/ianpf-stats.timer <<EOF
[Unit]
Description=IA-N Pare-feu - statistiques anonymes une fois par jour
[Timer]
OnBootSec=10min
OnCalendar=daily
RandomizedDelaySec=6h
Persistent=true
[Install]
WantedBy=timers.target
EOF
cat > $UNITS/ianpf-portail.service <<EOF
[Unit]
Description=IA-N Pare-feu - connecteur portail ElectroniSafe (facultatif, inactif sans licence)
After=network-online.target ianpf-pare-feu.service
ConditionPathExists=/etc/ianpf/portail.json
$DEP
[Service]
$NSOPT
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_portail.py demon
# s'arrête seul (code 0) quand la box est déliée ; relancé seulement sur erreur
Restart=on-failure
RestartSec=60
# W-B5 (vérification de 732d921, 17/12) : arrêt borné (« délier » l'attend avant de prendre le verrou)
TimeoutStopSec=20
Nice=10
MemoryMax=96M
CPUQuota=10%
TasksMax=16
NoNewPrivileges=yes
ProtectSystem=strict
# V-M1 (vérification de 937cc39, 17/12) : LISTE D'AUTORISATION. Tout /var/lib/ianpf en lecture seule, SAUF le dossier
# du service (portail/ : état, vérification, demande de mise à jour, journal des envois, SES évènements et SON verrou).
# La protection porte sur le DOSSIER : elle tient quand un fichier est remplacé par renommage, et un chemin absent ne
# peut pas être créé par le service avant son propriétaire. Ses évènements vont dans portail/evenements-service.jsonl,
# que l'agent (root) verse au journal après contrôle (ianpf_commun.importer_evenements_portail).
ReadOnlyPaths=/var/lib/ianpf
ReadWritePaths=/var/lib/ianpf/portail
Environment=IANPF_VERROU=/var/lib/ianpf/portail/.verrou-service IANPF_EVTS_SERVICE=/var/lib/ianpf/portail/evenements-service.jsonl
ReadOnlyPaths=/etc/ianpf
InaccessiblePaths=-/etc/ianpf/tls/cle.pem -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn
InaccessiblePaths=-/etc/ianpf/acme -/etc/ianpf/snmp -/etc/ianpf/systeme.json -/etc/ianpf/courrier
# N4 (vérification du 17/12) : la sauvegarde ouverte et son résumé ne peuvent être ni lus ni réécrits par ce service
InaccessiblePaths=-/var/lib/ianpf-restauration
# X-M2 / X-B6 (vérification de 1c4adb8, 17/12) : verrou GLOBAL de la box (un flock se pose sur un fichier ouvert en
# simple lecture : le service tenait l'agent et le service d'actions) et manifestes de l'adaptateur : hors de portée
InaccessiblePaths=-/var/lib/ianpf/.verrou -/var/lib/ianpf-adapter
$SANS_ADMIN
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @mount @debug open_by_handle_at
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
# audit interne ROO-2 : uid 0 sans capacité reste obéi par systemd ; /run est donc remplacé par un dossier vide en
# lecture seule (ni socket privée de systemd, ni bus système) ; la mise à jour automatique est DEMANDÉE par un
# fichier, vu par l'unité fixe ianpf-maj-auto.path (plus de systemd-run depuis ce service)
TemporaryFileSystem=/run:ro
BindReadOnlyPaths=-/run/systemd/resolve -/run/NetworkManager -/run/resolvconf
$SANS_SYSTEMD
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
# mise à jour automatique demandée par le portail (audit interne ROO-2) : le service du portail dépose
# /var/lib/ianpf/portail/maj-auto.json (dossier root 0700) ; cette unité root la relit, l'efface, la revalide
# (option active, version annoncée, plus récente) et lance l'opération (ianpf-maj-operation), comme avant.
# audit interne RES-12 : une mise à jour (ou un retour) coupée par le courant PENDANT son contrôle de santé est reprise
# au démarrage : contrôle refait, retour à la version validée s'il échoue (« ianpf-maj reprise » ne fait rien sinon)
cat > $UNITS/ianpf-maj-reprise.service <<EOF
[Unit]
Description=IA-N Pare-feu - reprise d'une mise a jour interrompue (coupure de courant)
After=ianpf-pare-feu.service ianpf-suricata.service ianpf-unbound.service ianpf-ui.service
ConditionPathExists=/var/lib/ianpf/maj/etat.json
[Service]
Type=oneshot
ExecStart=/opt/ianpf/bin/ianpf-maj reprise
TimeoutStartSec=600
[Install]
WantedBy=multi-user.target
EOF
# D12-bis : décisions CrowdSec « ssh-local » (poste interne qui rate SSH) -> port 22 seul bloqué 15 min ; zone
# d'administration jamais bannie (liste blanche tenue à jour). Toutes les 15 s.
cat > $UNITS/ianpf-ssh-local.service <<EOF
[Unit]
Description=IA-N Pare-feu - SSH : blocage 15 min du port 22 pour un poste interne (decisions CrowdSec ssh-local)
After=crowdsec.service ianpf-pare-feu.service
ConditionPathExists=/usr/bin/cscli
[Service]
Type=oneshot
ExecStart=/opt/ianpf/bin/ianpf-ssh-local
TimeoutStartSec=90
PrivateTmp=yes
ProtectHome=yes
NoNewPrivileges=yes
EOF
cat > $UNITS/ianpf-ssh-local.timer <<EOF
[Unit]
Description=IA-N Pare-feu - SSH : blocage des postes internes (toutes les 15 s)
[Timer]
OnBootSec=60
OnUnitActiveSec=15
AccuracySec=2
[Install]
WantedBy=timers.target
EOF
# D-SYS-SW-2 (SYS-6) : entretien du switch toutes les 5 min (relevé de l'historique des emplacements, nouvel essai des
# coupures échouées pour motif passager, réouvertures manquées). Root (secrets SNMP root 600 désignés par chemin),
# confiné : système en lecture seule sauf son état, aucune capacité réseau brute, appels système bornés.
cat > $UNITS/ianpf-switch-entretien.service <<EOF
[Unit]
Description=IA-N Pare-feu - entretien des coupures de ports du switch (SNMP)
After=ianpf-pare-feu.service ianpf-agent.service
ConditionPathExists=/etc/ianpf/switchs.conf
$DEP
[Service]
Type=oneshot
$NSOPT
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_switch.py --entretien
# SYS-4 : le module se borne lui-même à 240 s (DELAI_TOTAL) ; marge pour l'arrêt
TimeoutStartSec=300
Nice=10
MemoryMax=96M
TasksMax=16
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/ianpf
RuntimeDirectory=ianpf-switch
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_FOWNER CAP_CHOWN $CAP_NS
InaccessiblePaths=-/etc/ianpf/admin.json -/etc/ianpf/vpn -/etc/ianpf/courrier -/etc/ianpf/ia.json -/etc/ianpf/code-installation -/etc/ianpf/portail.json -/etc/ianpf/abonnement-installation -/etc/crowdsec
UMask=0077
EOF
cat > $UNITS/ianpf-switch-entretien.timer <<EOF
[Unit]
Description=IA-N Pare-feu - entretien du switch (toutes les 5 min)
[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
EOF
# D-SYS-SW-6 : garde ARP des switchs rechargée en root (l'entretien, confiné, n'a pas CAP_NET_ADMIN) : à chaque
# changement de switchs.conf, et sur la demande déposée par le module (/var/lib/ianpf/switch-garde.demande)
# Batteries du 17 et du 18/12 (serveur-1) : 6 changements rapprochés de switchs.conf = 6 lancements en quelques
# secondes -> limite de lancement du service (5 en 10 s par défaut) -> .path en « unit-start-limit-hit », garde ARP
# muette jusqu'au redémarrage, sans alerte. Désormais : (1) la demande est retirée AVANT la recharge (consommée même en
# échec ; une demande déposée PENDANT la recharge reste et relance la garde ensuite) ; (2) 2 s d'attente avant la
# recharge : une rafale de changements est regroupée en une recharge, et la limite du service (60 en 2 min) ne peut
# plus être atteinte ; (3) un .path tombé quand même est relevé par l'agent (ianpf_resilience.controle_services :
# relance + alerte critique « en échec », bandeau rouge de l'interface). Essai : banc/essai-switch-garde-path.sh.
cat > $UNITS/ianpf-switch-garde.path <<EOF
[Unit]
Description=IA-N Pare-feu - garde ARP des switchs : changement de reglage ou demande du module
[Path]
PathChanged=/etc/ianpf/switchs.conf
PathExists=/var/lib/ianpf/switch-garde.demande
Unit=ianpf-switch-garde.service
TriggerLimitIntervalSec=10s
TriggerLimitBurst=100
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-switch-garde.service <<EOF
[Unit]
Description=IA-N Pare-feu - recharge de la garde ARP des switchs (ianpf-pare-feu --switchs-arp)
After=ianpf-pare-feu.service
StartLimitIntervalSec=120
StartLimitBurst=60
[Service]
Type=oneshot
ExecStartPre=/bin/sleep 2
ExecStartPre=-/bin/rm -f /var/lib/ianpf/switch-garde.demande
ExecStart=/opt/ianpf/bin/ianpf-pare-feu --switchs-arp
TimeoutStartSec=60
PrivateTmp=yes
ProtectHome=yes
EOF
# même revue (18/12) : la demande est effacée par le service dès sa lecture (lire_demande_maj, illisible comprise) ;
# limites explicites ; un .path tombé est relevé par l'agent comme ci-dessus
cat > $UNITS/ianpf-maj-auto.path <<EOF
[Unit]
Description=IA-N Pare-feu - demande de mise a jour automatique (portail)
[Path]
PathExists=/var/lib/ianpf/portail/maj-auto.json
Unit=ianpf-maj-auto.service
TriggerLimitIntervalSec=10s
TriggerLimitBurst=100
[Install]
WantedBy=paths.target
EOF
cat > $UNITS/ianpf-maj-auto.service <<EOF
[Unit]
Description=IA-N Pare-feu - lancement de la mise a jour automatique demandee par le portail
StartLimitIntervalSec=120
StartLimitBurst=60
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_portail.py maj-auto-demande
TimeoutStartSec=120
EOF
# assistance ElectroniSafe : partie réseau SANS droits, démarrée seulement quand le client autorise (jamais
# activée au démarrage). Connexion SORTANTE seulement ; l'adresse du serveur est ajoutée à l'autorisation par
# un fichier passager (/run/systemd/system/ianpf-assistance.service.d/50-bastion.conf : IPAddressAllow).
# Sans lui, IPAddressDeny=any interdit TOUT : ni réseau local, ni boucle locale, ni Internet.
cat > $UNITS/ianpf-assistance.service <<EOF
[Unit]
Description=IA-N Pare-feu - assistance ElectroniSafe (connexion sortante, seulement pendant une autorisation du client)
After=network-online.target ianpf-action.service
ConditionPathExists=/var/lib/ianpf/assistance/session.json
$DEP
[Service]
$NSOPT
User=ianpf-assistance
# audit interne DUR-1 : identifiants de l'API CrowdSec hors de portée
InaccessiblePaths=-/etc/crowdsec
Group=ianpf-assistance
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_assistance.py demon
Restart=on-failure
RestartSec=30
IPAddressDeny=any
MemoryMax=96M
CPUQuota=10%
TasksMax=16
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadOnlyPaths=/var/lib/ianpf/assistance/client /etc/ianpf/assistance
InaccessiblePaths=-/etc/ianpf/admin.json -/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/tls -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn -/etc/ianpf/vpn -/etc/ianpf/secrets -/etc/ianpf/courrier -/var/lib/ianpf/portail -/var/lib/ianpf-restauration -/srv/ianpf-sauvegardes
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
EOF
# agent IA-N des postes Windows : récepteur des battements (HTTPS POSTES_PORT, sans droits root, port fermé
# côté Internet) et surveillant (isole un poste attaqué ou muet). Aucun poste inscrit = rien à faire.
cat > $UNITS/ianpf-postes-recepteur.service <<EOF
[Unit]
Description=IA-N Pare-feu - postes Windows : recepteur des battements (HTTPS 8444, sans droits root)
After=network-online.target ianpf-pare-feu.service
$DEP
[Service]
$NSOPT
User=ianpf-postes
# audit interne DUR-1 : identifiants de l'API CrowdSec hors de portée
InaccessiblePaths=-/etc/crowdsec
Group=ianpf-postes
EnvironmentFile=-/etc/ianpf/ianpf.conf
# paire TLS propre au récepteur (empreinte épinglée par les postes), jamais celle de l'interface (durcissement 07/12)
LoadCredential=cert:/etc/ianpf/tls-postes/cert.pem
LoadCredential=cle:/etc/ianpf/tls-postes/cle.pem
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_postes.py recepteur
Restart=always
RestartSec=3
MemoryMax=96M
CPUQuota=20%
TasksMax=48
UMask=0027
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/var/lib/ianpf/postes
ReadOnlyPaths=/etc/ianpf/postes
InaccessiblePaths=-/etc/ianpf/admin.json -/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/vpn -/etc/ianpf/secrets -/var/lib/ianpf/portail -/var/lib/ianpf-restauration -/var/lib/ianpf/smb-sauvegardes -/srv/ianpf-sauvegardes
InaccessiblePaths=-/etc/ianpf/tls -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-postes-surveillant.service <<EOF
[Unit]
Description=IA-N Pare-feu - postes Windows : surveillant (isole un poste attaque ou muet)
After=ianpf-pare-feu.service ianpf-postes-recepteur.service
[Service]
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_postes.py surveillant
# D-VPN-3 : « conntrack -D » (coupure d'un poste VPN isolé) : CAP_NET_ADMIN de CONFINE_ROOT + netlink (aucun
# RestrictAddressFamilies) suffisent ; dans le netns du banc via CAP_NS ; rien d'ouvert en plus
Restart=always
RestartSec=3
MemoryMax=96M
TasksMax=32
$SANS_ADMIN
InaccessiblePaths=-/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/tls -/etc/ianpf/tls-vpn -/etc/ianpf/courrier
# audit interne ROO-3 : ProtectSystem=strict (avant : full, /run et /var écrivables), capacités sur liste positive
ProtectSystem=strict
ReadWritePaths=/etc/ianpf /var/lib/ianpf
ReadWritePaths=-/var/spool/postfix
ProtectHome=yes
PrivateTmp=yes
$CONFINE_ROOT
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-listes.service <<EOF
[Unit]
Description=IA-N Pare-feu - mise a jour des listes de menaces et des regles
$DEP
[Service]
# LISTES (passage 13, 10/12/2026) : ET Open, ClamAV, HaGeZi, abuse.ch, Spamhaus téléchargés dans l'espace réseau de
# la box (au banc : rp-box, sous la garde ; chez un client NSOPT est vide : même espace réseau qu'avant)
$NSOPT
Type=oneshot
# P15B-SORTIE (10/12/2026) : seule CETTE unité (espace réseau de la box) résout les noms du portail et des mises à jour
# (LISTES-PROTÉGÉES) ; ianpf-listes lancée ailleurs (essais, à la main) ne résout JAMAIS un nom réel
Environment=IANPF_NOMS_RESOUDRE=1
ExecStart=/bin/sh -c '/opt/ianpf/bin/ianpf-signatures suricata; /opt/ianpf/bin/ianpf-signatures clamav; /opt/ianpf/bin/ianpf-listes; systemctl reload ianpf-suricata'
# LISTES-MÉMOIRE (10/12/2026) : filet mémoire. Pic mesuré au banc (passage 13, serveur-1 : Dell R610, Xeon L5639 de
# 2010) : 722 Mo pour l'ensemble
# (essai des règles ET Open par suricata -T, essai des signatures par freshclam, listes). Les listes seules, après le
# traitement en flux : ~50 Mo (hors ligne, 127 450 noms). 1100M = pic mesuré au banc 722 Mo x 1,5, arrondi. Pas de
# mesure sur N100/N150 (décision de l'éditeur du 10/12/2026 : pas de mesure sur N100/N150, ce qui va vite sur le serveur-1 (2010) passe sur N97/N150).
# Dépassement = arrêt de l'unité
# (OOMPolicy=stop) : ianpf-listes-echec garde les listes précédentes et envoie msg.listes_echec (une fois par heure).
MemoryMax=${IANPF_LISTES_MEMOIRE_MAX:-1100M}
OOMPolicy=stop
ExecStopPost=/opt/ianpf/bin/ianpf-listes-echec
# tâche de fond : ne prend le processeur et le disque qu'après le filtrage (Suricata, Unbound, interface)
Nice=10
CPUSchedulingPolicy=batch
IOSchedulingClass=idle
EOF
# filtrage web par catégories (listes UT1) : statistiques AGRÉGÉES, horaires, listes des seules catégories
# utilisées. Journal nominatif : désactivé par défaut (categories.json). Le suivi (root : il lit le journal
# d'Unbound) N'ÉCOUTE PLUS le réseau : il passe l'état de la page à ianpf-blocage par /run/ianpf-categories/page.sock.
cat > $UNITS/ianpf-categories.service <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : statistiques agregees (la page de blocage est servie par ianpf-blocage)
After=ianpf-unbound.service
$DEP
[Service]
$NSOPT
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_categories.py suivre
Restart=always
RestartSec=5
Nice=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/ianpf/categories
RuntimeDirectory=ianpf-categories
RuntimeDirectoryMode=0755
# audit interne ROO-2/ROO-3 : AUCUNE capacité (le journal d'Unbound est lu par le groupe ianpf-dnslog, plus par
# CAP_DAC_READ_SEARCH : donc plus d'open_by_handle_at possible), /run réduit à son propre dossier, cgroupfs en
# lecture seule, filtre d'appels système
SupplementaryGroups=ianpf-dnslog
CapabilityBoundingSet=
AmbientCapabilities=
TemporaryFileSystem=/run:ro
BindPaths=/run/ianpf-categories
BindReadOnlyPaths=-/run/systemd/resolve
$SANS_SYSTEMD
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @mount @debug open_by_handle_at
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UMask=0077
$SANS_ADMIN
InaccessiblePaths=-/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/tls -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn -/etc/ianpf/courrier -/var/lib/ianpf/portail -/var/lib/ianpf-restauration -/var/lib/ianpf/postes
[Install]
WantedBy=multi-user.target
EOF
# page de blocage (HTTP 80, BOX_IP) et page d'information des machines isolées (PAGE_ISOLEE_PORT) : utilisateur
# ianpf-blocage, SEULE capacité CAP_NET_BIND_SERVICE, aucun accès à /etc/ianpf, /var/lib/ianpf ni aux journaux ;
# reçoit seulement (socket du suivi, appelant vérifié) l'état de la page et les blocages récents, en mémoire.
cat > $UNITS/ianpf-blocage.service <<EOF
[Unit]
Description=IA-N Pare-feu - page de blocage et page des machines isolees (HTTP, utilisateur ianpf-blocage sans droits root)
After=network-online.target ianpf-categories.service
$DEP
[Service]
$NSOPT
User=ianpf-blocage
# audit interne DUR-1 : identifiants de l'API CrowdSec hors de portée
InaccessiblePaths=-/etc/crowdsec
Group=ianpf-blocage
EnvironmentFile=-/etc/ianpf/ianpf.conf
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_categories.py pages
Restart=always
RestartSec=3
MemoryMax=64M
CPUQuota=15%
TasksMax=48
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
InaccessiblePaths=-/etc/ianpf -/var/lib/ianpf -/var/log/ianpf -/srv/ianpf-sauvegardes -/run/ianpf -/run/ianpf-vpn -/run/ianpf-courrier
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-categories-horaires.service <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : horaires
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_categories.py horaires
# ZONE-CIBLES-RÉSEAU point 3 : unbound-control par /run/ianpf-unbound.ctl (socket Unix), systemctl (D-Bus) et
# « ip -6 neigh » dans l'espace de la box (netlink) : aucune socket IP (PrivateNetwork impossible : ip netns exec)
IPAddressDeny=any
EOF
cat > $UNITS/ianpf-categories-horaires.timer <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : horaires chaque minute
[Timer]
OnCalendar=*:*:00
AccuracySec=1s
[Install]
WantedBy=timers.target
EOF
cat > $UNITS/ianpf-categories-maj.service <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : listes de categories
$DEP
[Service]
Type=oneshot
$NSOPT
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=1h
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_categories.py maj
EOF
cat > $UNITS/ianpf-categories-maj.timer <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : listes chaque nuit
[Timer]
OnCalendar=*-*-* 04:00
RandomizedDelaySec=2h
Persistent=true
[Install]
WantedBy=timers.target
EOF
cat > $UNITS/ianpf-sauvegardes-montage.service <<EOF
[Unit]
Description=IA-N Pare-feu - montage du volume de sauvegarde (btrfs)
After=local-fs.target
$DEP
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/ianpf/bin/ianpf-sauvegardes monter
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-sauvegardes-smb.service <<EOF
[Unit]
Description=IA-N Pare-feu - partage SMB des sauvegardes (Samba, adresse de la box seulement)
After=ianpf-sauvegardes-montage.service ianpf-pare-feu.service
Requires=ianpf-sauvegardes-montage.service
ConditionPathIsMountPoint=/srv/ianpf-sauvegardes
$DEP
[Service]
$NSOPT
ExecStartPre=+/bin/mkdir -p /run/ianpf-smb-sauvegardes/lock /run/ianpf-smb-sauvegardes/ncalrpc /var/lib/ianpf/smb-sauvegardes/state /var/lib/ianpf/smb-sauvegardes/cache /var/lib/ianpf/smb-sauvegardes/private
ExecStart=/usr/sbin/smbd --foreground --no-process-group -s /etc/ianpf/smb-sauvegardes.conf
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5
# PF-H1 (revue du 17/12, restauration) : smbd (root) ne peut plus écrire hors du partage et de son état, ni gagner de
# privilège par exécution ; smb-sauvegardes.conf n'est plus jamais repris d'une sauvegarde (généré sur la box)
NoNewPrivileges=yes
ProtectSystem=strict
# (« + » : les dossiers d'état sont créés hors bac à sable, avant smbd ; « - » : absent = ignoré, jamais un échec)
ReadWritePaths=-/srv/ianpf-sauvegardes -/var/lib/ianpf/smb-sauvegardes -/run/ianpf-smb-sauvegardes
ReadWritePaths=-/var/log/ianpf -/var/log/samba -/var/lib/samba -/var/cache/samba -/run/samba
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectKernelTunables=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-sauvegardes.service <<EOF
[Unit]
Description=IA-N Pare-feu - instantane des sauvegardes + purge (conservation)
After=ianpf-sauvegardes-montage.service
[Service]
Type=oneshot
Nice=10
IOSchedulingClass=idle
ExecStart=/opt/ianpf/bin/ianpf-sauvegardes instantane
ExecStart=/opt/ianpf/bin/ianpf-sauvegardes purger
SuccessExitStatus=3
EOF
cat > $UNITS/ianpf-sauvegardes.timer <<EOF
[Unit]
Description=IA-N Pare-feu - instantane des sauvegardes toutes les 15 minutes
[Timer]
OnCalendar=*:0/15
AccuracySec=30s
[Install]
WantedBy=timers.target
EOF
# blocage par pays (docs/BLOCAGE-PAYS.md § 5) : table indépendante inet ianpf_pays ; politique vide = aucune table.
# Pas de PartOf ni d'ExecStop : un redémarrage du pare-feu ne la retire pas et ne remet pas ses compteurs à zéro.
cat > $UNITS/ianpf-pays.service <<EOF
[Unit]
Description=IA-N Pare-feu - blocage par pays (table inet ianpf_pays)
After=ianpf-pare-feu.service
$DEP
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/ianpf/bin/ianpf-pays appliquer
[Install]
WantedBy=multi-user.target
EOF
# base DB-IP (CC BY 4.0) : rien n'est téléchargé tant qu'aucun pays n'est choisi
cat > $UNITS/ianpf-pays-maj.service <<EOF
[Unit]
Description=IA-N Pare-feu - base des pays DB-IP (CC BY 4.0), mise a jour mensuelle
After=network-online.target ianpf-pare-feu.service
$DEP
[Service]
$NSOPT
Type=oneshot
ExecStart=/opt/ianpf/bin/ianpf-pays maj
Nice=10
IOSchedulingClass=idle
ProtectSystem=strict
ReadWritePaths=/var/lib/ianpf /run /var/tmp
ProtectHome=yes
PrivateDevices=yes
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN
EOF
cat > $UNITS/ianpf-pays-maj.timer <<EOF
[Unit]
Description=IA-N Pare-feu - base des pays chaque mois
[Timer]
OnCalendar=*-*-03 04:30
RandomizedDelaySec=12h
Persistent=true
[Install]
WantedBy=timers.target
EOF
# nettoyeur de boîtes mail (docs/NETTOYEUR-MAIL.md § 8.1) : utilisateur sans droits, analyse locale ; sans boîte
# reliée par un utilisateur, il ne fait AUCUNE connexion (rien à désactiver de plus)
cat > $UNITS/ianpf-courrier.service <<EOF
[Unit]
Description=IA-N Pare-feu - nettoyeur de boites mail (analyse locale, utilisateur ianpf-courrier)
After=network-online.target rspamd.service clamav-daemon.service
Wants=network-online.target
$DEP
[Service]
$NSOPT
User=ianpf-courrier
# audit interne DUR-1 : identifiants de l'API CrowdSec hors de portée
InaccessiblePaths=-/etc/crowdsec
Group=ianpf-courrier
# D-COU-1 : COU-11 socket clamd (groupe clamav) ; COU-12 antivirus exigé s'il est installé ; COU-1/COU-3 chien de garde
SupplementaryGroups=clamav
Environment=IANPF_COURRIER_ANTIVIRUS=$AV_COURRIER
Type=notify
NotifyAccess=main
WatchdogSec=120
ExecStartPre=+/bin/sh -c 'grep -E "^(MODE|LANGUE|COURRIER_[A-Z_]+)=" /etc/ianpf/ianpf.conf > /run/ianpf-courrier/conf; chown ianpf-courrier /run/ianpf-courrier/conf; chmod 600 /run/ianpf-courrier/conf'
# audit I9 : les fichiers du nettoyeur appartiennent à son utilisateur (une restauration ou un outil root les laissait
# en root 0600 : réglages illisibles, ignorés sans signal)
ExecStartPre=+/bin/sh -c 'd=/var/lib/ianpf-courrier; [ -d "\$\$d" ] && [ ! -L "\$\$d" ] && find "\$\$d" -xdev -maxdepth 2 ! -type l -user root -exec chown ianpf-courrier:ianpf-courrier {} + ; true'
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_courrier.py
LoadCredential=courrier-cle:/etc/ianpf/courrier/cle
# contrôleur Rspamd (apprentissage « ce n'était pas une arnaque ») : mot de passe exigé (audit M11)
LoadCredential=rspamd-controleur:/etc/ianpf/courrier/rspamd-controleur
StateDirectory=ianpf-courrier
StateDirectoryMode=0700
RuntimeDirectory=ianpf-courrier
RuntimeDirectoryMode=0700
BindReadOnlyPaths=-/var/lib/ianpf/rpz-menaces.zone:/run/ianpf-courrier-listes/rpz-menaces.zone
BindReadOnlyPaths=-/etc/ianpf/menaces-locales.txt:/run/ianpf-courrier-listes/menaces-locales.txt
BindReadOnlyPaths=-/etc/ianpf/courrier-marques-local.json:/run/ianpf-courrier-listes/marques-local.json
Restart=on-failure
RestartSec=5
Nice=10
CPUWeight=20
MemoryMax=512M
TasksMax=32
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
InaccessiblePaths=-/etc/ianpf/admin.json -/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/tls -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn -/etc/ianpf/vpn -/var/lib/ianpf/portail -/var/lib/ianpf-restauration
InaccessiblePaths=-/etc/ianpf/secrets -/etc/ianpf/acme -/etc/ianpf/snmp -/etc/ianpf/systeme.json
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-listes.timer <<EOF
[Unit]
Description=IA-N Pare-feu - listes de menaces chaque nuit
[Timer]
OnCalendar=*-*-* 03:00
RandomizedDelaySec=2h
Persistent=true
[Install]
WantedBy=timers.target
EOF
# garde de l'inspection : files sans lecteur (trafic non inspecté), Suricata bloqué (relancé), saturation (alerte)
cat > $UNITS/ianpf-inspection-garde.service <<EOF
[Unit]
Description=IA-N Pare-feu - garde de l'inspection Suricata (files ecoutees, blocage, saturation)
After=ianpf-suricata.service
[Service]
Type=oneshot
ExecStart=/opt/ianpf/bin/ianpf-inspection-garde
TimeoutStartSec=90
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
EOF
# ANTIVIRUS INACTIF (10/12/2026) : clamd choisi mais arrêté / muet / sans signatures -> UNE relance, puis alerte
# critique « Antivirus du courrier inactif » (agent/ianpf_antivirus_garde.py). Jamais de freshclam ici.
cat > $UNITS/ianpf-antivirus-garde.service <<EOF
[Unit]
Description=IA-N Pare-feu - garde de l'antivirus du courrier (clamd)
[Service]
Type=oneshot
Environment=IANPF_COURRIER_ANTIVIRUS=$AV_COURRIER
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_antivirus_garde.py --garde
TimeoutStartSec=300
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
EOF
cat > $UNITS/ianpf-antivirus-garde.timer <<EOF
[Unit]
Description=IA-N Pare-feu - garde de l'antivirus du courrier toutes les 2 minutes
[Timer]
OnBootSec=5min
OnUnitActiveSec=2min
AccuracySec=10s
[Install]
WantedBy=timers.target
EOF
# GEL-SURICATA (10/12/2026) : garde LÉGÈRE du gel de Suricata toutes les 15 s (lecteurs présents, plus rien de lu) :
# UNE relance, puis redirection retirée (défaut, alerte rouge « Inspection en panne : trafic non inspecté ») ou trafic
# coupé (inspection stricte) ; remise automatique dès que Suricata décode (agent/ianpf_inspection_gel.py). Coût :
# un python3 de ~40 ms toutes les 15 s (lecture de /proc et d'une chaîne nft), aucune donnée personnelle.
cat > $UNITS/ianpf-inspection-gel.service <<EOF
[Unit]
Description=IA-N Pare-feu - garde du gel de Suricata (files liées qui ne lisent plus)
After=ianpf-suricata.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_inspection_gel.py
TimeoutStartSec=60
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
EOF
cat > $UNITS/ianpf-inspection-gel.timer <<EOF
[Unit]
Description=IA-N Pare-feu - garde du gel de Suricata toutes les 15 secondes
[Timer]
OnBootSec=2min
OnUnitActiveSec=15s
AccuracySec=1s
[Install]
WantedBy=timers.target
EOF
cat > $UNITS/ianpf-inspection-garde.timer <<EOF
[Unit]
Description=IA-N Pare-feu - garde de l'inspection chaque minute
[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
AccuracySec=5s
[Install]
WantedBy=timers.target
EOF
# Y-M1 (vérification de 30a9359, 17/12/2026) : TOUS les verrous de la box (flock) hors de portée des unités confinées
# (ProtectSystem=strict) qui ne peuvent pas les écrire, donc n'en ont pas l'usage : un flock se pose sur un fichier
# ouvert en simple lecture, un service compromis tenait sinon les alertes, l'agent ou les mises à jour. Les verrous
# sont créés AVANT tout démarrage (sinon « InaccessiblePaths=-… » est ignoré) : maintenant pour /var/lib, et à chaque
# démarrage par tmpfiles.d pour /run. Liste et règle : agent/ianpf_verrous.py.
# Z-B1 : dossier des règles créé d'avance (comme ianpf_regles : root 0700), sinon son verrou ne peut pas l'être
[ -d /var/lib/ianpf/regles ] || install -d -m 700 -o root -g root /var/lib/ianpf/regles
python3 -I "$SRC/bin/ianpf-masquer-verrous" --tmpfiles > /etc/tmpfiles.d/ianpf-verrous.conf
systemd-tmpfiles --create /etc/tmpfiles.d/ianpf-verrous.conf 2>/dev/null || true
python3 -I "$SRC/bin/ianpf-masquer-verrous" --creer $UNITS/ianpf-*.service \
  || echo "ATTENTION : verrous de la box non masqués dans toutes les unités (ianpf-masquer-verrous)" >&2
# services de la distribution placés dans l'espace réseau de la box
for s in rspamd redis-server postfix postfix@- crowdsec crowdsec-firewall-bouncer strongswan; do
  mkdir -p $UNITS/$s.service.d
  if [ -n "$NSOPT" ]; then
    printf '[Unit]\n%s\n[Service]\n%s\n' "$DEP" "$NSOPT" > $UNITS/$s.service.d/ianpf.conf
  else
    rm -f $UNITS/$s.service.d/ianpf.conf
  fi
done

echo "== 6/7 Défense collaborative CrowdSec (lecture des alertes Suricata)"
# Hub CrowdSec = collection locale ianpf/base SEULE (etc/crowdsec/ianpf-base.yaml : syslog-logs, dateparse-enrich,
# collections sshd et suricata ; raisons dans le fichier). Tout le reste est retiré (crowdsecurity/linux, geoip-enrich,
# whitelists, collections web…). « hub upgrade » n'agit plus que sur des éléments SANS données (D15 : versions de l'éditeur).
IANPF_HUB_BASE="$SRC/etc/crowdsec/ianpf-base.yaml" /opt/ianpf/bin/ianpf-crowdsec-hub appliquer   || echo "  !! hub CrowdSec : ianpf/base non conforme (voir « ianpf-crowdsec-hub verifier »)"
mkdir -p /etc/crowdsec/acquis.d
rm -f /etc/crowdsec/acquis.d/ianpf-amorce.yaml   # amorce de l'étape 1 (machine neuve) : remplacée par nos sources
cat > /etc/crowdsec/acquis.d/ianpf.yaml <<EOF
filenames:
  - /var/log/ianpf/suricata/eve.json
labels:
  type: suricata-evelogs
EOF
# jamais de bannissement sur une alerte Suricata qui nomme un logiciel de prise en main à distance
# (TeamViewer, AnyDesk… : exigence client, cf. docs/AGENT-POSTES.md § 7) ; même liste que ianpf_agent.py
# (nom exact du champ produit par crowdsecurity/suricata-logs : à confirmer au banc avec « cscli explain »)
mkdir -p /etc/crowdsec/parsers/s02-enrich
cat > /etc/crowdsec/parsers/s02-enrich/ianpf-prise-en-main.yaml <<'EOF'
name: ianpf/prise-en-main
description: "IA-N : jamais de bannissement sur une alerte Suricata qui nomme un logiciel de prise en main a distance"
whitelist:
  reason: "logiciel de prise en main a distance (exigence client)"
  expression:
    # le nom du logiciel doit être dans le champ « signature » de l'alerte (texte de la RÈGLE, jamais contrôlé par l'attaquant)
    - "evt.Line.Raw matches '(?i)\"signature\":\"[^\"]*(teamviewer|anydesk|rustdesk|splashtop|screenconnect|connectwise|logmein|chrome remote|remote desktop|quick ?assist|ninja|datto|kaseya|atera|n-able|manageengine|vnc|supremo|dwservice)'"
EOF
# audit interne IA-2 (défense en profondeur) : une règle écrite par l'IA ne fait qu'INFORMER. CrowdSec lit le même
# eve.json : ses alertes (sid 9901000-9901999, signature « IA-N IA … ») ne déclenchent jamais de bannissement.
# (champ exact à confirmer au banc avec « cscli explain » ; le texte brut de la ligne est utilisé, comme ci-dessus)
cat > /etc/crowdsec/parsers/s02-enrich/ianpf-regles-ia.yaml <<'EOF'
name: ianpf/regles-ia
description: "IA-N : les alertes des regles ecrites par l'IA informent seulement, jamais de bannissement"
whitelist:
  reason: "regle de l'IA : information seulement"
  expression:
    - "evt.Line.Raw matches '\"signature_id\":9901[0-9]{3}[,}]'"
    - "evt.Line.Raw matches '\"signature\":\"IA-N IA'"
EOF
# audit interne DUR-3 + D12-bis (décision du 09/12) : essais de mots de passe SSH sur la box surveillés MÊME depuis le
# réseau local. Liste blanche du hub (plages privées, crowdsecurity/whitelists) remplacée : boucle locale toujours
# exemptée ; plages privées exemptées pour tout SAUF les journaux sshd. Une adresse PRIVÉE n'est JAMAIS bannie : le
# profil « ianpf_ssh_reseau_local » produit une décision « ssh-local » (15 min) que le videur ignore ; ianpf-ssh-local
# (minuteur, 15 s) en fait un blocage du SEUL port 22 (ensembles ssh_bloque4/6) + évènement. Internet : bannissement
# complet (profil par défaut). Zone d'administration (POSTES_ADMIN, ADMIN_DEPUIS) : liste blanche tenue par
# ianpf-ssh-local, jamais bannie. Fonctions du profil (IpInRange, decisions de type libre) : à prouver au banc (1.4.6).
# (collection crowdsecurity/sshd : posée plus haut avec ianpf/base)
cscli parsers remove crowdsecurity/whitelists --force >/dev/null 2>&1 || true
cat > /etc/crowdsec/parsers/s02-enrich/ianpf-boucle-locale.yaml <<'EOF'
name: ianpf/boucle-locale
description: "IA-N : la box elle-meme (boucle locale) n'est jamais bannie"
whitelist:
  reason: "boucle locale"
  ip: ["::1"]
  cidr: ["127.0.0.0/8"]
EOF
cat > /etc/crowdsec/parsers/s02-enrich/ianpf-reseau-local.yaml <<'EOF'
name: ianpf/reseau-local
description: "IA-N : reseau local jamais banni ; seuls les essais SSH sur la box sont suivis (audit DUR-3, D12-bis)"
filter: "evt.Meta.service != 'ssh'"
whitelist:
  reason: "reseau local (hors SSH de la box)"
  cidr: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"]
EOF
# profil placé EN TÊTE (on_success: break) ; remplacé s'il existe déjà (ancienne version « ban 15m » comprise)
if [ -f /etc/crowdsec/profiles.yaml ]; then
  sauve /etc/crowdsec/profiles.yaml
  python3 -I - /etc/crowdsec/profiles.yaml <<'PY'
import os, sys
p = sys.argv[1]
docs = open(p, encoding="utf-8").read().split("\n---")
garde = [d for d in docs if d.strip() and "name: ianpf_ssh_reseau_local" not in d]
profil = """name: ianpf_ssh_reseau_local
filters:
  - Alert.Remediation == true && Alert.GetScope() == "Ip" && (IpInRange(Alert.GetValue(), "10.0.0.0/8") || IpInRange(Alert.GetValue(), "172.16.0.0/12") || IpInRange(Alert.GetValue(), "192.168.0.0/16") || IpInRange(Alert.GetValue(), "100.64.0.0/10") || IpInRange(Alert.GetValue(), "fc00::/7") || IpInRange(Alert.GetValue(), "fe80::/10"))
decisions:
  - type: ssh-local
    duration: 15m
on_success: break"""
open(p + ".nouveau", "w", encoding="utf-8").write("\n---\n".join([profil] + [d.strip("\n") for d in garde]) + "\n")
os.replace(p + ".nouveau", p)
PY
fi
# journaux sshd lus par CrowdSec : auth.log (rsyslog) ; sans rsyslog (Debian 13), lecture du journal systemd
if [ ! -e /var/log/auth.log ]; then
  printf 'source: journalctl\njournalctl_filter:\n  - "_SYSTEMD_UNIT=ssh.service"\nlabels:\n  type: syslog\n' > /etc/crowdsec/acquis.d/ianpf-ssh.yaml
fi
/opt/ianpf/bin/ianpf-ssh-local >/dev/null 2>&1 || true   # liste blanche de la zone d'administration
# D-CAPI-1 : choix enregistré posé (défaut : CAPI désactivée par /etc/crowdsec/config.yaml.local, réversible) ;
# aucun enregistrement ici ; online_api_credentials.yaml jamais supprimé
/opt/ianpf/bin/ianpf-crowdsec-capi appliquer --sans-relance || echo "  !! partage CrowdSec : choix non appliqué"
crowdsec -t >/dev/null 2>&1 || echo "  !! configuration CrowdSec refusée par « crowdsec -t » : vérifier les fichiers ianpf-*.yaml"
# VIDEUR-CLE (0.4.1, 20/12/2026, vu sur machine neuve) : apt configure le videur AVANT crowdsec quand les deux sont posés
# dans le même appel ; son script « cscli bouncers add » échoue (pas encore de /etc/crowdsec/config.yaml) et laisse
# « api_key: <API_KEY> » : le videur ne démarrait jamais, aucune décision CrowdSec n'était appliquée. Clé créée ici si
# aucune n'est posée (fichier .local, root seul) ; une clé déjà présente n'est jamais remplacée.
V_YAML=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
if [ -e "$V_YAML" ] && ! grep -qsE '^api_key: *"?[A-Za-z0-9+/=_-]{16,}' "$V_YAML" "$V_YAML.local"; then
  V_CLE=$(cscli -oraw bouncers add "ianpf-videur-$(date +%s)" 2>/dev/null || true)
  if [[ $V_CLE =~ ^[A-Za-z0-9+/=_-]{16,}$ ]]; then
    ( umask 077; printf 'api_key: %s\n' "$V_CLE" > "$V_YAML.local" ); echo "  videur CrowdSec : clé de l'API locale créée"
  else
    echo "  !! videur CrowdSec : aucune clé créée (cscli bouncers add) : les décisions CrowdSec ne seront pas appliquées" >&2
  fi
  unset V_CLE
fi
if [ -e /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml ]; then
  sauve /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
  # D12-bis : le videur n'applique QUE les bannissements ; « ssh-local » (poste interne) est traité par ianpf-ssh-local
  # Passage 6 (09/12/2026) : le fichier de l'éditeur finit SANS saut de ligne (« listen_port: 60601 ») ; l'ancien
  # « printf >> » collait « supported_decisions_types: » à cette ligne -> videur 0.0.38 refusé (« [51:16] mapping value
  # is not allowed »). Réécriture par ligne (bin/ianpf-videur-conf, réparation comprise), puis « -t » du videur.
  /opt/ianpf/bin/ianpf-videur-conf /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml --origine installation \
    || echo "  !! videur CrowdSec : configuration refusée, fichier d'avant remis (voir ci-dessus)" >&2
fi
# audit interne DUR-1 : identifiants des API CrowdSec (locale et centrale) root seul ; une mise à jour du paquet peut
# les recréer en 0644 : ianpf-action les remet en 0600 chaque minute (reparer_droits)
for f in /etc/crowdsec/local_api_credentials.yaml /etc/crowdsec/online_api_credentials.yaml \
         /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local; do
  if [ -f "$f" ] && [ ! -L "$f" ]; then chown root:root "$f"; chmod 600 "$f"; fi
done
# audit interne FIL-4 : le videur n'accroche que « input » (la box seule) ; après chacun de ses démarrages, la chaîne
# « ianpf_transit » (crochet forward, trafic ponté ou routé) est reposée dans ses tables par ianpf-pare-feu
# Passage 7 (09/12/2026) : ce bloc écrivait « ianpf.conf », le MÊME fichier que l'unité posée à l'étape 5 (espace
# réseau de la box : NetworkNamespacePath + dépendances) -> écrasé : videur dans l'espace de l'HÔTE, API locale
# (127.0.0.1:8080 dans rp-box) injoignable, table nft côté hôte. Fichier à part, l'unité d'espace réseau est gardée.
mkdir -p /etc/systemd/system/crowdsec-firewall-bouncer.service.d
printf '[Service]\nExecStartPost=-/opt/ianpf/bin/ianpf-pare-feu --crowdsec\n' \
  > /etc/systemd/system/crowdsec-firewall-bouncer.service.d/ianpf-transit.conf
# (box déjà touchée : « ianpf.conf » est réécrit à chaque installation par la boucle de l'étape 5)
systemctl daemon-reload 2>/dev/null || true
# DÉBANNIR ET PPA (09/12/2026) : une mise à jour AUTOMATIQUE (unattended-upgrades, dépôts PPA et packagecloud ci-dessus)
# de suricata ou de crowdsec ne doit plus casser nos droits ni nos règles (passage 10, 16:59 : /var/lib/suricata refermé,
# 5 règles chargées). (1) après CHAQUE passage de dpkg : ianpf-apres-paquets (dossier des règles, Suricata de l'éditeur
# arrêté, acquisition, videur, hub ianpf/base, identifiants ; relances si besoin ; journal) ; (2) les mises à jour
# automatiques héritent de CROWDSEC_SETUP_UNATTENDED_DISABLE (pas de « cscli setup unattended » : hub et données de tiers)
printf 'DPkg::Post-Invoke { "if [ -x /opt/ianpf/bin/ianpf-apres-paquets ]; then timeout 600 /opt/ianpf/bin/ianpf-apres-paquets || true; fi"; };\n' \
  > /etc/apt/apt.conf.d/99ianpf-apres-paquets
mkdir -p /etc/systemd/system/apt-daily-upgrade.service.d
printf '[Service]\nEnvironment=CROWDSEC_SETUP_UNATTENDED_DISABLE=1\n' > /etc/systemd/system/apt-daily-upgrade.service.d/ianpf-crowdsec.conf
systemctl daemon-reload 2>/dev/null || true
# audit interne FIL-9 : nftables.service (« flush ruleset » au démarrage ou à la main) viderait tout le pare-feu
systemctl mask nftables.service >/dev/null 2>&1 || true

echo "== 7/7 Démarrage"
# HTTPS : UNE paire clé / certificat PAR SERVICE (10 ans, P-256), chacune lisible par son seul service :
# interface (tls/, groupe ianpf-ui), récepteur des postes (tls-postes/, LoadCredential), portail VPN (tls-vpn/,
# LoadCredential). Créées si absentes ; box déjà en service avec des postes appairés : paire des postes héritée
# (même empreinte, aucun poste isolé), à séparer par « ianpf-certificats --separer-postes » puis ré-appairage.
/opt/ianpf/bin/ianpf-certificats --adresse "$BOX_IP" || { echo "certificats TLS impossibles" >&2; exit 1; }
# aucun mot de passe par défaut : un code d'installation à usage unique ouvre l'assistant
if [ ! -e /etc/ianpf/admin.json ] && [ ! -s /etc/ianpf/code-installation ]; then
  CODE=$(python3 -c "import secrets; print(''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(12)))")
  [ ${#CODE} -eq 12 ] || { echo "génération du code impossible" >&2; exit 1; }
  ( umask 077; echo "$CODE" > /etc/ianpf/code-installation )
fi
# interface (ianpf-ui) : groupe ianpf-ui + setgid sur /etc/ianpf, ianpf.conf et clé TLS lisibles par le groupe,
# admin.json / ia.json / code d'installation root 0600, dépôt des mises à jour à ianpf-ui (même code que le service)
python3 -I -B /opt/ianpf/agent/ianpf_action.py --droits || echo "  !! droits de l'interface non appliqués"
# droits attendus sur /etc/ianpf (passage 8 : dossier remis en 0755 sans setgid, carte mail en root:root) :
# droits remis une dernière fois puis CONTRÔLÉS ; une dérive fait échouer l'installation (code 3)
verif_droits_fin() {
  python3 -I -B /opt/ianpf/agent/ianpf_action.py --droits >/dev/null 2>&1 || true
  if ! bash /opt/ianpf/bin/ianpf-verif-droits > /var/log/ianpf/droits-installation.txt 2>&1; then
    grep '^DERIVE' /var/log/ianpf/droits-installation.txt | sed 's/^/  !! /'
    echo "  !! droits de /etc/ianpf NON conformes (/var/log/ianpf/droits-installation.txt) : installation en échec"
    exit 3
  fi
}
# audit interne DUR-3 : SSH de la box durci (10-ianpf.conf toujours ; « clés seules » seulement si personne n'est coupé) ;
# « sshd -t » avant tout rechargement, retour à l'état d'avant s'il échoue. Au banc : sshd du serveur, jamais touché.
if [ "$MODE" = production ]; then
  /opt/ianpf/bin/ianpf-ssh-durcir || echo "  !! durcissement SSH non appliqué (configuration sshd d'avant conservée)"
fi
# brique Système : 11 unités écrites (aucune activée : « appliquer » le fait quand une fonction est activée)
python3 -I -B /opt/ianpf/agent/ianpf_systeme.py installer-unites >/dev/null || echo "  !! unités Système non posées"
# Z-B1 (vérification de c287570) : unités écrites APRÈS le premier masquage (ianpf-systeme-*, syslog, snmpd, ddns,
# certificat, rapport@) masquées elles aussi dès l'installation neuve (idempotent : bloc marqué)
python3 -I "$SRC/bin/ianpf-masquer-verrous" --creer $UNITS/ianpf-*.service \
  || echo "ATTENTION : verrous de la box non masqués dans les unités Système (ianpf-masquer-verrous)" >&2
systemctl daemon-reload
systemctl daemon-reload
/opt/ianpf/bin/ianpf-sauvegardes init || echo "  !! sauvegardes : init ratee (voir SAUVEGARDE_DISQUE)"
# heure : la box sert l'heure au reseau local (cameras, objets)
# (BOX_RESEAU + réseaux des zones du mode routeur : même fichier que celui récrit par ianpf-unbound-conf
#  à chaque démarrage du DNS, donc après chaque changement de zones)
if [ "$MODE" = production ]; then
  mkdir -p /etc/chrony/conf.d
  IANPF_CHRONY_SEUL=oui /opt/ianpf/bin/ianpf-unbound-conf || echo "allow $BOX_RESEAU" > /etc/chrony/conf.d/ianpf.conf
  systemctl restart chrony || true
fi
# Nouvelles briques : chacune démarre « vide » (désactivée) tant que l'administrateur ne l'a pas réglée :
# ianpf-wan (mode pont : simple relecture de reseau.json), ianpf-dhcp (condition non remplie sans le marqueur
# « actif »), ianpf-qos (« actif » : false = rien de posé), ianpf-postes-* (aucun poste inscrit), ianpf-adresses
# (veille passive), ianpf-categories (catégories de sécurité par défaut de categories.json, journal nominatif coupé).
LISTE="ianpf-ecran.path ianpf-pare-feu ianpf-wan ianpf-vpn ianpf-vpn-portail ianpf-unbound ianpf-suricata ianpf-agent ianpf-inventaire ianpf-action ianpf-ui ianpf-ia clamav-daemon redis-server rspamd postfix crowdsec crowdsec-firewall-bouncer ianpf-listes.timer"
LISTE="$LISTE ianpf-portail ianpf-maj-auto.path ianpf-maj-reprise ianpf-ssh-local.timer ianpf-switch-entretien.timer ianpf-switch-garde.path ianpf-stats.timer ianpf-sauvegardes-montage ianpf-sauvegardes-smb ianpf-sauvegardes.timer"
LISTE="$LISTE ianpf-adresses ianpf-dhcp ianpf-postes-recepteur ianpf-postes-surveillant ianpf-qos ianpf-regles.timer"
LISTE="$LISTE ianpf-categories ianpf-blocage ianpf-categories-horaires.timer ianpf-categories-maj.timer"
# 2e passe : pays (politique vide = aucune table ; la base n'est téléchargée que si un pays est choisi),
# nettoyeur mail (aucune connexion sans boîte reliée). VPN : ianpf-vpn-portail plus haut. Système : rien
# d'activé ici (fonctions coupées par défaut ; ianpf-systeme-appliquer est lancé plus bas si un réglage existe).
LISTE="$LISTE ianpf-pays ianpf-pays-maj.timer ianpf-courrier ianpf-inspection-garde.timer ianpf-inspection-gel.timer ianpf-antivirus-garde.timer"
LISTE="$LISTE ianpf-verif-droits.timer"   # AC-M1 (vérification de a68fa54) : contrôle quotidien des droits
[ -n "${NETNS:-}" ] && LISTE="ianpf-banc ianpf-banc-machines $LISTE"
ecran() {   # écran de la box : adresse, empreinte et code de mise en service (tant que la box n'est pas mise en service)
  EMPREINTE=$(openssl x509 -in /etc/ianpf/tls/cert.pem -noout -fingerprint -sha256 | cut -d= -f2)
  mkdir -p /etc/issue.d
  # revue de sécurité n° 26 (16/12) : fichier créé FERMÉ (umask 077) ; avant, lisible par tous jusqu'au chmod qui suit
  ( umask 077; {
    echo "IA-N Pare-feu — https://$UI_ECOUTE:$UI_PORT"
    echo "Empreinte du certificat : $EMPREINTE"
    if [ -s /etc/ianpf/code-installation ]; then echo "Code de mise en service : $(cat /etc/ianpf/code-installation)"; fi
    echo
  } > /etc/issue.d/ianpf.issue )
  chmod 600 /etc/issue.d/ianpf.issue   # audit interne AUT-6 : le code n'est lisible que par root (agetty tourne en root)
  echo "Empreinte du certificat (à comparer avec celle du navigateur) : $EMPREINTE"
  [ -s /etc/ianpf/code-installation ] && echo "Code d'installation (à usage unique, aussi affiché sur l'écran de la box) : $(cat /etc/ianpf/code-installation)"
  return 0
}
if [ $MODE = production ] && ! ip link show br0 >/dev/null 2>&1; then
  echo "Production préparée. Le pont n'est PAS actif : rien n'a changé sur le réseau."
  ecran
  echo "Le jour du branchement : sudo /opt/ianpf/bin/ianpf-activer-pont"
  for s in $LISTE; do systemctl enable $s >/dev/null 2>&1; done
  verif_droits_fin
  exit 0
fi
# LISTES (passage 13, 10/12/2026) : une minuterie « Persistent=true » (re)démarrée RATTRAPE l'échéance manquée et lance
# son service tout de suite (ianpf-listes au banc, 03:36:25 : 127 450 domaines et ET Open téléchargés hors de la box ;
# ianpf-stats au passage 11b). Cas général : avant (re)démarrage, la date du dernier passage (fichier « stamp » de
# systemd) est mise à maintenant ; la minuterie part à sa prochaine échéance, jamais à l'installation. Une première
# exécution voulue est lancée explicitement (listes : plus bas).
minuterie_sans_rattrapage() {   # <unité .timer>
  grep -qs '^Persistent=true' "$UNITS/$1" || return 0
  mkdir -p /var/lib/systemd/timers && touch "/var/lib/systemd/timers/stamp-$1"
}
# MINUTERIES-BANC (10/12/2026) : au banc, les minuteries qui TÉLÉCHARGENT ne sont jamais activées ni démarrées (la fin
# de batterie les « reprenait » : ianpf-listes a téléchargé pour de vrai le 08/12 et le 09/12, hors de toute garde)
TELECHARGE_MINUTERIES="ianpf-listes.timer ianpf-categories-maj.timer ianpf-pays-maj.timer"
case "$MODE" in banc)
  for s in $TELECHARGE_MINUTERIES; do
    LISTE=$(echo " $LISTE " | sed "s/ $s / /; s/^ *//; s/ *\$//")
    systemctl disable --now $s >/dev/null 2>&1; echo "  banc : $s ni activée ni démarrée (téléchargement)"
  done ;;
esac
# PREMIERE-LISTES (19/12/2026) : premier téléchargement à venir (hors banc, listes jamais téléchargées) : marque posée
# AVANT la relance d'Unbound ci-dessous, qui recalcule l'état du filtrage DNS (« attente », pas de feu rouge)
if [ "$MODE" != banc ] && [ ! -s /var/lib/ianpf/listes-maj ]; then date +%s > /var/lib/ianpf/listes-premiere; fi
for s in $LISTE; do
  systemctl enable $s >/dev/null 2>&1
  case $s in *.timer) minuterie_sans_rattrapage "$s" ;; esac
  case $s in
    # le banc n'est jamais démonté sous des services actifs (évite un blocage du noyau)
    ianpf-banc|ianpf-banc-machines) systemctl is-active -q $s || systemctl start $s || echo "  !! $s ne démarre pas"
      # AC-M3 (vérification de a68fa54) : banc monté avant : partages du banc sortis de /var/lib/ianpf (relance unique)
      [ $s = ianpf-banc-machines ] && { bash /opt/ianpf/banc/machines.sh migrer || echo "  !! partages du banc non déplacés"; } ;;
    # P16-IMAP (10/12/2026) : au banc (--banc), le nettoyeur n'est JAMAIS (re)démarré par l'installation : une vraie
    # boîte mail peut y être reliée (D-COURRIER-BANC = a). Activé seulement, comme chez un client ; rien d'autre ne
    # change hors banc (relancé, sauf suspendu par l'administrateur).
    ianpf-courrier) if [ "$COURRIER_SUSPENDU" = oui ]; then echo "  ianpf-courrier : suspendu avant l'installation, laissé suspendu"
                    elif [ "$MODE" = banc ]; then echo "  banc : ianpf-courrier ni démarré ni relancé (aucun accès à une vraie boîte mail)"
                    else systemctl restart $s || echo "  !! $s ne démarre pas"; fi ;;
    # passage 11b : l'installation ne démarre JAMAIS les compteurs anonymes (un minuteur relancé avec Persistent=true
    # rattrape l'échéance et lance le service tout de suite). Minuteur activé seulement : il part au démarrage
    # suivant, ou quand l'administrateur dit « oui » (ianpf-action) ; un minuteur déjà actif le reste.
    ianpf-stats.timer) : ;;
    *) systemctl restart $s || echo "  !! $s ne démarre pas" ;;
  esac
done
trap - EXIT   # étape 7 : rspamd relancé par LISTE
# MINUTERIES-BANC : crowdsec-hubupdate.timer (paquet CrowdSec, activé par son postinst à chaque configuration) tourne
# dans l'espace de l'HÔTE ; au banc il a téléchargé le 10/12 à 00:00:29 hors de toute garde : désactivé et arrêté au
# banc. Chez un client (hôte = box) il reste : mise à jour quotidienne du hub limité à ianpf/base, déclarée dans la
# notice (§ 11, sources tierces) avec la commande pour le couper.
case "$MODE" in banc)
  systemctl disable --now crowdsec-hubupdate.timer >/dev/null 2>&1 || true
  echo "  banc : crowdsec-hubupdate.timer désactivé (téléchargement du hub)" ;;
esac
systemctl restart crowdsec-firewall-bouncer 2>/dev/null || true
# filtrage web : premier téléchargement des listes UTILISÉES, en tâche de fond (le minuteur reprend sinon)
systemctl start --no-block ianpf-categories-maj.service 2>/dev/null || true
# LISTES (passage 13, 10/12/2026) : première mise à jour des listes et signatures, EXPLICITE et journalisée, dans
# l'espace réseau de la box (unité ianpf-listes), chez un client seulement et seulement si les listes manquent ou ont
# plus de 20 h : la protection est complète quelques minutes après l'installation. Au banc : jamais (pas d'Internet,
# jeu de référence remis par la batterie).
if [ "$MODE" = banc ]; then
  echo "  banc : listes et signatures NON téléchargées (jeu de référence ; aucune minuterie lancée)"
elif [ ! -s /var/lib/ianpf/listes-maj ] || [ -n "$(find /var/lib/ianpf/listes-maj -mmin +1200 2>/dev/null)" ]; then
  systemctl start --no-block ianpf-listes.service 2>/dev/null \
    && echo "  première mise à jour des listes et signatures lancée (journal : journalctl -u ianpf-listes)"
fi
# brique Système : réinstallation ou mise à jour = les fonctions déjà actives sont remises
[ -e /etc/ianpf/systeme.json ] && { systemctl start ianpf-systeme-appliquer.service || echo "  !! ianpf-systeme-appliquer en échec"; }
sleep 2
verif_droits_fin
echo "IA-N Pare-feu installé (mode $MODE)."
echo "Interface : https://$UI_ECOUTE:$UI_PORT  (première visite : assistant de mise en service)"
ecran
