#!/bin/bash
# Essai local (sans banc, compte sans droits, aucun réseau) des décisions D-INSTALL-1 et D-INSTALL-3 (09/12/2026) :
#   D-INSTALL-1 : install.sh ne télécharge rien d'Ubuntu (apt_sans_ubuntu : simulation « apt-get --print-uris », ARRÊT
#                 avec message si un .deb viendrait d'Ubuntu ; relecture des index source par source ; aucun update global)
#   D-INSTALL-3 : ianpf-signatures (ET Open, ClamAV) échoue sans bloquer : signatures présentes gardées, évènement
#                 « listes non à jour depuis <dernier succès> », code 0, aucun service arrêté ni rechargé.
# Usage : bash banc/essai-installation-hors-ligne.sh      (Linux ou WSL ; python3)
# Licence : GPL-3.0-or-later
set -u
SRC=$(cd "$(dirname "$0")/.." && pwd)
# compte SANS droits (sous root hors banc, ianpf-signatures ignore les chemins d'essai : c'est voulu)
if [ "$(id -u)" = 0 ]; then
  C=$(mktemp -d); chmod 755 "$C"; cp "$0" "$C/e.sh"; mkdir -p "$C/bin"; cp "$SRC/install.sh" "$C/"; cp "$SRC/bin/ianpf-signatures" "$C/bin/"; cp -r "$SRC/regles" "$C/"
  chmod -R a+rX "$C"; setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp ESSAI_SRC="$C" bash "$C/e.sh" "$@"; rc=$?; rm -rf "$C"; exit $rc
fi
SRC=${ESSAI_SRC:-$SRC}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; [ -f "$T/sortie" ] && sed 's/^/     /' "$T/sortie" | head -6; fi; }
sed 's/\r$//' "$SRC/install.sh" > "$T/install.sh"
sed 's/\r$//' "$SRC/bin/ianpf-signatures" > "$T/ianpf-signatures"

# ---------------------------------------------------------------- D-INSTALL-1 : texte d'install.sh
I=$T/install.sh
c=$(grep -E '^[^#]*apt-get (-[a-z]+ )*(update|upgrade|dist-upgrade|full-upgrade)' "$I" | grep -vc '^[[:space:]]*echo ')
u=$(grep -cE '^[^#]*apt-get update -q -o Dir::Etc::sourcelist="\$1" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0' "$I")
v "install.sh : un seul « apt-get update », source par source (Dir::Etc::sourcelist, sourceparts=-, List-Cleanup=0), aucune mise à niveau ($c ligne(s))" $([ "$c" = 1 ] && [ "$u" = 1 ]; echo $?)
d=$(grep -E '^[^#]*apt-get install' "$I" | grep -v '^[[:space:]]*echo ' | grep -v -- '--print-uris' | grep -vcE 'apt-get install -y -q --no-install-recommends "\$@" >/dev/null( 2> >\(sans_bruit_pk\))?$')
v "install.sh : tout « apt-get install » passe par apt_sans_ubuntu ($d appel(s) direct(s))" $([ "$d" = 0 ]; echo $?)
# LISTES (passage 13) : install.sh ne télécharge plus rien lui-même ; ET Open et ClamAV passent par ianpf-signatures,
# DANS l'unité ianpf-listes (espace réseau de la box), lancée explicitement et journalisée chez un client, jamais au banc.
# Même exigence qu'avant : jamais suricata-update ni freshclam en direct ; ianpf-signatures suricata/clamav nulle part
# ailleurs que dans l'ExecStart de l'unité ; au banc rien n'est lancé ; chez un client, lancement explicite journalisé.
hors_unite=$(grep -nE '/opt/ianpf/bin/ianpf-signatures (suricata|clamav)' "$I" | grep -v "ExecStart=/bin/sh -c '/opt/ianpf/bin/ianpf-signatures suricata; /opt/ianpf/bin/ianpf-signatures clamav; " | grep -vc ':[[:space:]]*#')
prem=$(awk '/^if \[ "\$MODE" = banc \]; then$/{f=1} f{print} f&&/^fi$/{exit}' "$I")
grep -q "ExecStart=/bin/sh -c '/opt/ianpf/bin/ianpf-signatures suricata; /opt/ianpf/bin/ianpf-signatures clamav; " "$I" \
  && [ "$hors_unite" = 0 ] \
  && ! grep -qE '(^[[:space:]]*|[;&|][[:space:]]*|timeout [0-9]+ )(suricata-update|freshclam)( |$)' "$I" \
  && [ "$(sed -n '2p' <<<"$prem")" = '  echo "  banc : listes et signatures NON téléchargées (jeu de référence ; aucune minuterie lancée)"' ] \
  && grep -q '^elif ' <<<"$prem" && grep -q '^  systemctl start --no-block ianpf-listes.service' <<<"$prem" \
  && grep -q 'journalctl -u ianpf-listes' <<<"$prem" && [ "$(grep -c 'systemctl start' <<<"$prem")" = 1 ]
v "install.sh : ET Open et ClamAV par ianpf-signatures seulement, dans l'unité ianpf-listes (jamais suricata-update / freshclam en direct ; banc : rien ; client : lancement explicite journalisé)" $? "hors unité : $hors_unite"
grep -q "ExecStart=/bin/sh -c '/opt/ianpf/bin/ianpf-signatures suricata; /opt/ianpf/bin/ianpf-signatures clamav; /opt/ianpf/bin/ianpf-listes; " "$I"
v "ianpf-listes.service : signatures puis listes, chacune sans bloquer la suivante" $?

# ---------------------------------------------------------------- D-INSTALL-1 : apt_sans_ubuntu (faux apt-get)
{ grep -E '^sans_bruit_pk\(\) \{.*\}$' "$I"   # P29 : filtre de la seule ligne PackageKit attendue (stderr d'apt)
  awk '/^HOTES_EDITEURS=/{g=1} g{print} g&&/^apt_update_source\(\)/{f=1} f&&/^}/{exit}' "$I"; } > "$T/aide.sh"
mkdir -p "$T/fauxbin"
cat > "$T/fauxbin/apt-get" <<'EOF'
#!/bin/bash
echo "$*" >> "$APPELS"
case " $* " in
  *" --print-uris "*) case "$SCENARIO" in
      monde)   # P19 : $MONDE = « paquet installé(ii|non) nouvelle_version(oui|non) hôte [entraînés…] » ; un paquet nommé
               # est téléchargé s'il est absent OU installé avec un candidat plus récent (comportement d'apt-get install)
               deb() { echo "'http://$2/pool/$1_9.9_amd64.deb' $1_9.9_amd64.deb 1 SHA512:x"; }
               for p in $*; do case $p in -*|*=*|install) continue ;; esac
                 l=$(awk -v p="$p" '$1 == p' "$MONDE")
                 [ -n "$l" ] || { echo "E: Unable to locate package $p"; exit 100; }
                 set -- $l
                 if [ "$2" != ii ] || [ "$3" = oui ]; then deb "$1" "$4"; shift 4
                   for q in "$@"; do lq=$(awk -v p="$q" '$1 == p' "$MONDE"); set -- $lq
                     if [ "$2" != ii ] || [ "$3" = oui ]; then deb "$1" "$4"; fi; done; fi
               done | sort -u ;;
      ubuntu)  echo "'http://archive.ubuntu.com/ubuntu/pool/main/h/hping3/hping3_3.a2.ds2-10_amd64.deb' hping3_3.a2.ds2-10_amd64.deb 1 SHA512:x"
               echo "'https://packagecloud.io/crowdsec/crowdsec/any/pool/main/c/crowdsec/crowdsec_1.6_amd64.deb' crowdsec_1.6_amd64.deb 1 SHA512:x" ;;
      editeurs) echo "'https://packagecloud.io/crowdsec/crowdsec/any/pool/main/c/crowdsec/crowdsec_1.6_amd64.deb' crowdsec_1.6_amd64.deb 1 SHA512:x"
               echo "'https://rspamd.com/apt-stable/pool/main/r/rspamd/rspamd_3.9_amd64.deb' rspamd_3.9_amd64.deb 1 SHA512:x" ;;
      introuvable) echo "E: Unable to locate package paquet-absent"; exit 100 ;;
      rien) ;;
    esac ;;
esac
exit 0
EOF
chmod +x "$T/fauxbin/apt-get"
# P19 : faux dpkg-query (« ii » pour les paquets de $INSTALLES ; rien sinon) : l'essai ne dépend plus de la machine
cat > "$T/fauxbin/dpkg-query" <<'EOF'
#!/bin/bash
p=${*: -1}; case " ${INSTALLES:-} " in *" $p "*) printf 'ii ' ;; *) exit 1 ;; esac
EOF
chmod +x "$T/fauxbin/dpkg-query"
essai_apt() {   # <scénario> <mode> <paquets…> ; écrit $T/sortie, renvoie le code
  : > "$T/appels"
  ( export PATH="$T/fauxbin:$PATH" APPELS="$T/appels" SCENARIO=$1; set -euo pipefail; . "$T/aide.sh"; shift; apt_sans_ubuntu "$@" ) > "$T/sortie" 2>&1
}
installe() { grep -v -- '--print-uris' "$T/appels" | grep -q '^install '; }
essai_apt ubuntu obligatoire crowdsec hping3; rc=$?
v "dépendance Ubuntu manquante : ARRÊT, rien d'installé, message avec la commande à lancer à part" \
  $([ $rc != 0 ] && ! installe && grep -q "paquets d'Ubuntu absents de la machine : hping3" "$T/sortie" && grep -q 'sudo apt-get install --no-install-recommends hping3' "$T/sortie"; echo $?)
essai_apt introuvable obligatoire paquet-absent; rc=$?
v "paquet absent des listes locales : ARRÊT, aucune mise à jour d'Ubuntu tentée" \
  $([ $rc != 0 ] && ! installe && ! grep -q '^update' "$T/appels" && grep -q 'ne met PAS Ubuntu à jour' "$T/sortie"; echo $?)
essai_apt editeurs obligatoire -o Dpkg::Options::=--force-confold crowdsec rspamd; rc=$?
v "paquets des seuls dépôts des éditeurs : installés" $([ $rc = 0 ] && installe; echo $?)
essai_apt rien obligatoire curl gnupg; rc=$?
v "paquets déjà présents (aucun téléchargement) : installation sans réseau" $([ $rc = 0 ] && installe; echo $?)
essai_apt ubuntu facultatif python3-weasyprint; rc=$?
v "facultatif venant d'Ubuntu : sauté sans erreur, rien d'installé" $([ $rc = 0 ] && ! installe && grep -q 'facultatif, non installé' "$T/sortie"; echo $?)
# P19 (passage 19, 11/12/2026) : gnupg 2.4.8-4ubuntu3.1 INSTALLÉ, candidat 2.4.8-4ubuntu3.2 dans resolute-updates (index
# relu par l'hôte) : l'ancien code déclarait « paquets d'Ubuntu absents de la machine : dirmngr gnupg … » et ARRÊTAIT.
U=fr.archive.ubuntu.com/ubuntu; GPG="dirmngr gnupg-l10n gnupg-utils gpg gpg-agent gpgconf gpgsm gpg-wks-client"
{ echo "gnupg ii oui $U $GPG"; for p in $GPG; do echo "$p ii oui $U"; done
  echo "curl ii non $U"; echo "ca-certificates ii non $U"; echo "hping3 non non $U libpcap0.8t64"
  echo "libpcap0.8t64 ii oui $U"; echo "nmap non non $U"; echo "crowdsec ii oui packagecloud.io"; } > "$T/monde"
essai_monde() { INSTALLES=$1 MONDE=$T/monde essai_apt monde "${@:2}"; }
essai_monde "curl ca-certificates gnupg $GPG" obligatoire curl gnupg ca-certificates; rc=$?
v "P19 : gnupg installé, version plus récente dans l'index d'Ubuntu : ni ARRÊT, ni « absent », ni mise à niveau (rien téléchargé)" \
  $([ $rc = 0 ] && ! grep -q 'absents de la machine' "$T/sortie" && ! grep -v -- '--print-uris' "$T/appels" | grep -qw gnupg; echo $?) \
  "rc=$rc $(grep -v -- '--print-uris' "$T/appels" | tr '\n' ';')"
essai_monde "curl ca-certificates" obligatoire curl gnupg ca-certificates; rc=$?
v "P19 : gnupg RÉELLEMENT non installé : ARRÊT « absents de la machine : gnupg … », rien d'installé" \
  $([ $rc != 0 ] && ! installe && grep -q "absents de la machine : .*gnupg" "$T/sortie"; echo $?)
essai_monde "curl libpcap0.8t64" obligatoire hping3; rc=$?
v "P19 : paquet absent dont une dépendance INSTALLÉE devrait être mise à niveau : ARRÊT, dépendance dite « à mettre à niveau », jamais « absente »" \
  $([ $rc != 0 ] && ! installe && grep -q "absents de la machine : hping3 \$" "$T/sortie" && grep -q 'METTRE À NIVEAU pour hping3 : libpcap0.8t64' "$T/sortie"; echo $?)
essai_monde "crowdsec" obligatoire crowdsec; rc=$?
v "P19 : paquet installé dont la nouvelle version vient d'un dépôt d'éditeur épinglé : toujours mis à jour" \
  $([ $rc = 0 ] && grep -v -- '--print-uris' "$T/appels" | grep -qw crowdsec; echo $?)
essai_monde "gnupg $GPG" facultatif gnupg nmap; rc=$?
v "P19 : facultatif : paquet installé gardé, paquet absent d'Ubuntu sauté, rien d'installé depuis Ubuntu" \
  $([ $rc = 0 ] && ! installe && grep -q 'facultatif, non installé : à télécharger depuis Ubuntu : nmap' "$T/sortie"; echo $?)
: > "$T/appels"
( export PATH="$T/fauxbin:$PATH" APPELS="$T/appels" SCENARIO=rien; . "$T/aide.sh"; apt_update_source /etc/apt/sources.list.d/ianpf-rspamd.sources )
grep -qx 'update -q -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ianpf-rspamd.sources -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0' "$T/appels"
v "relecture d'un dépôt : ce seul fichier .sources, sans sources.list.d, sans nettoyage des autres index" $?
# simulation avec le VRAI apt-get (--print-uris : rien n'est téléchargé ni installé ; sans droits)
if command -v apt-get >/dev/null && [ "$(id -u)" != 0 ]; then
  ( set -euo pipefail; . "$T/aide.sh"; apt_sans_ubuntu obligatoire paquet-ianpf-absent-xyz ) > "$T/sortie" 2>&1; rc=$?
  v "vrai apt-get (simulation --print-uris) : paquet introuvable = ARRÊT avec message" $([ $rc != 0 ] && grep -q 'dépendances introuvables' "$T/sortie"; echo $?)
fi

# ---------------------------------------------------------------- D-INSTALL-3 : ianpf-signatures
mkdir -p "$T/agent" "$T/sb" "$T/rules" "$T/clamav"
cat > "$T/agent/ianpf_commun.py" <<'EOF'
import json, os
def evenement(gravite, type_, machine, cle, auteur="agent", _regrouper=None, _cle_regroupement=None, **p):
    with open(os.environ["EVS"], "a", encoding="utf-8") as f:
        f.write(json.dumps({"g": gravite, "cle": cle, "auteur": auteur, "p": p}) + "\n")
EOF
cat > "$T/sb/suricata-update" <<'EOF'
#!/bin/bash
# passage 10 : ianpf-signatures fait écrire suricata-update dans un dossier TEMPORAIRE (-o) puis valide et pose
O=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && { O=$2; shift; }; shift; done
case "$SURI" in ok) echo "alert ip any any -> any any (msg:\"ET essai\"; sid:2000009; rev:2;)" > "${O:-$(dirname "$REGLES_ESSAI")}/suricata.rules"; exit 0 ;;
  vide) echo "alert ip any any -> any any (msg:\"SURICATA decodage\"; sid:2200001; rev:1;)" > "${O:-$(dirname "$REGLES_ESSAI")}/suricata.rules"; exit 0 ;;
  lent) sleep 30 ;;
  code0) echo "9/12/2026 -- 16:16:51 - <Error> -- Failed to fetch https://rules.emergingthreats.net/open/suricata-8.0.8/emerging.rules.tar.gz: <urlopen error [Errno -2] Name or service not known>" >&2; exit 0 ;;
  *) exit 1 ;; esac
EOF
cat > "$T/sb/freshclam" <<'EOF'
#!/bin/bash
[ "$FRESH" = ok ] && { touch "$CLAMDB_ESSAI/daily.cld"; exit 0; }; exit 1
EOF
cat > "$T/sb/systemctl" <<'EOF'
#!/bin/bash
echo "$*" >> "$SYSCTL"
[ "$1 $2" = "is-active --quiet" ] && [ "$FRESH_SERVICE" = actif ] && exit 0
case "$1" in stop|restart|reload|kill|disable) exit 0 ;; esac
exit 3
EOF
chmod +x "$T/sb/"*
sig() {   # lance ianpf-signatures avec les chemins d'essai ; code dans $T/rc
  env PATH="$T/sb:$PATH" IANPF_SIGNATURES_ETAT="$T/etat.json" IANPF_AGENT_DIR="$T/agent" IANPF_SURICATA_REGLES="$T/rules/suricata.rules" \
    IANPF_CLAMAV_DB="$T/clamav" IANPF_SIGNATURES_DELAI=2 IANPF_SIGNATURES_MIN_ET=1 IANPF_REGLES_REFERENCE="$T/ref" REGLES_ESSAI="$T/rules/suricata.rules" CLAMDB_ESSAI="$T/clamav" \
    EVS="$T/evs" SYSCTL="$T/sysctl" SURI=${SURI:-ko} FRESH=${FRESH:-ko} FRESH_SERVICE=${FRESH_SERVICE:-inactif} \
    bash "$T/ianpf-signatures" "$@" > "$T/sortie" 2>&1; echo $? > "$T/rc"; }
echo "alert ip any any -> any any (sid:9; rev:1;)" > "$T/rules/suricata.rules"
printf '{"suricata": {"dernier_succes": "2026-12-01T03:00:00"}}' > "$T/etat.json"
h0=$(sha256sum "$T/rules/suricata.rules" | cut -c1-64); : > "$T/evs"; : > "$T/sysctl"
SURI=ko sig suricata
v "ET Open injoignable : code 0, règles présentes gardées à l'octet" $([ "$(cat "$T/rc")" = 0 ] && [ "$(sha256sum "$T/rules/suricata.rules" | cut -c1-64)" = "$h0" ]; echo $?)
python3 -c 'import json,sys; e=[json.loads(l) for l in open(sys.argv[1])]; sys.exit(0 if any(x["cle"]=="msg.listes_non_a_jour" and x["p"]=={"source":"suricata","depuis":"2026-12-01T03:00:00","motif":"telechargement"} for x in e) else 1)' "$T/evs"
v "ET Open : évènement « listes non à jour depuis 2026-12-01T03:00:00 » (date du dernier succès conservée)" $?
python3 -c 'import json,sys; e=json.load(open(sys.argv[1]))["suricata"]; sys.exit(0 if e["dernier_succes"]=="2026-12-01T03:00:00" and e["dernier_echec"] else 1)' "$T/etat.json"
v "ET Open : dernier succès inchangé, échec daté dans l'état" $?
SURI=lent sig suricata
v "ET Open bloqué (éditeur muet) : coupé par le délai, code 0, évènement" $([ "$(cat "$T/rc")" = 0 ] && [ "$(grep -c listes_non_a_jour "$T/evs")" = 2 ]; echo $?)
SURI=code0 sig suricata
v "ET Open injoignable mais suricata-update rend 0 (constaté au banc) : échec reconnu, évènement" $([ "$(cat "$T/rc")" = 0 ] && [ "$(grep -c listes_non_a_jour "$T/evs")" = 3 ] && [ "$(sha256sum "$T/rules/suricata.rules" | cut -c1-64)" = "$h0" ]; echo $?)
SURI=ok sig suricata
python3 -c 'import json,sys; e=json.load(open(sys.argv[1]))["suricata"]; sys.exit(0 if e["dernier_succes"]>"2026-12-01T03:00:00" and e["dernier_echec"] is None else 1)' "$T/etat.json"
v "ET Open joignable : nouvelles règles, dernier succès avancé, pas d'évènement" $([ $? = 0 ] && [ "$(grep -c listes_non_a_jour "$T/evs")" = 3 ]; echo $?)
# passage 10 (09/12) : hors ligne, suricata-update a rendu 0 avec un fichier SANS règle ET (383 règles de décodage) qui
# a REMPLACÉ le jeu ET Open de la box ; Suricata tournait ensuite avec les seules règles maison
h1=$(sha256sum "$T/rules/suricata.rules" | cut -c1-64)
SURI=vide sig suricata
v "suricata-update rend 0 SANS aucune règle ET : rien remplacé (jeu ET gardé à l'octet), évènement"   $([ "$(cat "$T/rc")" = 0 ] && [ "$(sha256sum "$T/rules/suricata.rules" | cut -c1-64)" = "$h1" ] && [ "$(grep -c listes_non_a_jour "$T/evs")" = 4 ]; echo $?)
# box neuve hors ligne : jamais zéro règle -> jeu de RÉFÉRENCE embarqué posé (licence BSD d'ET), fichiers compagnons aussi
mkdir -p "$T/ref"; for f in reference-et-open.rules classification.config reference.config threshold.config; do cp "$SRC/regles/$f" "$T/ref/"; done
rm -rf "$T/rules"; mkdir -p "$T/rules"
SURI=ko sig suricata
v "box neuve, ET Open injoignable : jeu de référence posé (2100498 et 2060842 présents), dossier 750, fichiers 640"   $([ "$(cat "$T/rc")" = 0 ] && grep -q 'sid:2100498;' "$T/rules/suricata.rules" && grep -q 'sid:2060842;' "$T/rules/suricata.rules"     && [ -s "$T/rules/classification.config" ] && [ "$(stat -c %a "$T/rules")" = 750 ] && [ "$(stat -c %a "$T/rules/suricata.rules")" = 640 ]; echo $?)
touch -d '2026-11-20 04:00' "$T/clamav/main.cvd"; c0=$(sha256sum "$T/clamav/main.cvd" | cut -c1-64)
FRESH=ko sig clamav
python3 -c 'import json,sys; e=[json.loads(l) for l in open(sys.argv[1])]; sys.exit(0 if any(x["p"].get("source")=="clamav" and x["p"]["depuis"]=="jamais" and x["p"]["motif"]=="telechargement" for x in e) else 1)' "$T/evs"
v "ClamAV injoignable : code 0, base présente gardée, évènement (aucun succès connu : « jamais »)" $([ $? = 0 ] && [ "$(cat "$T/rc")" = 0 ] && [ "$(sha256sum "$T/clamav/main.cvd" | cut -c1-64)" = "$c0" ]; echo $?)
FRESH_SERVICE=actif sig clamav
v "ClamAV, service de la distribution actif, base de 3 semaines : évènement « anciennes », pas de second freshclam" \
  $([ "$(cat "$T/rc")" = 0 ] && grep -q '"motif": "anciennes"' "$T/evs"; echo $?)
touch "$T/clamav/daily.cld"; FRESH_SERVICE=actif sig clamav
python3 -c 'import json,sys; e=json.load(open(sys.argv[1]))["clamav"]; sys.exit(0 if e["dernier_succes"] and e["dernier_echec"] is None else 1)' "$T/etat.json"
v "ClamAV, base du jour : succès noté" $?
! grep -qE '^(stop|restart|reload|kill|disable)' "$T/sysctl" && ! grep -qE 'systemctl (stop|restart|reload|kill|disable)|pkill|kill ' "$T/ianpf-signatures"
v "aucun service arrêté, relancé ni rechargé par ianpf-signatures" $?
sig inconnu; v "commande inconnue : refus (code 2)" $([ "$(cat "$T/rc")" = 2 ]; echo $?)
echo "== essai-installation-hors-ligne : $ok OK, $ko échec(s)"
[ $ko = 0 ]
