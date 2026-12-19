#!/bin/bash
# IA-N Pare-feu — preuve au banc (D-RSPAMD-SURBL, 09/12/2026) : Rspamd 4.x, réglages livrés, n'interroge AUCUN service
# externe (SURBL, URIBL, Spamhaus, DNSWL, Mailspike, SenderScore…) en analysant un courriel plein de liens ; seuls
# restent les contrôles de l'EXPÉDITEUR (SPF, DKIM, DMARC, ARC : son domaine, son nom HELO, le PTR de son adresse).
# Trois analyses du MÊME message, chacune dans un espace réseau VIDE (unshare -n : aucune route, rien ne peut sortir),
# avec un faux DNS sur 127.0.0.1:53 qui note chaque nom demandé (relevé) :
#   defaut     configuration d'origine du paquet (aucun réglage IA-N) : témoin, les listes DOIVENT y apparaître ;
#   ianpf      configuration d'origine + etc/rspamd/local.d d'IA-N (installation par défaut, case non cochée) ;
#   tiers-oui  ianpf + override.d/rbl.conf écrit par « ianpf-courrier-tiers oui » (case cochée) : listes réactivées.
#   sudo bash banc/preuve-rspamd-tiers.sh <dossier> [<config d'origine, défaut /etc/rspamd>]
# (banc du 09/12 : rspamd 4.3.2 « iU » -> config d'origine extraite du .deb en cache : dpkg-deb -x … puis <dir>/etc/rspamd)
# Licence : GPL-3.0-or-later
set -u
[ "$(id -u)" = 0 ] || { echo "à lancer en root" >&2; exit 2; }
OUT=${1:?dossier}; ORIG=${2:-/etc/rspamd}; mkdir -p "$OUT"
SRC=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$ORIG/rspamd.conf" ] || { echo "config d'origine absente : $ORIG" >&2; exit 2; }
command -v rspamd >/dev/null && command -v rspamc >/dev/null || { echo "rspamd / rspamc absents" >&2; exit 2; }
ENV="exemple-envoi.com"; HELO="mail.$ENV"; IP=203.0.113.5
# miroir des cartes : la valeur posée par install.sh (unité rspamd), pour les cas ianpf et tiers-oui
MIROIR=$(grep -oE '^Environment=RSPAMD_MAPS_MIRROR=[^ ]+' "$SRC/install.sh" | head -1 | cut -d= -f3-)
[ -n "$MIROIR" ] || { echo "install.sh ne pose pas RSPAMD_MAPS_MIRROR" >&2; exit 2; }
CONTENU="domaine-du-contenu.com lien-dans-le-corps.org bit.ly adresse-du-contenu.net"
cat > "$OUT/message.eml" <<EOF
From: Expediteur <x@$ENV>
To: essai@exemple-interne.test
Subject: Facture en ligne
Message-ID: <preuve-rspamd-tiers@$ENV>
Date: $(LC_ALL=C date -R)
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<html><body><p>Votre facture : <a href="http://domaine-du-contenu.com/facture">cliquez ici</a>,
copie : https://lien-dans-le-corps.org/p?id=1 , lien court http://bit.ly/abc123 ,
contact : contact@adresse-du-contenu.net</p></body></html>
EOF
analyser() {   # $1 = cas
  local C=$OUT/$1 W
  rm -rf "$C"; mkdir -p "$C"; cp -a "$ORIG/." "$C/conf/"
  rm -rf "$C/conf/local.d" "$C/conf/override.d"; mkdir -p "$C/conf/local.d" "$C/conf/override.d"
  case $1 in
    defaut) printf 'dns {\n  nameserver = ["127.0.0.1:53"];\n  timeout = 2s;\n  retransmits = 2;\n}\n' > "$C/conf/local.d/options.inc" ;;
    ianpf|tiers-oui)
      for f in "$SRC"/etc/rspamd/local.d/*; do case "$f" in *.bak_*) continue ;; esac; cp "$f" "$C/conf/local.d/"; done
      [ "$1" = tiers-oui ] && IANPF_RSPAMD_OVERRIDE="$C/conf/override.d" IANPF_COURRIER_TIERS="$C/choix" \
        bash "$SRC/bin/ianpf-courrier-tiers" oui --sans-relance > "$C/choix.log" 2>&1 ;;
  esac
  W=$C/var; mkdir -p "$W/db" "$W/run" "$W/log"; chown -R _rspamd:_rspamd "$W"; chmod 755 "$C" "$OUT"
  sed -i "s#\$CONFDIR/#$C/conf/#g; s#\${CONFDIR}/#$C/conf/#g; s#\$LOCAL_CONFDIR/#$C/conf/#g; s#\${LOCAL_CONFDIR}/#$C/conf/#g" \
    $(grep -rlE '\$\{?(LOCAL_)?CONFDIR\}?/' "$C/conf")
  : > "$C/dns.txt"
  local M=""; [ "$1" = defaut ] || { M=$C/cartes; mkdir -p "$M"; }   # dossier vide (comme /usr/share/ianpf/rspamd-cartes)
  timeout 180 env ${M:+RSPAMD_MAPS_MIRROR=file://$M} unshare -n bash -c '
    ip link set lo up
    python3 -I "$1/banc/faux-dns.py" --ecoute 127.0.0.1 --journal "$2/dns.txt" </dev/null > "$2/faux-dns.log" 2>&1 & F=$!
    rspamd -f -c "$2/conf/rspamd.conf" -u _rspamd -g _rspamd --var=DBDIR="$2/var/db" --var=RUNDIR="$2/var/run" \
      --var=LOGDIR="$2/var/log" --var=LOCAL_CONFDIR="$2/conf" --var=CONFDIR="$2/conf" </dev/null > "$2/rspamd.log" 2>&1 & R=$!
    trap "kill $R $F 2>/dev/null" EXIT; trap "exit 143" TERM; trap "exit 130" INT   # P19 : timeout 180 -> rien ne survit
    for i in $(seq 1 60); do rspamc -h 127.0.0.1:11333 stat >/dev/null 2>&1 && break; sleep 1; done
    sleep 3
    rspamc -h 127.0.0.1:11333 -i 203.0.113.5 -F x@exemple-envoi.com --helo mail.exemple-envoi.com -r essai@exemple-interne.test \
      symbols < "$2/../message.eml" > "$2/verdict.txt" 2>&1; echo "rspamc rc=$?" >> "$2/verdict.txt"
    sleep 4; kill $R; sleep 2; kill $F; wait' _ "$SRC" "$C"
  awk '{print tolower($4)}' "$C/dns.txt" | sed 's/\.$//' | sort -u > "$C/noms.txt"
}
for c in defaut ianpf tiers-oui; do analyser "$c"; done
# classement : contrôles de l'EXPÉDITEUR (permis), listes / contenu (interdits sans la case)
LISTES='surbl\.org|uribl\.com|spamhaus\.org|dnswl\.org|mailspike\.net|senderscore\.com|spameatingmonkey\.net|msbl\.org|rspamd\.com|virusfree\.cz|blocklist\.de|sorbs\.net|abuseat\.org|barracudacentral\.org'
contenu() { local n=$1 d; for d in $CONTENU; do case $n in "$d"|*."$d"|*"$d".*) return 0 ;; esac; done; return 1; }
expediteur() { case $1 in "$ENV"|*."$ENV"|5.113.0.203.in-addr.arpa) return 0 ;; esac; return 1; }
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; fi; }
{
  echo "# $(date '+%F %T %z') preuve-rspamd-tiers ; rspamd $(rspamd --version 2>&1 | head -1) ; config d'origine $ORIG"
  for c in defaut ianpf tiers-oui; do
    echo "--- $c : $(wc -l < "$OUT/$c/noms.txt") nom(s) demandé(s) ; $(grep -c . "$OUT/$c/dns.txt") requête(s) ; $(grep -m1 -o 'rspamc rc=[0-9]*' "$OUT/$c/verdict.txt")"
    while read -r n; do
      if expediteur "$n"; then t="expéditeur (SPF/DKIM/DMARC/ARC, HELO, PTR)"
      elif grep -qE "($LISTES)\$" <<<"$n"; then t="LISTE / SERVICE EXTERNE"
      elif contenu "$n"; then t="DOMAINE DU CONTENU"
      else t="autre"; fi
      echo "    $n : $t"
    done < "$OUT/$c/noms.txt"
  done
  [ -s "$OUT/defaut/noms.txt" ] && grep -qE "($LISTES)\$" "$OUT/defaut/noms.txt"
  v "témoin (configuration d'origine) : les listes externes SONT interrogées (l'essai sait les voir)" $?
  grep -q 'rspamc rc=0' "$OUT/ianpf/verdict.txt"; v "réglages IA-N : message analysé (verdict rendu)" $?
  ! grep -qE "($LISTES)\$" "$OUT/ianpf/noms.txt"; v "réglages IA-N : AUCUNE liste ni service externe demandé" $?
  n=0; while read -r x; do contenu "$x" && n=$((n+1)); done < "$OUT/ianpf/noms.txt"
  v "réglages IA-N : aucun domaine tiré du CONTENU demandé ($n)" $([ "$n" = 0 ]; echo $?)
  n=0; while read -r x; do expediteur "$x" || n=$((n+1)); done < "$OUT/ianpf/noms.txt"
  v "réglages IA-N : seuls les contrôles de l'expéditeur restent ($n autre(s))" $([ "$n" = 0 ]; echo $?)
  grep -qE "(^|\.)$ENV\$" "$OUT/ianpf/noms.txt"; v "réglages IA-N : SPF / DMARC de l'expéditeur toujours vérifiés" $?
  grep -qE 'surbl\.org$|spamhaus\.org$' "$OUT/tiers-oui/noms.txt"; v "case cochée (ianpf-courrier-tiers oui) : listes réactivées" $?
  ! grep -qE 'rspamd\.com$|msbl\.org$|hashbl\.surbl\.org$' "$OUT/tiers-oui/noms.txt"
  v "case cochée : listes à adresses de courriel / URL complètes (rspamd.com, MSBL, HASHBL) toujours coupées" $?
  echo "== preuve-rspamd-tiers : $ok OK, $ko échec(s)"
} | tee "$OUT/preuve-rspamd-tiers.txt"
[ $ko = 0 ]
