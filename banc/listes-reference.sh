#!/bin/bash
# IA-N Pare-feu — BANC SEULEMENT : REMISE À ZÉRO VÉRIFIÉE des listes et des règles avant chaque batterie (LISTES,
# passage 13, 10/12/2026). Le 10/12 à 03:36, ianpf-listes a téléchargé hors de la garde ET Open (53 737 règles, cache
# 78e15230…) et 127 450 domaines (HaGeZi, abuse.ch, Spamhaus). La batterie ne doit JAMAIS s'appuyer sur ces données :
#   1. Suricata : le jeu de RÉFÉRENCE embarqué (regles/reference-et-open.rules des SOURCES, licence BSD d'ET) est posé
#      dans /var/lib/ianpf/suricata-regles/suricata.rules, puis VÉRIFIÉ à l'octet (cmp) et compté ;
#   2. listes de menaces : jeu de RÉFÉRENCE DU BANC, généré HORS LIGNE et de façon déterministe (« generer ») : en-tête
#      identique à celui de bin/ianpf-listes, noms d'essai du banc, et N noms SYNTHÉTIQUES sous .example (nom réservé,
#      RFC 2606 : jamais un vrai domaine), N = 127 450 par défaut (même charge pour Unbound que la vraie liste) ;
#      menaces-publiques.txt = 198.19.254.0/24 seul (plage d'essais de performance, RFC 2544 : jamais routée, utilisée
#      par AUCUN banc) : l'ensemble nftables des menaces est chargé non vide, comme avec de vraies listes ; aucune preuve
#      n'en dépend (D1 et O10 utilisent menaces-locales.txt) ;
#   P14B-ROUTEUR (10/12/2026) : c'était 203.0.113.0/24, présenté comme « pas le faux Internet du banc » ; or le banc
#      ROUTEUR (banc-routeur.sh) a son site d'essai en 203.0.113.80 et sa sonde en 203.0.113.53 : le PC, le serveur et
#      l'invité de rt-box étaient jetés par « ip daddr @menaces drop » AVANT l'inspection (preuve-routeur B1/B3/B4, G1,
#      H2, I1/I2, J1 en échec au passage 14 bis ; vert au 13 bis, référence d'alors : menaces-publiques.txt VIDE).
#      La plage est désormais VÉRIFIÉE : elle ne doit toucher aucune adresse d'un banc (ADRESSES_BANC) ; une référence
#      ancienne (autre plage) est mise de côté et régénérée ;
#      empreintes SHA256 dans le dossier de référence ; posé puis VÉRIFIÉ par empreinte ;
#   LISTES-RÉFÉRENCE (passage 13 bis, 10/12/2026) : la zone est aussi VALIDÉE PAR LE PRODUIT (ianpf-rpz-valider
#      --unbound, celui qu'utilise ianpf-unbound-conf) ; .ok n'est JAMAIS posée sans cette validation ; Unbound en
#      service : zone prise À CHAUD par ianpf-rpz-recharger (qui ne pose .ok qu'après une réponse d'essai) ;
#      « verifier-dns » (après l'installation) : zone chargée par Unbound (list_auth_zones), nom d'essai ET noms de
#      la référence en NXDOMAIN via la box depuis un poste. Le 10/12 à 03:59, un commentaire ACCENTUÉ (« RÉFÉRENCE »)
#      rendait la zone illisible pour le validateur (ASCII strict) : zone refusée, .ok identique refusée, zone vide.
#   3. cache de suricata-update téléchargé par erreur (78e15230…) : DÉPLACÉ (mv, dates conservées) dans le dossier de
#      preuve de l'incident, jamais supprimé ; vérifié absent du cache ensuite.
# Code 1 si une vérification ne passe pas (la batterie s'arrête AVANT l'installation).
#   banc/listes-reference.sh generer [dossier] | remettre [dossier] | verifier [dossier] | verifier-dns
# Variables : LR_REFERENCE (défaut /var/lib/ianpf-banc/reference-listes), LR_N, LR_VAR (défaut /var/lib/ianpf),
#   LR_SOURCES (racine des sources, défaut dossier parent), LR_CACHE (défaut /var/lib/suricata/update/cache),
#   LR_INCIDENT_MOTIF (défaut 78e15230), LR_PREUVE (dossier de preuve de l'incident).
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd)
REF=${2:-${LR_REFERENCE:-/var/lib/ianpf-banc/reference-listes}}
N=${LR_N:-127450}
V=${LR_VAR:-/var/lib/ianpf}
SRC=${LR_SOURCES:-$(dirname "$ICI")}
CACHE=${LR_CACHE:-/var/lib/suricata/update/cache}
MOTIF=${LR_INCIDENT_MOTIF:-78e15230}
PREUVE=${LR_PREUVE:-/home/serveur-1/preuves_finales/20261210-0327/incident-telechargement/cache-suricata}
FICHIERS="rpz-menaces.zone menaces-publiques.txt listes-maj"
MENACES_REF=198.19.254.0/24
# adresses que les preuves DOIVENT joindre : pont (faux Internet), routeur (site, sonde, accès wan, liaisons FAI), zones
ADRESSES_BANC=${LR_ADRESSES_BANC:-"198.51.100.0/24 203.0.113.0/24 192.0.2.0/24 100.64.0.0/10 10.0.0.0/8 192.168.0.0/16 172.16.0.0/12"}
ko=0
ok() { echo "OK    $1"; }
touche_banc() {   # <fichier de plages> : affiche les plages qui touchent une adresse d'un banc ; code 0 si aucune
  python3 -I - "$1" $ADRESSES_BANC <<'PY'
import ipaddress, sys
banc = [ipaddress.ip_network(a, strict=False) for a in sys.argv[2:]]
mauvais = []
for l in open(sys.argv[1], encoding="utf-8", errors="replace"):
    l = l.strip()
    if not l or l.startswith("#"):
        continue
    try:
        n = ipaddress.ip_network(l, strict=False)
    except ValueError:
        mauvais.append(l + " (illisible)"); continue
    mauvais += [f"{l} touche {b}" for b in banc if n.version == b.version and n.overlaps(b)]
print(" ; ".join(mauvais))
sys.exit(1 if mauvais else 0)
PY
}
echec() { echo "ECHEC $1"; ko=1; }
generer() {
  mkdir -p "$REF"
  { echo '$TTL 300'
    echo '@ SOA localhost. root.localhost. 1 3600 600 86400 300'
    echo '  NS localhost.'
    echo 'c2-test.banc-ianpf.example CNAME .'
    echo '*.c2-test.banc-ianpf.example CNAME .'
    # AUCUN commentaire : le produit (ZONE-CIBLES-RÉSEAU) réécrit une zone qui en contient (« --nettoyer ») ; la zone
    # servie ne serait plus identique, à l'octet, à la référence. Jeu de référence du banc : noms synthétiques
    # réservés (.example), aucune donnée téléchargée.
    awk -v n="$N" 'BEGIN { for (i = 1; i < n; i++) { printf "m%06d.menace-banc.example CNAME .\n*.m%06d.menace-banc.example CNAME .\n", i, i } }'
  } > "$REF/rpz-menaces.zone"
  echo "$MENACES_REF" > "$REF/menaces-publiques.txt"
  echo "2026-12-10T00:00:00+00:00" > "$REF/listes-maj"
  ( cd "$REF" && sha256sum $FICHIERS > SHA256SUMS )
  echo "référence générée hors ligne : $REF ($(grep -c ' CNAME \.$' "$REF/rpz-menaces.zone") lignes de zone, $N noms)"
}
VALIDER=${LR_VALIDER:-/opt/ianpf/bin/ianpf-rpz-valider}
[ -x "$VALIDER" ] || VALIDER="python3 -I $SRC/bin/ianpf-rpz-valider"
RECHARGER=${LR_RECHARGER:-/opt/ianpf/bin/ianpf-rpz-recharger}
SC=${LR_SYSTEMCTL:-systemctl}
valide_produit() {   # <zone> : accepté par le validateur du PRODUIT, AUCUNE ligne écartée ; jamais réécrite ici
  local o; o=$($VALIDER "$1" 2>&1); local r=$?
  grep -q '^écartées : ' <<<"$o" && r=1
  [ $r = 0 ] && ok "zone acceptée par le validateur du produit ($(tail -1 <<<"$o") règles, aucune écartée)" || echec "zone REFUSÉE ou retouchée par le validateur du produit : $(tail -1 <<<"$o")"
  return $r
}
verifier() {
  local f n nr
  # 1. Suricata
  if cmp -s "$SRC/regles/reference-et-open.rules" "$V/suricata-regles/suricata.rules"; then
    n=$(grep -cE '^(alert|drop|reject|pass) ' "$V/suricata-regles/suricata.rules")
    nr=$(grep -cE '^(alert|drop|reject|pass) ' "$SRC/regles/reference-et-open.rules")
    [ "$n" = "$nr" ] && [ "$n" -lt 10000 ] && ok "Suricata : jeu de référence en place, à l'octet ($n règles, référence $nr)" \
      || echec "Suricata : $n règles (référence $nr)"
  else
    echec "Suricata : suricata.rules différent du jeu de référence ($(grep -cE '^(alert|drop|reject|pass) ' "$V/suricata-regles/suricata.rules" 2>/dev/null) règles)"
  fi
  # 2. listes (empreinte ET acceptation par le produit : l'empreinte seule ne prouve pas que la zone se charge)
  valide_produit "$V/rpz-menaces.zone" >/dev/null || ko=1
  grep -q '^c2-test\.banc-ianpf\.example CNAME \.$' "$V/rpz-menaces.zone" && ok "nom d'essai c2-test.banc-ianpf.example présent" || echec "nom d'essai absent"
  if [ ! -s "$REF/SHA256SUMS" ]; then echec "listes : référence absente ($REF/SHA256SUMS) : « banc/listes-reference.sh generer »"
  else
    for f in $FICHIERS; do
      [ "$(sha256sum < "$V/$f" 2>/dev/null | cut -d' ' -f1)" = "$(awk -v f="$f" '$2 == f {print $1}' "$REF/SHA256SUMS")" ] \
        && ok "listes : $f identique à la référence" || echec "listes : $f différent de la référence"
    done
  fi
  # 2 bis. P14B-ROUTEUR : les adresses de menaces en service ne touchent aucune adresse que les bancs doivent joindre
  if [ -s "$V/menaces-publiques.txt" ]; then
    local m; m=$(touche_banc "$V/menaces-publiques.txt") && ok "listes : menaces-publiques.txt ne touche aucune adresse des bancs"       || echec "listes : menaces-publiques.txt touche une adresse des bancs (preuves rendues aveugles) : $m"
  fi
  # 3. cache de l'incident
  if ls "$CACHE"/"$MOTIF"* >/dev/null 2>&1; then echec "cache suricata-update : $(ls "$CACHE"/"$MOTIF"* | head -1) encore utilisable"
  else ok "cache suricata-update : aucun fichier $MOTIF… (déplacé dans $PREUVE)"; fi
  return $ko
}
remettre() {
  local f
  [ -s "$REF/SHA256SUMS" ] || generer
  ( cd "$REF" && sha256sum -c --quiet SHA256SUMS ) || { echec "référence altérée ($REF)"; return 1; }
  # référence refusée par le produit (ex. générée avant le 10/12 04:30, commentaire accentué) : mise de côté (jamais
  # supprimée) et régénérée
  # ZONE-CIBLES-RÉSEAU : une référence d'avant le 11/12 contient des commentaires (le produit les retirerait : zone
  # servie différente de la référence) : mise de côté et régénérée, comme une référence refusée
  # P14B-ROUTEUR : une référence d'avant le 11/12 (203.0.113.0/24, adresses du banc routeur) : mise de côté et régénérée
  if grep -q '^;' "$REF/rpz-menaces.zone" || [ "$(cat "$REF/menaces-publiques.txt" 2>/dev/null)" != "$MENACES_REF" ]      || ! valide_produit "$REF/rpz-menaces.zone" >/dev/null; then
    ko=0   # refus attendu d'une référence ancienne : seul compte le résultat après régénération
    mv "$REF" "$REF.refusee.$(date +%Y%m%d%H%M%S)" && generer && valide_produit "$REF/rpz-menaces.zone" \
      || { echec "référence régénérée toujours refusée par le produit"; return 1; }
  fi
  install -d -m 750 -g ianpf-suricata "$V/suricata-regles" 2>/dev/null || install -d -m 750 "$V/suricata-regles"
  install -m 640 "$SRC/regles/reference-et-open.rules" "$V/suricata-regles/suricata.rules.nouveau" \
    && chgrp ianpf-suricata "$V/suricata-regles/suricata.rules.nouveau" 2>/dev/null; mv -f "$V/suricata-regles/suricata.rules.nouveau" "$V/suricata-regles/suricata.rules"
  for f in $FICHIERS; do install -m 644 "$REF/$f" "$V/$f.nouveau" && mv -f "$V/$f.nouveau" "$V/$f"; done
  # .ok : JAMAIS sans validation par le produit. Unbound en service : zone prise à chaud par le produit (.ok posée par
  # ianpf-rpz-recharger seulement après la réponse d'essai) ; Unbound arrêté : .ok = référence validée ci-dessus
  if $SC -q is-active ianpf-unbound 2>/dev/null && [ -x "$RECHARGER" ]; then
    install -m 644 "$REF/rpz-menaces.zone" "$V/rpz-menaces.zone.reference.tmp"   # copie : le produit peut réécrire sa candidate
    "$RECHARGER" "$V/rpz-menaces.zone.reference.tmp" > /dev/null 2>&1 && ok "zone de référence prise à chaud par Unbound (ianpf-rpz-recharger)" \
      || echec "zone de référence NON prise à chaud par Unbound (ianpf-rpz-recharger)"
    rm -f "$V/rpz-menaces.zone.reference.tmp"
  elif valide_produit "$REF/rpz-menaces.zone" >/dev/null; then
    install -m 644 "$REF/rpz-menaces.zone" "$V/rpz-menaces.zone.ok.tmp" && mv -f "$V/rpz-menaces.zone.ok.tmp" "$V/rpz-menaces.zone.ok"
  fi
  if ls "$CACHE"/"$MOTIF"* >/dev/null 2>&1; then
    mkdir -p "$PREUVE" && mv "$CACHE"/"$MOTIF"* "$PREUVE"/ && echo "cache de l'incident déplacé (dates conservées) : $PREUVE"
  fi
  verifier
}
verifier_dns() {   # après l'installation : la zone CHARGÉE par Unbound bloque le nom d'essai et la référence
  local nc b z n
  [ -r /opt/ianpf/bin/ianpf-conf.sh ] && . /opt/ianpf/bin/ianpf-conf.sh && ianpf_charger_conf 2>/dev/null
  b=${LR_BOX_DNS:-10.99.0.254}
  z=$(${NETNS:+ip netns exec $NETNS} unbound-control -c /etc/ianpf/unbound.conf list_auth_zones 2>&1)
  # P17R : zone des menaces en 16 parts m00.ianpf … m15.ianpf (bin/ianpf-rpz-decouper) : TOUTES chargées
  nc=$(grep -cE '^m[0-9]{2}\.ianpf\.' <<<"$z")
  [ "$nc" = 16 ] && ok "zone des menaces chargée par Unbound (16 parts sur 16 : $(grep -m1 -E '^m[0-9]{2}\.ianpf\.' <<<"$z"))" \
    || echec "zone des menaces NON chargée en entier par Unbound ($nc parts sur 16) : $(head -c 200 <<<"$z")"
  for n in x.c2-test.banc-ianpf.example m000001.menace-banc.example "m$(printf %06d $(( N - 1 ))).menace-banc.example" x.m000777.menace-banc.example; do
    nc=$(ip netns exec rp-pc dig +time=3 +tries=1 "$n" "@$b" 2>/dev/null | grep -o 'status: [A-Z]*' | cut -d' ' -f2)
    [ "$nc" = NXDOMAIN ] && ok "via la box (poste rp-pc -> $b) : $n bloqué (NXDOMAIN)" || echec "via la box : $n NON bloqué (${nc:-sans réponse})"
  done
  nc=$(ip netns exec rp-pc dig +short +time=3 +tries=1 sain.ianpf.test "@$b" 2>/dev/null | head -1)
  [ "$nc" = 198.51.100.80 ] && ok "témoin : sain.ianpf.test résolu ($nc)" || echec "témoin : sain.ianpf.test non résolu (${nc:-rien})"
  rechaud "$b"
  return $ko
}
# RPZ-À-CHAUD (passage 13 bis : mesure-dns-maj-listes en code 3, Unbound redémarré, 8,8 s de coupure) : rechargement à
# chaud RÉEL par le produit (ianpf-rpz-recharger), comme une mise à jour des listes : zone en place + un nom TÉMOIN
# résolu par le faux DNS -> même processus Unbound ET témoin bloqué ; puis retour à la zone d'avant, à chaud aussi ->
# même processus ET de nouveau résolu. Tout échec = ECHEC (la batterie s'ARRÊTE).
# P14-RECHARGEMENT (passage 14, 10/12/2026) : le témoin était sain.ianpf.test, qui est un local-data d'Unbound
# (local-zone « ianpf.test. » static, etc/unbound-ianpf.conf) : Unbound répond par sa zone locale AVANT la RPZ, le nom
# ne pouvait JAMAIS être bloqué -> rechargement réussi jugé raté (code 2, ancienne zone remise). Le témoin est
# désormais un nom servi par l'AMONT (faux DNS : example.org -> 198.51.100.80), vérifié résolu AVANT l'ajout et
# absent des local-data ; le journal du rechargeur est recopié dans le résultat (plus jamais perdu avec $t).
TEMOIN_RECHAUD=${LR_TEMOIN_RECHAUD:-example.org}
temoin_local() {   # temoin_local <nom> <unbound.conf> : 0 si le nom ou un de ses parents est une local-zone / local-data
  local n=$1
  while [ -n "$n" ]; do
    grep -qiE "^[[:space:]]*local-(data|zone):[[:space:]]*\"${n//./\\.}\.?[[:space:]\"]" "$2" 2>/dev/null && return 0
    [ "${n#*.}" = "$n" ] && break; n=${n#*.}
  done
  return 1
}
rechaud() {   # <adresse DNS de la box vue du poste>
  local b=$1 Z=$V/rpz-menaces.zone R=/opt/ianpf/bin/ianpf-rpz-recharger p0 p1 p2 rc1 rc2 e0 e1 e2 t w=$TEMOIN_RECHAUD
  [ -x "$R" ] || { echec "rechargement à chaud : $R absent"; return; }
  if temoin_local "$w" /etc/ianpf/unbound.conf; then
    echec "rechargement à chaud : témoin $w servi par une zone locale d'Unbound (jamais bloquable par la RPZ)"; return
  fi
  e0=$(ip netns exec rp-pc dig +short +time=3 +tries=1 "$w" "@$b" 2>/dev/null | head -1)
  [ "$e0" = 198.51.100.80 ] || { echec "rechargement à chaud : témoin $w non résolu AVANT l'ajout (${e0:-rien}) : mesure impossible"; return; }
  t=$(mktemp -d); cp -p "$Z" "$t/avant"
  { cat "$t/avant"; echo "$w CNAME ."; } > "$t/cand"
  p0=$($SC show -p MainPID --value ianpf-unbound)
  IANPF_RPZ_NOM_TEMOIN=$w "$R" "$t/cand" > "$t/log1" 2>&1; rc1=$?
  p1=$($SC show -p MainPID --value ianpf-unbound)
  e1=$(ip netns exec rp-pc dig +time=3 +tries=1 "$w" "@$b" 2>/dev/null | grep -o 'status: [A-Z]*' | cut -d' ' -f2)
  sed 's/^/      rechargeur (ajout) : /' "$t/log1"
  cp -p "$t/avant" "$t/retour"; "$R" "$t/retour" > "$t/log2" 2>&1; rc2=$?
  p2=$($SC show -p MainPID --value ianpf-unbound)
  e2=$(ip netns exec rp-pc dig +short +time=3 +tries=1 "$w" "@$b" 2>/dev/null | head -1)
  sed 's/^/      rechargeur (retour) : /' "$t/log2"
  [ $rc1 = 0 ] && [ -n "$p0" ] && [ "$p0" != 0 ] && [ "$p1" = "$p0" ] && [ "$e1" = NXDOMAIN ] \
    && ok "rechargement à chaud réel : témoin $w ajouté puis bloqué, Unbound NON redémarré (PID $p0)" \
    || echec "rechargement à chaud réel : code $rc1 ($(tail -1 "$t/log1")), PID $p0 -> $p1, témoin $w ${e1:-sans réponse}"
  [ $rc2 = 0 ] && [ "$p2" = "$p0" ] && [ "$e2" = 198.51.100.80 ] && cmp -s "$t/avant" "$Z" \
    && ok "retour à chaud à la zone de référence : même PID, témoin $w de nouveau résolu, zone identique à l'octet" \
    || echec "retour à chaud : code $rc2 ($(tail -1 "$t/log2")), PID $p0 -> $p2, témoin ${e2:-non résolu}"
  rm -rf "$t"
}
case "${1:-}" in
  verifier-dns) verifier_dns ;;
  generer) generer ;;
  remettre) remettre ;;
  verifier) verifier ;;
  *) echo "usage : banc/listes-reference.sh generer|remettre|verifier [dossier de référence]" >&2; exit 2 ;;
esac
