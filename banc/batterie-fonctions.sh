# IA-N Pare-feu — fonctions de la batterie (banc/batterie.sh) qui décident si une série est VERTE.
# Sourcé par banc/batterie.sh ; essayé hors ligne par banc/essai-batterie-codes.sh.
# Passage 8 (09/12/2026) : la série « preuves » a été notée rc=0 avec 22 essais en échec, et l'installation notée
# verte alors que ianpf-pare-feu et ianpf-agent redémarraient en boucle. Règles d'ici :
#   1. une série est en échec dès qu'UN essai échoue, quel que soit le code de sortie de son script ;
#   2. le bilan final compte les ÉCHECS (pas les codes) et la batterie finit en erreur s'il y en a ;
#   3. une série verte n'est sautée à la reprise que si elle n'a AUCUN échec compté ;
#   4. après l'installation, TOUS les services du produit doivent être actifs et stables (0 redémarrage en 60 s).
# Variables attendues : D (dossier des résultats), J (journal), BLANC, SORTIES_EN_COURS ; fonction note.
# Licence : GPL-3.0-or-later

# RÈGLE BATTERIE (10/12/2026, obligatoire dès le passage 13) : chaque série écrit sa sortie COMPLÈTE, stdout ET stderr,
# dans $D/<série>/sortie.log, y compris celle des essais et sous-programmes qu'elle appelle (les preuves y copient les
# journaux de leurs dossiers temporaires par banc/sortie-serie.sh). Jamais tronquée : au-delà de 64 Mio elle est
# compressée (sortie.log.gz), entière. Une série sans sortie (absente ou vide) est un ÉCHEC (rc=86), même si rc=0.
# Cause : passage 12, preuve-rejeu-courrier « 147 réussis, 17 échoués » sans une ligne d'échec dans le dossier (M1 idem).
SORTIE_SERIE_MAX=${SORTIE_SERIE_MAX:-67108864}
sortie_serie_debut() {   # sortie_serie_debut <série> : pose $D/<série>/sortie.log vide et l'exporte (IANPF_SORTIE_SERIE)
  SORTIE_SERIE="$D/$1/sortie.log"
  mkdir -p "$D/$1" && rm -f "$SORTIE_SERIE.gz" && : > "$SORTIE_SERIE" && chmod 644 "$SORTIE_SERIE"
  export IANPF_SORTIE_SERIE="$SORTIE_SERIE"
}
sortie_serie_finir() {   # sortie_serie_finir <série> : ajoute EN ENTIER son journal (.log) et son rapport (.md) ; rend 1 si sans sortie
  local s="$D/$1/sortie.log" f
  for f in "$D/$1.log" "$D/$1.md"; do
    [ -s "$f" ] && { echo "===== $(basename "$f") (complet) ====="; cat -- "$f"; } >> "$s"
  done
  unset IANPF_SORTIE_SERIE
  if [ -s "$s" ]; then
    [ "$(stat -c %s "$s" 2>/dev/null || echo 0)" -gt "$SORTIE_SERIE_MAX" ] && gzip -f -9 "$s"
    return 0
  fi
  [ -s "$s.gz" ] && return 0
  return 1
}

# échecs d'une série : ❌ de son tableau (.md) + lignes « ECHEC » de son journal (.log)
echecs_serie() {
  local a b
  a=$(grep -c '❌' "$D/$1.md" 2>/dev/null); b=$(grep -cE '^[[:space:]]*(ECHEC|ÉCHEC)([[:space:]]|$)' "$D/$1.log" 2>/dev/null)
  echo $(( ${a:-0} + ${b:-0} ))
}

# COMPTE OBLIGATOIRE (passage 10, 09/12/2026 : « essai-tiers-zero rc=0 ok= ko= » notée verte ; compte() ne lisait
# que les ✅ d'un .md, l'essai écrit « 21 OK, 0 échec(s) » dans son journal). Total d'une série, toujours « ok=N ko=M » :
#   1. ✅ / ❌ de son tableau (.md) s'il en a ;
#   2. sinon la DERNIÈRE ligne de total de son journal (.log), formats acceptés : « ok=N ko=M », « N OK, M échec(s) »,
#      « N OK, M ECHEC », « N réussi(s), M échec(s) », « Bilan : N réussis, M échoués », « Résultat : N réussis,
#      M ratés », « N/T essais réussis » ;
#   3. sinon RIEN (vide) : la série n'a pas de compte -> échec rc=93 « série sans compte ».
total_serie() {   # total_serie <série>
  local a b
  a=$(grep -c '✅' "$D/$1.md" 2>/dev/null); b=$(grep -c '❌' "$D/$1.md" 2>/dev/null)
  if [ "$(( ${a:-0} + ${b:-0} ))" -gt 0 ]; then echo "ok=${a:-0} ko=${b:-0}"; return; fi
  awk '
    function nb(t, i,   x) { split(t, x, /[^0-9]+/); return x[i] + 0 }
    { l = $0; sub(/^[^0-9]*/, "", l) }
    match($0, /ok=[0-9]+ ko=[0-9]+/) { t = substr($0, RSTART, RLENGTH); sub(/^ok=/, "", t); split(t, x, / ko=/); o = x[1]; k = x[2]; f = 1; next }
    match($0, /[0-9]+ OK, [0-9]+ (échec|ECHEC)/) { t = substr($0, RSTART, RLENGTH); o = nb(t, 1); k = nb(t, 2); f = 1; next }
    match($0, /[0-9]+ réussi(s|\(s\))?, [0-9]+ (échec|échoué|raté)/) { t = substr($0, RSTART, RLENGTH); o = nb(t, 1); k = nb(t, 2); f = 1; next }
    match($0, /[0-9]+\/[0-9]+ essais réussis/) { t = substr($0, RSTART, RLENGTH); o = nb(t, 1); k = nb(t, 2) - o; f = 1; next }
    END { if (f) printf "ok=%d ko=%d\n", o, k }' "$D/$1.log" 2>/dev/null
}

# une ligne de journal porte-t-elle un total lisible avec au moins UN essai réussi ? (ok=N, N ≥ 1 ; ou « N OK, M échec(s) »)
a_un_total() {   # a_un_total <ligne>
  grep -qE '(^| )ok=[1-9][0-9]*( |$)|(^| )[1-9][0-9]* OK, [0-9]+ (échec|ECHEC)' <<<"$1"
}

# essais EN ATTENTE ou SAUTÉS d'une série (passage 10 : « 49 réussi(s), 0 échec(s), 1 en attente » notée verte).
# Règle : en attente / sauté / skip = ÉCHEC. Lignes de RÉSULTAT (✅ ❌ OK ECHEC, lignes de tableau) exclues : un essai
# peut parler d'un courriel « en attente » sans être en attente lui-même.
sautes_serie() {   # sautes_serie <série>
  local a b
  a=$(grep -viE '^[[:space:]]*(✅|❌|\||OK[[:space:]]|ECHEC|ÉCHEC)' "$D/$1.log" 2>/dev/null \
      | grep -ciE '^[[:space:]]*(ATTENTE|SAUT[ÉE]E?S?|SKIP(PED)?)([[:space:]:]|$)|^[[:space:]]*\(.*(sauté|sautée|sautés|skipped|skip)|(^|[^0-9])[1-9][0-9]* (en attente|sauté|sautée|sautés|skipped)')
  b=$(grep -ciE '\|[[:space:]]*(⏳|SAUT[ÉE]E?|ATTENTE|SKIP(PED)?)[[:space:]]*\|[[:space:]]*$' "$D/$1.md" 2>/dev/null)
  echo $(( ${a:-0} + ${b:-0} ))
}

# SECCOMP (passage 10, 09/12/2026 : 2 092 « ip » tués par seccomp de 17:03 à 23:24, type=1326 sig=31 syscall=165
# « mount » ; ianpf-inventaire, déjà dans rp-box, passait par « ip netns exec » sous SystemCallFilter=@system-service :
# chaque tour de 60 s perdait ses 5 commandes ip/bridge/nft EN SILENCE). Nombre de processus tués par seccomp depuis
# <epoch> (journal du noyau et d'audit) ; les lignes vont dans seccomp.txt. 0 attendu pour CHAQUE série.
seccomp_tues() {   # seccomp_tues <epoch de début> <série>
  [ "${BLANC:-0}" = 1 ] && { echo 0; return; }
  local l n
  l=$(journalctl --since "@$1" --no-pager -o short-iso _TRANSPORT=kernel + _TRANSPORT=audit 2>/dev/null \
      | grep -E 'type=1326|type=SECCOMP|SECCOMP' | grep -E 'sig=31|sig=SIGSYS|code=0x80000000')
  n=$(printf '%s' "$l" | grep -c .)
  [ "$n" != 0 ] && { echo "== $2 : $n processus tué(s) par seccomp"; head -50 <<<"$l"; } >> "$D/seccomp.txt"
  echo "$n"
}

# SORTIES RÉELLES (passage 10, 10/12/2026) : la fin de batterie relançait TOUT ce qu'elle avait vu actif à une
# suspension, y compris ce qu'install.sh venait de démarrer (ianpf-stats.timer : ancien code, envoi vers le VRAI portail
# à 2 h 10). Règle : l'état de chaque unité (actif, activé au démarrage) est noté UNE fois, AVANT la première série, et
# remis EXACTEMENT à la fin : rien n'est démarré qui ne tournait pas avant. Variables : SORTIES_REELLES, D, BLANC ; note.
sorties_noter_initial() {
  [ "${BLANC:-0}" = 1 ] && return 0
  local u f=$D/sorties-etat-initial.txt
  [ -s "$f" ] && return 0   # reprise d'une batterie : l'état d'AVANT la première série est gardé
  for u in $SORTIES_REELLES; do
    echo "$u $(systemctl is-active "$u" 2>/dev/null | head -1) $(systemctl is-enabled "$u" 2>/dev/null | head -1)"
  done > "$f"
}
sorties_reprendre() {
  [ "${BLANC:-0}" = 1 ] && return 0
  local u a e f=$D/sorties-etat-initial.txt etat="" ko=0
  [ -s "$f" ] || { note "ÉCHEC : sorties réelles : état initial inconnu (sorties-etat-initial.txt absent) : RIEN repris"; return 1; }
  while read -r u a e; do
    # MINUTERIES-BANC : au banc, ce qui télécharge n'est JAMAIS repris (ni activé, ni démarré) : telechargements_banc
    case " $TELECHARGE_BANC " in *" $u "*)
      systemctl -q is-active "$u" 2>/dev/null && systemctl stop "$u" >/dev/null 2>&1
      [ "$(systemctl is-enabled "$u" 2>/dev/null)" = enabled ] && systemctl disable "$u" >/dev/null 2>&1
      etat="$etat $u=jamais-repris(banc)"; continue ;;
    esac
    if [ "$u" = ianpf-courrier.service ] && [ "${COURRIER_REPRENDRE_BANC:-0}" != 1 ]; then
      etat="$etat $u=laissé-arrêté(joint-un-vrai-fournisseur)"; continue
    fi
    case "$e" in
      enabled) [ "$(systemctl is-enabled "$u" 2>/dev/null)" = enabled ] || systemctl enable "$u" >/dev/null 2>&1 ;;
      disabled) [ "$(systemctl is-enabled "$u" 2>/dev/null)" = disabled ] || systemctl disable "$u" >/dev/null 2>&1 ;;
    esac
    if [ "$a" = active ]; then
      systemctl -q is-active "$u" 2>/dev/null || { systemctl start "$u" 2>/dev/null; sleep 2; }
      if systemctl -q is-active "$u"; then etat="$etat $u=repris"; else etat="$etat $u=ÉCHEC"; ko=1; fi
    else
      systemctl -q is-active "$u" 2>/dev/null && systemctl stop "$u" 2>/dev/null
      if systemctl -q is-active "$u" 2>/dev/null; then etat="$etat $u=ÉCHEC(actif)"; ko=1; else etat="$etat $u=laissé-arrêté"; fi
    fi
  done < "$f"
  note "sorties réelles remises à l'état d'avant la batterie :$etat"
  if [ "${COURRIER_REPRENDRE_BANC:-0}" = 1 ] && grep -q '^ianpf-courrier.service active ' "$f"      && ! systemctl -q is-active ianpf-courrier.service; then
    note "ÉCHEC : ianpf-courrier (nettoyeur des boîtes) n'est PAS redevenu actif en fin de batterie"
  fi
  return "$ko"
}
# MINUTERIES-BANC (10/12/2026) : la fin de batterie « reprenait » ianpf-listes.timer, ianpf-pays-maj.timer et
# ianpf-categories-maj.timer : entre deux batteries, le banc téléchargeait pour de vrai, sans garde (ianpf-listes
# « Finished » le 08/12 05:11 et le 09/12 04:45 ; crowdsec-hubupdate.timer, paquet CrowdSec, le 10/12 00:00:29).
# Au banc, tout ce qui télécharge (ou envoie vers un vrai serveur) est ARRÊTÉ et DÉSACTIVÉ, au démarrage comme à la
# fin, puis contrôlé : ni actif, ni activé au démarrage du serveur. Jamais repris (sorties_reprendre le saute).
# ianpf-courrier N'EST PLUS repris non plus : relu le 10/12, il tourne dans l'espace de la box (rp-box), mais rp-box a
# une route par défaut vers l'hôte (up0 -> 172.31.255.1 : vrai Internet hors batterie) et le banc a une boîte RÉELLE
# reliée (analyses du 09/12 et du 10/12 au journal du nettoyeur) : il joint un vrai fournisseur de courrier. Il reste
# arrêté (pas désactivé) ; COURRIER_REPRENDRE_BANC=1 le reprend (décision de l'éditeur seulement).
# ianpf-regles.timer (IPAddressDeny=any, sans réseau) est aussi arrêté au banc (demande du 10/12 : aucune minuterie
# produit active après une batterie) ; hors liste : ianpf-inspection-*.timer, ianpf-*-garde.timer (locaux).
TELECHARGE_BANC=${TELECHARGE_BANC:-"ianpf-listes.timer ianpf-listes.service ianpf-categories-maj.timer ianpf-categories-maj.service ianpf-pays-maj.timer ianpf-pays-maj.service ianpf-signatures.timer ianpf-signatures.service ianpf-stats.timer ianpf-stats.service ianpf-regles.timer clamav-freshclam.service crowdsec-hubupdate.timer crowdsec-hubupdate.service"}
telechargements_banc() {   # <moment> : arrête et désactive, puis contrôle ; ligne « minuteries-banc-<moment> » comptée
  [ "${BLANC:-0}" = 1 ] && return 0
  local u ko="" trouve="" f=$D/minuteries-banc-$1.txt
  : > "$f"
  for u in $TELECHARGE_BANC; do
    local a e; a=$(systemctl is-active "$u" 2>/dev/null | head -1); e=$(systemctl is-enabled "$u" 2>/dev/null | head -1)
    echo "$u avant : ${a:-?} ${e:-?}" >> "$f"
    [ "$a" = active ] || [ "$a" = activating ] && trouve="$trouve $u"
    case "$e" in enabled|enabled-runtime) systemctl disable "$u" >/dev/null 2>&1 ;; esac
    case "$a" in active|activating|reloading) systemctl stop "$u" >/dev/null 2>&1 ;; esac
    a=$(systemctl is-active "$u" 2>/dev/null | head -1); e=$(systemctl is-enabled "$u" 2>/dev/null | head -1)
    echo "$u après : ${a:-?} ${e:-?}" >> "$f"
    case "$a" in active|activating|reloading) ko="$ko $u=actif" ;; esac
    case "$e" in enabled|enabled-runtime) ko="$ko $u=activé" ;; esac
  done
  if [ -n "$ko" ]; then
    note "minuteries-banc-$1 rc=98 0s ok=0 ko=1 téléchargements du banc NON arrêtés :$ko (minuteries-banc-$1.txt)"; return 2
  elif [ -n "$trouve" ] && [ "$1" = debut ]; then
    note "minuteries-banc-$1 rc=98 0s ok=0 ko=1 téléchargements du banc trouvés ACTIFS ($trouve), arrêtés et désactivés (minuteries-banc-$1.txt)"; return 1
  fi
  note "minuteries-banc-$1 rc=0 0s ok=1 ko=0 téléchargements du banc arrêtés et désactivés ($(echo $TELECHARGE_BANC | wc -w) unités contrôlées)"
  return 0
}
# Au banc (MODE=banc), ianpf-stats.timer doit être INACTIF en fin de batterie : avec l'ancien code, son envoi de
# 2 h 10 partirait vers le vrai portail. Ligne comptée par le bilan (« stats-timer-banc », rc=99 si actif).
stats_timer_controle() {
  [ "${BLANC:-0}" = 1 ] && return 0
  local m
  m=$(sed -n 's/^MODE="\{0,1\}\([a-z]*\)"\{0,1\}$/\1/p' "${IANPF_CONF_BANC:-/etc/ianpf/ianpf.conf}" 2>/dev/null | tail -1)
  [ "$m" = banc ] || { note "stats-timer-banc rc=0 0s ok=1 ko=0 MODE=${m:-?} : contrôle propre au banc, sans objet"; return 0; }
  if systemctl -q is-active ianpf-stats.timer 2>/dev/null; then
    note "stats-timer-banc rc=99 0s ok=0 ko=1 ianpf-stats.timer ACTIF au banc en fin de batterie (envoi de 2 h 10 vers le vrai portail)"
    return 1
  fi
  note "stats-timer-banc rc=0 0s ok=1 ko=0 ianpf-stats.timer inactif au banc"
}

# empreinte des sources telles qu'install.sh les pose (banc/empreinte-sources.py) ; « absente » si illisible.
# Variable : SRC (racine des sources, où se trouve banc/empreinte-sources.py).
empreinte_sources() {   # empreinte_sources sources|installee <dossier>
  local e
  e=$(python3 -I "${SRC:-.}/banc/empreinte-sources.py" "$1" "$2" 2>/dev/null | awk '{print $1 "/" $2}')
  echo "${e:-absente}"
}

# dernière ligne de la série dans le journal ; 0 = verte (rc=0, total lisible avec ≥ 1 réussi, aucun échec compté,
# aucun essai en attente ou sauté)
serie_verte() {   # serie_verte <série> <journal>
  local l
  l=$(awk -v s="$1" '$1 == s && $2 ~ /^rc=/ { l = $0 } END { print l }' "$2" 2>/dev/null)
  [ -n "$l" ] || return 1
  case " $l " in *" rc=0 "*) ;; *) return 1 ;; esac
  a_un_total "$l" || return 1
  ! grep -qE '(^| )(ko|ECHECS|SAUTES)=[1-9]|[1-9][0-9]* (échec|ECHEC)|[1-9][0-9]* en attente' <<<"$l"
}

# bilan tiré du JOURNAL (reprises comprises) : une série compte une fois (sa dernière ligne) ; en échec si rc != 0, si
# des échecs y sont comptés (ko=N, ECHECS=N, « N OK, M échec(s) »), si des essais sont en attente ou sautés (SAUTES=N,
# « N en attente ») OU si la ligne n'a AUCUN total lisible (COMPTE OBLIGATOIRE, passage 10 : « ok= ko= » notée verte).
# Écrit une ligne ; code 0 = tout vert.
bilan_journal() {   # bilan_journal <journal>
  awk '
    function nb(t, i,   x) { split(t, x, /[^0-9]+/); return x[i] + 0 }
    $2 ~ /^rc=/ { s = $1; rc[s] = substr($2, 4); k = 0; a = 0; c = 0
                  if (match($0, /(^| )ko=[0-9]+/)) { t = substr($0, RSTART, RLENGTH); sub(/.*ko=/, "", t); k = t + 0 }
                  if (match($0, /[0-9]+ OK, [0-9]+ (échec|ECHEC)/)) { e = nb(substr($0, RSTART, RLENGTH), 2); if (e > k) k = e }
                  if (match($0, /ECHECS=[0-9]+/)) { e = substr($0, RSTART + 7, RLENGTH - 7) + 0; if (e > k) k = e }
                  if (match($0, /SAUTES=[0-9]+/)) a = substr($0, RSTART + 7, RLENGTH - 7) + 0
                  if (match($0, /[0-9]+ en attente/)) { e = nb(substr($0, RSTART, RLENGTH), 1); if (e > a) a = e }
                  if ($0 ~ /(^| )ok=[1-9][0-9]*( |$)/ || $0 ~ /(^| )[1-9][0-9]* OK, [0-9]+ (échec|ECHEC)/) c = 1
                  ko[s] = k; sa[s] = a; cp[s] = c; if (!(s in vu)) { vu[s] = 1; ordre[++n] = s } }
    END { ns = 0; te = 0; liste = ""
          for (i = 1; i <= n; i++) { s = ordre[i]
            if (rc[s] != "0" || ko[s] > 0 || sa[s] > 0 || !cp[s]) { ns++; te += ko[s] + sa[s]
              liste = liste " " s "(rc=" rc[s] ",échecs=" ko[s] (sa[s] ? ",sautés=" sa[s] : "") (cp[s] ? "" : ",SANS COMPTE") ")" } }
          printf "BILAN : %d série(s) jouée(s), %d en échec, %d essai(s) en échec%s\n", n, ns, te, (ns ? " :" liste : "")
          exit (ns > 0) }' "$1"
}

# Après l'installation : TOUS les services du produit actifs et stables. Unités : ianpf-*.service activées (hors
# unités du banc et hors gabarits), plus les briques tierces activées par install.sh. Une unité suspendue exprès par la
# batterie (sorties réelles, minuteries en cours) est exclue. Longue durée : active + running/exited, aucun
# redémarrage pendant SERVICES_STABLES_S (60 s). Oneshot : jamais « failed », aucun redémarrage.
# Écrit services-apres-installation.txt ; code 0 = tout va bien.
SERVICES_STABLES_S=${SERVICES_STABLES_S:-60}
# condition « fichier de configuration présent » de l'unité qui n'est PLUS remplie aujourd'hui (fonction facultative
# désactivée depuis son dernier démarrage, ex. ianpf-ia : /etc/ianpf/ia.json retiré quand plus aucune IA n'est
# choisie). Affiche le chemin absent ; 1 si toutes les conditions sont remplies (ou s'il n'y en a pas).
condition_absente() {
  local c
  for c in $(systemctl cat "$1" 2>/dev/null | sed -n 's/^ConditionPathExists=\([^!].*\)$/\1/p'); do
    c=${c#|}; [ -e "$c" ] || { echo "$c"; return 0; }
  done
  return 1
}
services_verifier() {
  [ "${BLANC:-0}" = 1 ] && return 0
  local f=$D/services-apres-installation.txt u e=0 ty st sub n0 n1 ca liste=""
  local -A r0=()
  liste=$(systemctl list-unit-files --type=service --state=enabled --no-legend \
            'ianpf-*.service' 'crowdsec.service' 'crowdsec-firewall-bouncer.service' 'rspamd.service' \
            'redis-server.service' 'postfix.service' 'strongswan.service' 2>/dev/null \
          | awk '{print $1}' | grep -vE '^ianpf-banc|@' | sort -u)
  for u in $liste; do
    grep -qx "$u" "$D/sorties-suspendues.txt" 2>/dev/null && continue
    # P16 bis (10/12/2026) : D-COURRIER-BANC = (a) : au banc, le nettoyeur reste ARRÊTÉ hors batterie (activé, jamais
    # démarré par install.sh --banc). Déjà arrêté au début de la batterie, il n'est pas noté dans sorties-suspendues.txt :
    # inactif voulu, pas un service instable (sauf COURRIER_REPRENDRE_BANC=1, où il doit tourner)
    [ "$u" = ianpf-courrier.service ] && [ "${COURRIER_REPRENDRE_BANC:-0}" != 1 ] \
      && ! systemctl -q is-active "$u" 2>/dev/null && continue
    case " ${SORTIES_EN_COURS:-} " in *" $u "*) continue ;; esac
    r0[$u]=$(systemctl show -p NRestarts --value "$u" 2>/dev/null)
  done
  echo "# $(date '+%F %T') — services du produit après l'installation (${#r0[@]} unités, ${SERVICES_STABLES_S} s d'observation)" > "$f"
  sleep "$SERVICES_STABLES_S"
  for u in $(printf '%s\n' "${!r0[@]}" | sort); do
    ty=$(systemctl show -p Type --value "$u" 2>/dev/null); st=$(systemctl show -p ActiveState --value "$u" 2>/dev/null)
    sub=$(systemctl show -p SubState --value "$u" 2>/dev/null); n1=$(systemctl show -p NRestarts --value "$u" 2>/dev/null)
    n0=${r0[$u]}
    # service FACULTATIF non demandé (DHCP, IA, portail…) : systemd l'a sauté sur une condition non remplie
    # (ConditionResult=no), jamais « failed », aucun redémarrage → inactif PAR CHOIX, pas un échec
    if [ "$(systemctl show -p ConditionResult --value "$u" 2>/dev/null)" = no ] && [ "$st" = inactive ]        && [ "${n1:-0}" = "${n0:-0}" ]; then
      echo "OK    $u (facultatif, inactif par choix : condition non remplie)" >> "$f"; continue
    fi
    # passage 11 (10/12/2026) : ianpf-ia « inactive/dead, 0 redémarrage » compté en échec : arrêté PROPREMENT
    # (Result=success, SIGTERM d'un arrêt voulu) quand l'IA a été retirée (ia.json absent). Facultatif arrêté par choix
    # SEULEMENT si : inactif (pas failed), Result=success, aucun redémarrage, ET sa condition de configuration n'est
    # plus remplie aujourd'hui. Un plantage (Result≠success, failed, redémarrages) reste un ÉCHEC.
    if [ "$st" = inactive ] && [ "$(systemctl show -p Result --value "$u" 2>/dev/null)" = success ] \
       && [ "${n1:-0}" = "${n0:-0}" ] && ca=$(condition_absente "$u"); then
      echo "OK    $u (facultatif, arrêté par choix : $ca absent, Result=success, aucun redémarrage)" >> "$f"; continue
    fi
    if [ "$ty" = oneshot ]; then
      if [ "$st" != failed ] && [ "${n1:-0}" = "${n0:-0}" ]; then echo "OK    $u ($ty, $st/$sub)" >> "$f"
      else echo "ECHEC $u ($ty, $st/$sub, redémarrages $n0 -> $n1)" >> "$f"; e=1; fi
    else
      if [ "$st" = active ] && { [ "$sub" = running ] || [ "$sub" = exited ]; } && [ "${n1:-0}" = "${n0:-0}" ]; then
        echo "OK    $u ($ty, $st/$sub)" >> "$f"
      else echo "ECHEC $u ($ty, $st/$sub, redémarrages $n0 -> $n1 en ${SERVICES_STABLES_S} s)" >> "$f"; e=1; fi
    fi
  done
  [ "$e" = 0 ] || { command -v note >/dev/null && note "services du produit en échec ou instables : $(grep '^ECHEC' "$f" | cut -d' ' -f2 | tr '\n' ' ')"; }
  return "$e"
}

# Droits attendus sur /etc/ianpf (passage 8 : /etc/ianpf en 0755 sans setgid, mail-domaine-interne.map en
# root:root). Après l'installation ET en fin de batterie : toute dérive fait échouer. $1 = étiquette du fichier.
droits_verifier() {
  [ "${BLANC:-0}" = 1 ] && return 0
  local f=$D/droits-${1:-controle}.txt v=/opt/ianpf/bin/ianpf-verif-droits
  [ -f "$v" ] || v=${SRC:-.}/bin/ianpf-verif-droits
  if bash "$v" > "$f" 2>&1; then return 0; fi
  command -v note >/dev/null && note "droits de /etc/ianpf en DÉRIVE ($1) : $(grep -c '^DERIVE' "$f") écart(s), voir $(basename "$f")"
  return 1
}

# Passage 10 (09/12/2026) : Suricata a tourné toute une série avec 5 règles (ET illisibles) SANS QU'AUCUNE erreur ne
# le dise. L'absence d'erreur ne suffit plus : detection_verifier <début AAAA-MM-JJTHH:MM:SS> exige, sur la série,
#   - règles chargées > 100 (dernier relevé de stats.json : la base ET ou de référence, pas seulement les 5 règles
#     maison) ET la règle maison 9900030 livrée (règles en échec au dernier chargement : notées, l'alerte réelle tranche),
#   - paquets vus par Suricata > 0 (somme des hausses de decoder.pkts entre les relevés de la série, redémarrages compris),
#   - au moins UNE alerte RÉELLE 9900030 dans eve.json depuis le début de la série (preuves D4, R1, V12…).
# Écrit $D/detection.txt ; code 0 seulement si les trois tiennent.
detection_verifier() {
  [ "${BLANC:-0}" = 1 ] && return 0
  python3 -I - "${1:-}" > "$D/detection.txt" 2>&1 <<'PY'
import glob, gzip, json, re, sys
debut = sys.argv[1]
def lignes(p):
    try:
        f = gzip.open(p, "rt", encoding="utf-8", errors="replace") if p.endswith(".gz") else open(p, encoding="utf-8", errors="replace")
        with f:
            for l in f:
                yield l
    except (OSError, EOFError):
        return
def rotations(base):
    # P28 (14/12) : logrotate COMPRESSE (eve.json.1.gz, .2.gz… ; pas de delaycompress). Une série de 5 h passe minuit et
    # 02:00 : ses alertes réelles étaient dans .2.gz et .1.gz, jamais lues -> « 0 alerte » alors que 7 étaient réelles.
    # Toutes les archives, de la plus ancienne à la plus récente, puis le fichier courant.
    def rang(n):
        m = re.search(r"\.(\d+)(?:\.gz)?$", n)
        return -int(m.group(1)) if m else 0
    return sorted((n for n in glob.glob(base + ".*") if re.search(r"\.\d+(\.gz)?$", n)), key=rang) + [base]
regles, paquets, prec = None, 0, None
for nom in rotations("/var/log/ianpf/suricata/stats.json"):
    for l in lignes(nom):
        try:
            e = json.loads(l)
        except ValueError:
            continue
        if str(e.get("timestamp", ""))[:19] < debut or not isinstance(e.get("stats"), dict):
            continue
        s = e["stats"]
        eng = (s.get("detect") or {}).get("engines") or []
        regles = sum(int(x.get("rules_loaded", 0) or 0) for x in eng if isinstance(x, dict)) if eng else regles
        p = (s.get("decoder") or {}).get("pkts")
        if isinstance(p, int):
            paquets += p if prec is None or p < prec else p - prec      # p < prec : Suricata relancé
            prec = p
maison = any("sid:9900030;" in l and not l.lstrip().startswith("#") for l in lignes("/etc/ianpf/regles/ianpf.rules"))
charge = [l for l in lignes("/var/log/ianpf/suricata/suricata.log") if "rules successfully loaded" in l]
echecs = re.search(r"(\d+) rules failed", charge[-1]).group(1) if charge and re.search(r"(\d+) rules failed", charge[-1]) else "?"
alertes = 0
for nom in rotations("/var/log/ianpf/suricata/eve.json"):
    for l in lignes(nom):
        if '"signature_id":9900030,' in l and '"event_type":"alert"' in l:
            m = re.search(r'"timestamp":"([^"]{19})', l)
            if m and m.group(1) >= debut:
                alertes += 1
ok = (regles or 0) > 100 and maison and paquets > 0 and alertes >= 1   # > 100 : la BASE (ET ou référence) est chargée, pas seulement les 5 règles maison (passage 10)
print(f"règles chargées (dernier relevé) : {regles} ; 9900030 dans ianpf.rules : {'oui' if maison else 'NON'} ; "
      f"dernier chargement : {echecs} règle(s) en échec ; paquets vus pendant la série : {paquets} ; "
      f"alertes 9900030 réelles : {alertes} -> {'DÉTECTION ACTIVE' if ok else 'DÉTECTION INACTIVE OU NON PROUVÉE'}")
sys.exit(0 if ok else 1)
PY
}

# Empreinte du compte de l'éditeur (décision 09/12 20:55) : seulement ce qui fait le compte — identifiant, mot de passe,
# 2FA, rôle, date de création —, jamais « dernier_pas » (dernier code TOTP accepté) ni tout champ d'heure de connexion :
# chaque connexion de l'éditeur le change, ce n'est pas une alerte. Lecture seule, jamais d'écriture.
compte_empreinte() {
  python3 -I - /etc/ianpf/admin.json 2>/dev/null <<'PY' || echo "ILLISIBLE"
import hashlib, json, sys
d = json.load(open(sys.argv[1]))
garde = {k: d.get(k) for k in sorted(d) if k in ("utilisateur", "mdp", "totp", "role", "cree")}
print(hashlib.sha256(json.dumps(garde, sort_keys=True).encode()).hexdigest()[:16])
PY
}

# ARRÊT-PROPRE (10/12/2026) : un TERM ou un INT (batterie.sh --arreter <dossier>, systemctl stop, Ctrl-C) tuait la
# batterie au milieu d'une série : aucune remise en état de fin (garde, faux DNS, sorties réelles, minuteries de l'hôte),
# aucun BILAN. Désormais : la série en cours FINIT (au plus ARRET_DELAI s, puis ses commandes sont tuées et aucune
# nouvelle ne part), les séries suivantes ne sont pas jouées, TOUTE la remise de fin est jouée et vérifiée, « ARRÊT
# demandé » est compté comme un échec dans le BILAN, code de sortie non nul.
# Chaque commande du banc (x) tourne en arrière-plan + « wait » : le piège s'exécute TOUT DE SUITE (un « wait »
# interrompu rend la main au piège), au lieu d'attendre la fin de la commande.
ARRET_DEMANDE=0; ARRET_SIGNAL=""; ARRET_DELAI=${ARRET_DELAI:-60}; ARRET_LIMITE=0; FIN_SERIES=0; X_PID=""; TUEUR_PID=""
descendants() {   # descendants <pid> : tous les descendants, les plus profonds d'abord
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do descendants "$c"; echo "$c"; done
}
arret_tueur() {   # minuterie : à ARRET_LIMITE, la commande en cours (et ses descendants) est tuée (TERM, puis KILL 10 s après)
  [ -n "$X_PID" ] || return 0
  [ -n "$TUEUR_PID" ] && kill -0 "$TUEUR_PID" 2>/dev/null && return 0
  local cible=$X_PID reste=$(( ARRET_LIMITE - $(date +%s) ))
  [ "$reste" -lt 0 ] && reste=0
  ( trap '' TERM INT
    sleep "$reste"
    kill -0 "$cible" 2>/dev/null || exit 0
    echo "$(date '+%F %T') délai d'arrêt (${ARRET_DELAI} s) passé : commande $cible tuée" >> "$D/arret.txt"
    kill -TERM $(descendants "$cible") "$cible" 2>/dev/null
    sleep 10; kill -KILL $(descendants "$cible") "$cible" 2>/dev/null; exit 0 ) &
  TUEUR_PID=$!
}
arret_demande() {   # piège de TERM / INT
  [ "$ARRET_DEMANDE" = 1 ] && return 0
  ARRET_DEMANDE=1; ARRET_SIGNAL=$1; ARRET_LIMITE=$(( $(date +%s) + ARRET_DELAI ))
  note "ARRÊT demandé ($1, $(date '+%F %T')) : la série en cours finit (au plus ${ARRET_DELAI} s), séries suivantes non jouées, remise en état complète"
  [ "$FIN_SERIES" = 1 ] && return 0   # déjà dans la remise de fin : elle continue jusqu'au bout
  [ -n "$X_PID" ] && kill -0 "$X_PID" 2>/dev/null && arret_tueur
  return 0
}
x_lancer() {   # x_lancer <commande…> : comme « "$@" », mais interruptible par le piège (code de la commande rendu)
  local rc
  if [ "$ARRET_DEMANDE" = 1 ] && [ "$FIN_SERIES" = 0 ] && [ "$(date +%s)" -ge "$ARRET_LIMITE" ]; then
    echo "$(date '+%F %T') ARRÊT demandé, délai passé : commande NON lancée : $*" >> "$D/arret.txt"; return 97
  fi
  "$@" <&0 &   # « <&0 » : l'entrée (texte en ligne « <<NFT ») est gardée ; sans lui, une commande en arrière-plan lit /dev/null
  X_PID=$!
  [ "$ARRET_DEMANDE" = 1 ] && [ "$FIN_SERIES" = 0 ] && arret_tueur
  while :; do
    wait "$X_PID"; rc=$?
    [ "$rc" -gt 128 ] && kill -0 "$X_PID" 2>/dev/null && continue   # « wait » interrompu par le piège : on attend encore
    break
  done
  X_PID=""
  if [ -n "$TUEUR_PID" ]; then kill -KILL $(descendants "$TUEUR_PID") "$TUEUR_PID" 2>/dev/null; wait "$TUEUR_PID" 2>/dev/null; TUEUR_PID=""; fi
  return "$rc"
}
arret_sortie() {   # arret_sortie : 0 si un ARRÊT a été demandé (la boucle des séries s'arrête alors)
  [ "$ARRET_DEMANDE" = 1 ] || return 1
  # ligne comptée comme un échec par le BILAN (sans ARRET_CAUSE : ce n'est pas un « ARRÊT avant les séries »)
  note "arret-demande rc=90 0s ok=0 ko=1 ARRÊT demandé ($ARRET_SIGNAL) : séries suivantes non jouées"
  return 0
}
