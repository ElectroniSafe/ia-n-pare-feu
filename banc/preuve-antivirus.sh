#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve « Antivirus du courrier inactif » (exigence produit du 10/12/2026) sur le banc (MODE=banc, root).
#   sudo banc/preuve-antivirus.sh [fichier.md]
#   ESSAI_A_BLANC=1 ESSAI_A_BLANC_JOURNAL=<fichier> bash banc/preuve-antivirus.sh <fichier.md>
#       déroulé À BLANC : AUCUNE commande système (systemctl, runuser, journalctl, python3, sleep remplacés par des
#       fonctions qui notent l'appel dans le journal d'essai) ; essayé par banc/essai-preuve-antivirus-a-blanc.sh.
# Unités relevées sur le banc (10/12, lecture) : clamav-daemon.service et clamav-daemon.socket actifs et activés
# (socket /var/run/clamav/clamd.ctl = /run/clamav/clamd.ctl, RemoveOnStop), clamav-freshclam.service inactif et
# désactivé (arrêté par la batterie : SORTIES_REELLES), pas de clamav-freshclam.timer ; runuser présent, utilisateur
# ianpf-courrier (shell nologin : « runuser -u » exécute la commande sans shell).
#   V1  clamd arrêté (socket + service) ET empêché de repartir (masque TEMPORAIRE « --runtime », dans /run) ;
#   V2  2 courriels d'essai analysés par le VRAI nettoyeur (utilisateur ianpf-courrier, son vrai dossier) : comptés
#       « non analysés » (jamais déclarés sains) ;
#   V3  garde : UNE relance tentée (évènement msg.antivirus_relance), ratée (masque) ;
#   V4  alerte critique msg.inspection_antivirus_inactif, cause « arrete », compteur = 2, état « panne » ; V4b pas de 2e ;
#   V5  page : la lecture « antivirus-garde » du service root rend l'état « panne » (feu rouge, bandeau) ;
#   V6  clamd remis (masque retiré, socket + service relancés) : garde -> état « ok », l'alerte disparaît ;
#   V7  rien n'est sorti : freshclam jamais lancé, signatures inchangées.
# Trap (quel que soit le résultat) : EXACTEMENT l'état d'avant — masques « --runtime » retirés (seulement ceux posés
# ici), chaque unité clamav active ou inactive comme avant, freshclam laissé ARRÊTÉ s'il l'était (jamais démarré),
# minuterie de garde comme avant, compteur du nettoyeur et état de la garde restaurés.
# Licence : GPL-3.0-or-later
set -u
A_BLANC=${ESSAI_A_BLANC:-0}
if [ "$A_BLANC" = 1 ]; then
  JA=${ESSAI_A_BLANC_JOURNAL:?ESSAI_A_BLANC_JOURNAL requis}
  RB=$(mktemp -d)
  note_ab() { printf '%s\n' "$*" >> "$JA"; }
  systemctl() { note_ab "systemctl $*"
    if [ "$1" = is-active ]; then case "$2" in clamav-freshclam*|ianpf-antivirus-garde.timer) echo inactive; return 3 ;; *) echo active; return 0 ;; esac; fi
    return 0; }
  runuser() { note_ab "runuser $*"; cat > /dev/null; echo "non_analyse non_analyse:antivirus_indisponible"; }
  journalctl() { note_ab "journalctl $*"; }
  python3() { note_ab "python3 ${*:1:3}"; cat > /dev/null 2>&1; echo ""; }
  sleep() { :; }
  ETATG=$RB/antivirus-garde.json; CPT=$RB/antivirus.json; EVTS=$RB/evenements.jsonl; GARDE=$RB/garde.py; CLAMAV_BASE=$RB/clamav
  : > "$GARDE"
else
  . /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
  [ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
  [ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
  GARDE=/opt/ianpf/agent/ianpf_antivirus_garde.py
  ETATG=/var/lib/ianpf/antivirus-garde.json
  CPT=/var/lib/ianpf-courrier/antivirus.json
  EVTS=${IANPF_EVTS:-/var/lib/ianpf/evenements.jsonl}
  CLAMAV_BASE=/var/lib/clamav
  [ -x /usr/sbin/clamd ] && [ -f "$GARDE" ] && command -v runuser >/dev/null && id -u ianpf-courrier >/dev/null 2>&1 \
    || { echo "ECHEC clamd, la garde, runuser ou l'utilisateur ianpf-courrier absents (installation ?)"; exit 1; }
fi
OUT=${1:-/var/lib/ianpf/preuves-antivirus.md}
SOCK=/run/clamav/clamd.ctl
UNITES="clamav-daemon.socket clamav-daemon.service"
T=$(mktemp -d); chmod 700 "$T"; TS0=$(date +%s)

# ---------------------------------------------------------------- état d'avant (rien n'est changé avant ce relevé)
declare -A AVANT
for u in $UNITES clamav-freshclam.service ianpf-antivirus-garde.timer; do AVANT[$u]=$(systemctl is-active "$u" 2>/dev/null); done
cp -a "$ETATG" "$T/etat-garde" 2>/dev/null; cp -a "$CPT" "$T/compteur" 2>/dev/null
sig() { find "$CLAMAV_BASE" -maxdepth 1 -type f \( -name '*.cvd' -o -name '*.cld' -o -name '*.inc' \) -printf '%f %s %T@\n' 2>/dev/null | sort | sha256sum | cut -c1-16; }
SIG0=$(sig)
MASQUE=0
fin() {
  [ "$A_BLANC" = 1 ] && note_ab "RESTAURATION"
  if [ "$MASQUE" = 1 ]; then systemctl unmask --runtime $UNITES >/dev/null 2>&1; MASQUE=0; fi
  systemctl reset-failed $UNITES >/dev/null 2>&1
  local u
  for u in $UNITES; do   # socket d'abord, puis service : actif ou inactif exactement comme avant
    if [ "${AVANT[$u]}" = active ]; then systemctl start "$u" >/dev/null 2>&1; else systemctl stop "$u" >/dev/null 2>&1; fi
  done
  # freshclam : jamais démarré ici ; arrêté s'il l'était (la batterie l'arrête : aucune sortie vers les miroirs)
  [ "${AVANT[clamav-freshclam.service]}" = active ] || systemctl stop clamav-freshclam.service >/dev/null 2>&1
  if [ -f "$T/compteur" ]; then cp -a "$T/compteur" "$CPT"; else rm -f "$CPT"; fi
  if [ "${DOSSIER_COURRIER_CREE:-0}" = 1 ]; then   # créé par cet essai (box neuve) : retiré, contenu compris
    rm -f /var/lib/ianpf-courrier/*.json 2>/dev/null; rmdir /var/lib/ianpf-courrier 2>/dev/null
  fi
  if [ -f "$T/etat-garde" ]; then cp -a "$T/etat-garde" "$ETATG"; else rm -f "$ETATG"; fi
  [ "${AVANT[ianpf-antivirus-garde.timer]}" = active ] && systemctl start ianpf-antivirus-garde.timer >/dev/null 2>&1
  garder_journaux "$T"; rm -rf "$T"
  [ "$A_BLANC" = 1 ] && rm -rf "$RB"
  return 0
}
trap fin EXIT
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
ping_clamd() { python3 -I - "$SOCK" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(3)
try:
    s.connect(sys.argv[1]); s.sendall(b"zPING\0"); print("PONG" if s.recv(16).startswith(b"PONG") else "muet")
except OSError:
    print("muet")
PY
}
garde() { if [ "$A_BLANC" = 1 ]; then note_ab "GARDE"; return 0; fi   # à blanc : jamais « timeout python3 » réel
  IANPF_COURRIER_ANTIVIRUS=oui IANPF_ANTIVIRUS_ATTENTE="${1:-30}" timeout 280 python3 -I "$GARDE" --garde 2>>"$T/garde.log" </dev/null; }
evts_depuis() { tail -c +"$((E0 + 1))" "$EVTS" 2>/dev/null; }
cle_n() { evts_depuis | python3 -I -c 'import json, sys
n = 0
for l in sys.stdin:
    try: e = json.loads(l)
    except ValueError: continue
    if e.get("cle") == sys.argv[1]: n += 1; p = e.get("params") or {}
print(n, (p.get("cause", "") + "/" + str(p.get("n", ""))) if n else "")' "$1"; }
json_champ() { python3 -I -c 'import json,sys; v=json.loads(sys.argv[1]); print(*(v.get(k) for k in sys.argv[2:]))' "$@" 2>/dev/null </dev/null; }

[ "${AVANT[ianpf-antivirus-garde.timer]}" = active ] && systemctl stop ianpf-antivirus-garde.timer >/dev/null 2>&1   # seule la preuve joue la garde
E0=$(stat -c %s "$EVTS" 2>/dev/null || echo 0)

# V1 arrêt (socket ET service : sinon le socket relancerait clamd à la première connexion) puis masque temporaire
[ "$A_BLANC" = 1 ] && note_ab "ARRET"
systemctl stop $UNITES >/dev/null 2>&1
[ "$A_BLANC" = 1 ] && note_ab "MASQUE"
systemctl mask --runtime $UNITES >/dev/null 2>&1 && MASQUE=1
p1=$(ping_clamd </dev/null); s1=$(systemctl is-active clamav-daemon.service 2>/dev/null)
r V1 "clamd arrêté, relance empêchée (masque temporaire)" "ne répond pas, inactif" "ping : $p1 ; service : $s1" \
  $([ "$p1" = muet ] && [ "$s1" != active ]; echo $?)

# V2 2 courriels d'essai analysés par le vrai nettoyeur (antivirus choisi, clamd muet)
[ "$A_BLANC" = 1 ] && note_ab "COURRIELS"
rm -f "$CPT"
# passage 30 (16/12) : sur une box neuve, ianpf-courrier n'a jamais démarré (arrêté hors batterie) : son dossier d'état
# (StateDirectory=ianpf-courrier, 0700) n'existe pas et le nettoyeur ne pouvait rien écrire (compteur vide). Créé
# ici exactement comme systemd le ferait, puis retiré en fin d'essai s'il n'existait pas avant.
if [ "$A_BLANC" != 1 ] && [ ! -d /var/lib/ianpf-courrier ]; then
  install -d -o ianpf-courrier -g ianpf-courrier -m 700 /var/lib/ianpf-courrier && DOSSIER_COURRIER_CREE=1
fi
chmod 711 "$T"
for i in 1 2; do
  printf 'From: "Essai" <essai%s@banc-essai.test>\r\nTo: boite@banc-essai.test\r\nSubject: essai antivirus %s\r\n\r\nbonjour\r\n' "$i" "$i" > "$T/m$i.eml"
  chmod 644 "$T/m$i.eml"
  runuser -u ianpf-courrier -- env IANPF_COURRIER_ANTIVIRUS=oui python3 -I -c 'import sys
sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_courrier as S
v = S.analyser(open(sys.argv[1], "rb").read(), {"id": "preuve-antivirus", "serveurs_confiance": []})
print(v.get("categorie"), ",".join(x for x in v.get("raisons", []) if "antivirus" in x))' "$T/m$i.eml" </dev/null >> "$T/analyses.txt" 2>>"$T/analyses.err"
done
chmod 700 "$T"
n2=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("non_analyses"))' "$CPT" 2>/dev/null </dev/null)
r V2 "2 courriels d'essai analysés par le nettoyeur (ianpf-courrier)" "non analysés (jamais sains), compteur = 2" \
  "$(tr '\n' ';' < "$T/analyses.txt") compteur=$n2" \
  $([ "$n2" = 2 ] && [ "$(grep -c '^non_analyse non_analyse:antivirus_indisponible' "$T/analyses.txt")" = 2 ]; echo $?)

# V3 / V4 garde : une relance (ratée : masque), puis l'alerte
J=$(garde 30); echo "$J" > "$T/garde-1.json"
read -r nrel _ <<<"$(cle_n msg.antivirus_relance </dev/null)"; read -r nal pal <<<"$(cle_n msg.inspection_antivirus_inactif </dev/null)"
et=$(json_champ "$J" etat cause non_analyses relance)
r V3 "Garde : relance automatique, une seule" "1 évènement msg.antivirus_relance, relance ratée (masque)" "relances : ${nrel:-0} ; état : $et" \
  $([ "${nrel:-0}" = 1 ] && [ "$(awk '{print $4}' <<<"$et")" = ratee ]; echo $?)
r V4 "Alerte « Antivirus du courrier inactif »" "1 alerte critique, cause arrete, 2 non analysés ; état panne" "alertes : ${nal:-0} (${pal:-}) ; état : $et" \
  $([ "${nal:-0}" = 1 ] && [ "${pal:-}" = "arrete/2" ] && [ "$(awk '{print $1, $2, $3}' <<<"$et")" = "panne arrete 2" ]; echo $?)
garde 30 > /dev/null
read -r nrel2 _ <<<"$(cle_n msg.antivirus_relance </dev/null)"; read -r nal2 _ <<<"$(cle_n msg.inspection_antivirus_inactif </dev/null)"
r V4b "Panne qui dure (2e passage)" "ni 2e relance, ni 2e alerte dans l'heure" "relances : ${nrel2:-0} ; alertes : ${nal2:-0}" \
  $([ "${nrel2:-0}" = 1 ] && [ "${nal2:-0}" = 1 ]; echo $?)

# V5 page : lecture du service root (même chemin que la page)
pg=$(python3 -I -c 'import json, sys
sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_action as A
c, m, f = A.LECTURES["antivirus-garde"]; print(json.load(open(c)).get("etat"))' 2>/dev/null </dev/null)
r V5 "Page : état lu par le service root (feu rouge, bandeau « Protection en panne »)" "panne" "${pg:-illisible}" $([ "$pg" = panne ]; echo $?)

# V6 clamd remis : l'alerte disparaît
[ "$A_BLANC" = 1 ] && note_ab "REMISE"
systemctl unmask --runtime $UNITES >/dev/null 2>&1 && MASQUE=0
systemctl reset-failed $UNITES >/dev/null 2>&1
systemctl start $UNITES >/dev/null 2>&1
p6=muet; for _ in $(seq 1 60); do p6=$(ping_clamd </dev/null); [ "$p6" = PONG ] && break; sleep 3; done
J6=$(garde 30); e6=$(json_champ "$J6" etat)
pg6=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("etat"))' "$ETATG" 2>/dev/null </dev/null)
r V6 "clamd remis en marche" "répond PONG ; garde : état ok (l'alerte disparaît de la page)" "ping : $p6 ; garde : $e6 ; page : $pg6" \
  $([ "$p6" = PONG ] && [ "$e6" = ok ] && [ "$pg6" = ok ]; echo $?)

# V7 rien n'est sorti
fc=$(journalctl -u clamav-freshclam --since "@$TS0" --no-pager -q 2>/dev/null | grep -c .)
r V7 "Aucune mise à jour de signatures (rien ne sort)" "freshclam non lancé, signatures inchangées" "lignes freshclam : $fc ; signatures : $SIG0 -> $(sig)" \
  $([ "$fc" = 0 ] && [ "$SIG0" = "$(sig)" ]; echo $?)

echo; echo "Résultat : $OK réussis, $KO échoués — détail : $OUT"
[ "$KO" = 0 ]
