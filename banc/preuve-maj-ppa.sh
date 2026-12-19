#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve sur le banc (MODE=banc, passage 11) : une mise à jour d'un paquet du PPA (suricata) ou de
# packagecloud (crowdsec, videur) ne casse plus nos droits ni nos règles (exigence « DÉBANNIR ET PPA », 09/12/2026).
#   sudo banc/preuve-maj-ppa.sh [fichier.md]
# Rejoue EXACTEMENT le changement du 09/12 à 16:59 (suricata 1:8.0.3-1 -> 1:8.0.8-0ubuntu3) sur la vraie box :
# /var/lib/suricata en 2770 suricata:suricata, /etc/suricata en 750, suricata.rules de la distribution remplacé par un jeu
# réduit, suricata.service de l'éditeur réactivé ; et un postinst de CrowdSec qui réécrit l'acquisition IA-N et la
# configuration du videur, ajoute une acquisition « setup », remet les identifiants en 0644. Puis le crochet dpkg posé
# par install.sh (/etc/apt/apt.conf.d/99ianpf-apres-paquets), exécuté tel quel, et le redémarrage des services.
#   P1-P4  Suricata : plus de 100 règles chargées (stats.json après le redémarrage), 9900030 lue, droits conformes,
#          Suricata de l'éditeur désactivé ;
#   P5-P8  CrowdSec : videur actif avec nos réglages (tables nft), acquisition IA-N, hub = ianpf/base, identifiants 0600 ;
#   P9     NOTRE dossier cassé (jeu réduit, référence retirée) : alerte « Détection d'intrusion inactive » au journal.
# Tout est remis à la fin (droits, fichiers, services) à partir des copies faites au début.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuves-maj-ppa.md}
T=$(mktemp -d /run/ianpf-preuve-maj-ppa.XXXXXX)
BOX="ip netns exec rp-box"; EVTS=/var/lib/ianpf/evenements.jsonl; STATS=/var/log/ianpf/suricata/stats.json
NOUS=/var/lib/ianpf/suricata-regles; REF=/opt/ianpf/regles/reference-et-open.rules; CS=/etc/crowdsec
VID=$CS/bouncers/crowdsec-firewall-bouncer.yaml; ACQ=$CS/acquis.d/ianpf.yaml; CRED=$CS/local_api_credentials.yaml
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }

# ---- copies de l'état d'avant (remis par fin)
cp -a "$NOUS" "$T/nous"; cp -a /var/lib/suricata/rules/suricata.rules "$T/distrib.rules" 2>/dev/null
S_VAR=$(stat -c '%a %U %G' /var/lib/suricata); S_ETC=$(stat -c '%a %U %G' /etc/suricata)
cp -a "$VID" "$T/videur.yaml" 2>/dev/null; cp -a "$ACQ" "$T/acq.yaml" 2>/dev/null; S_CRED=$(stat -c %a "$CRED" 2>/dev/null)
E_EDITEUR=$(systemctl is-enabled suricata.service 2>/dev/null)
pret() {   # pret <secondes> : ianpf-suricata relancé et ses statistiques écrites APRÈS le redémarrage
  local t0 i; t0=$(date -d "$(systemctl show -p ActiveEnterTimestamp --value ianpf-suricata)" +%s 2>/dev/null || echo 0)
  for i in $(seq 1 "$1"); do
    [ "$(tail -1 "$STATS" 2>/dev/null | python3 -I -c "import json,sys,datetime
try: print(int(datetime.datetime.fromisoformat(json.loads(sys.stdin.read())['timestamp']).timestamp()))
except Exception: print(0)")" -gt "$t0" ] && return 0
    sleep 1
  done
  return 1
}
regles() { tail -1 "$STATS" 2>/dev/null | python3 -I -c "import json,sys
try: print(sum(e.get('rules_loaded', 0) for e in json.loads(sys.stdin.read())['stats']['detect']['engines']))
except Exception: print(0)"; }
fin() {
  [ -f "$T/ref" ] && mv -f "$T/ref" "$REF"
  rm -rf "$NOUS"; cp -a "$T/nous" "$NOUS"
  [ -f "$T/distrib.rules" ] && cp -a "$T/distrib.rules" /var/lib/suricata/rules/suricata.rules
  set -- $S_VAR; chown "$2:$3" /var/lib/suricata; chmod "$1" /var/lib/suricata
  set -- $S_ETC; chown "$2:$3" /etc/suricata; chmod "$1" /etc/suricata
  [ -f "$T/videur.yaml" ] && cp -a "$T/videur.yaml" "$VID"; [ -f "$T/acq.yaml" ] && cp -a "$T/acq.yaml" "$ACQ"
  rm -f "$CS/acquis.d/setup.preuve-ppa.yaml"; [ -n "$S_CRED" ] && chmod "$S_CRED" "$CRED"
  [ "$E_EDITEUR" = enabled ] || systemctl disable --now suricata.service >/dev/null 2>&1
  systemctl restart ianpf-suricata crowdsec crowdsec-firewall-bouncer >/dev/null 2>&1; pret 180
  garder_journaux "$T"; rm -rf "$T"
}
trap fin EXIT

# ---- 16:59, rejoué
id suricata >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin --user-group suricata
chown suricata:suricata /var/lib/suricata; chmod 2770 /var/lib/suricata; chmod 750 /etc/suricata
grep -E 'sid: ?22[0-9]{5};' "$T/distrib.rules" 2>/dev/null > /var/lib/suricata/rules/suricata.rules \
  || echo "# jeu réduit (rejeu du 09/12 16:59)" > /var/lib/suricata/rules/suricata.rules
systemctl enable suricata.service >/dev/null 2>&1
printf 'filenames:\n  - /var/log/syslog\nlabels:\n  type: syslog\n' > "$ACQ"
printf 'filenames:\n  - /var/log/auth.log\nlabels:\n  type: syslog\n' > "$CS/acquis.d/setup.preuve-ppa.yaml"
[ -f "$VID" ] && sed -i '/^supported_decisions_types:/,/^[^ -]/{/^supported_decisions_types:/d;/^  - /d}' "$VID"
chmod 644 "$CRED" 2>/dev/null
n0=$(wc -l < "$EVTS" 2>/dev/null || echo 0)
# ---- le crochet de dpkg, tel que posé par install.sh, puis le redémarrage des services
crochet=$(grep -o 'DPkg::Post-Invoke { "[^"]*"' /etc/apt/apt.conf.d/99ianpf-apres-paquets 2>/dev/null | sed 's/^DPkg::Post-Invoke { "//; s/"$//')
sh -c "${crochet:-false}"; rc=$?
r P0 "Crochet dpkg posé par install.sh, exécuté tel quel" "présent, code 0" "${crochet:+présent}${crochet:-ABSENT}, code $rc" $([ -n "$crochet" ] && [ $rc = 0 ]; echo $?)
systemctl restart ianpf-suricata crowdsec crowdsec-firewall-bouncer >/dev/null 2>&1; pret 240; p=$?
n=$(regles)
f=$(python3 -I -c "import re
t=open('/etc/ianpf/suricata.yaml').read(); print(' '.join(re.findall(r'^\s*-\s*(/\S+\.rules)\s*$', t, re.M)))" 2>/dev/null)
m=0; for x in $f; do grep -q 'sid:9900030;' "$x" 2>/dev/null && m=1; done
r P1 "Suricata redémarré : règles chargées" "> 100 (référence + maison), statistiques après le redémarrage" "$n règles (prêt : $([ $p = 0 ] && echo oui || echo NON))" $([ $p = 0 ] && [ "${n:-0}" -gt 100 ]; echo $?)
r P2 "Règle maison 9900030 dans les fichiers lus" "présente, aucun fichier dans /var/lib/suricata" "fichiers : $f" $([ $m = 1 ] && ! grep -q /var/lib/suricata/ <<<"$f"; echo $?)
dr=$(stat -c '%a %U:%G' "$NOUS"); fi640=$(find "$NOUS" -maxdepth 1 -type f ! -name '.*' ! -perm 640 -printf '%f ' 2>/dev/null)
bash /opt/ianpf/bin/ianpf-verif-droits > "$T/droits.txt" 2>&1; vd=$?
r P3 "Droits conformes" "dossier 750 root:ianpf-suricata, fichiers 640, ianpf-verif-droits OK" "$dr ; hors 640 : ${fi640:-aucun} ; verif-droits $vd" \
  $([ "$dr" = "750 root:ianpf-suricata" ] && [ -z "$fi640" ] && [ $vd = 0 ]; echo $?)
ee=$(systemctl is-enabled suricata.service 2>/dev/null); ea=$(systemctl is-active suricata.service 2>/dev/null)
r P4 "Suricata de l'éditeur réactivé par le paquet" "désactivé et arrêté (un seul Suricata)" "$ee / $ea" $([ "$ee" != enabled ] && [ "$ea" != active ]; echo $?)
va=$(systemctl is-active crowdsec-firewall-bouncer); tb=$($BOX nft list tables 2>/dev/null | grep -c ' crowdsec')
r P5 "Videur CrowdSec" "actif, nos réglages (nftables, ban), tables crowdsec posées" "$va ; $(grep -c '^supported_decisions_types:' "$VID") clé(s) ban ; $(grep '^mode:' "$VID") ; $tb table(s)" \
  $([ "$va" = active ] && grep -qx 'mode: nftables' "$VID" && grep -q '^supported_decisions_types:' "$VID" && [ "$tb" -ge 2 ]; echo $?)
r P6 "Acquisitions CrowdSec" "ianpf.yaml = eve.json de Suricata, acquisition « setup » retirée" "$(tr '\n' ' ' < "$ACQ") ; setup : $([ -e "$CS/acquis.d/setup.preuve-ppa.yaml" ] && echo PRÉSENTE || echo retirée)" \
  $(grep -q '/var/log/ianpf/suricata/eve.json' "$ACQ" && grep -q 'suricata-evelogs' "$ACQ" && [ ! -e "$CS/acquis.d/setup.preuve-ppa.yaml" ]; echo $?)
/opt/ianpf/bin/ianpf-crowdsec-hub verifier >/dev/null 2>&1; hv=$?; hb=$(cscli collections list -o raw 2>/dev/null | grep -c '^ianpf/base,')
r P7 "Hub CrowdSec" "ianpf/base présente, rien hors d'elle" "verifier $hv ; ianpf/base : $hb" $([ $hv = 0 ] && [ "$hb" -ge 1 ]; echo $?)
r P8 "Identifiants CrowdSec" "0600" "$(stat -c %a "$CRED")" $([ "$(stat -c %a "$CRED")" = 600 ]; echo $?)
j=$(tail -n +"$((n0 + 1))" "$EVTS" | grep -c '"msg.apres_paquets"')
r P8b "Journal d'activité" "1 ligne « réglages IA-N remis en ordre »" "$j ligne(s)" $([ "$j" -ge 1 ]; echo $?)

# ---- P9 NOTRE dossier cassé, sans référence pour le réparer : la garde doit lever l'alerte
mv -f "$REF" "$T/ref"; head -50 "$NOUS/suricata.rules" > "$T/c"; cp "$T/c" "$NOUS/suricata.rules"
rm -f /run/ianpf/inspection-garde/alerte-detection
n0=$(wc -l < "$EVTS"); systemctl restart ianpf-suricata; pret 240
a=""; for _ in $(seq 1 72); do a=$(tail -n +"$((n0 + 1))" "$EVTS" | grep '"msg.inspection_detection_inactive"' | head -1); [ -n "$a" ] && break; sleep 5; done
r P9 "Notre dossier cassé (50 règles, référence retirée)" "alerte critique « Détection d'intrusion inactive » en moins de 6 min" \
  "$(regles) règles chargées ; $(python3 -I -c "import json,sys
try: e=json.loads(sys.stdin.read()); print(e['gravite'], e['texte'][:120])
except Exception: print('AUCUNE alerte')" <<<"$a")" $(grep -q '"gravite": *"critique"' <<<"$a"; echo $?)

echo; echo "Résultat : $OK réussis, $KO échoués — détail : $OUT"
[ "$KO" = 0 ]
