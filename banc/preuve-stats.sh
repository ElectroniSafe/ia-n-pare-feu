#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve des statistiques anonymes : rien sans accord, rien de plus que
# le message annoncé dans le README, aucune donnée personnelle.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : essais réservés au banc (MODE=banc)."; exit 1; }
OUT=/var/lib/ianpf/preuve-stats.md
T=$(mktemp -d); J=$T/recu.jsonl
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > $OUT; echo "|---|---|---|---|---|" >> $OUT
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> $OUT; echo "$v $1 $2 → $4"; }
reg() { python3 - "$1" "$2" <<'EOF'
import sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_commun as C; C.ecrire_conf(sys.argv[1], sys.argv[2])
EOF
}
# D-STATS-1 (09/12) : le choix passe par l'action root « stats_anonymes » (même code que la case de l'interface,
# STATS_CHOIX daté, évènement) ; un « oui » écrit à la main dans ianpf.conf n'envoie plus rien
choix() { python3 -I - "$1" <<'EOF'
import sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_action as A; A.a_stats_anonymes({"choix": sys.argv[1]})
EOF
}
AVANT_S=$(grep -E '^STATS_ANONYMES=' /etc/ianpf/ianpf.conf | cut -d= -f2 | tr -d '"'); AVANT_U=$(grep -E '^STATS_URL=' /etc/ianpf/ianpf.conf | cut -d= -f2 | tr -d '"')
AVANT_C=$(grep -E '^STATS_CHOIX=' /etc/ianpf/ianpf.conf | cut -d= -f2 | tr -d '"')
fin() { reg STATS_ANONYMES "${AVANT_S:-non}"; reg STATS_CHOIX "${AVANT_C:-}"; reg STATS_URL "${AVANT_U:-}"; kill $FS 2>/dev/null; garder_journaux "$T"; rm -rf "$T"; }
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués
python3 /opt/ianpf/banc/faux-stats.py $J </dev/null >/dev/null 2>&1 & FS=$!; sleep 1
cp -a /var/lib/ianpf/stats/stats.json $T/stats.avant 2>/dev/null; rm -f /var/lib/ianpf/stats/stats.json
# AD-B1 (vérification de 5f42abc) : le « non » efface aussi le journal des envois : gardé et remis comme l'état
cp -a /var/lib/ianpf/stats/stats-envoyes.jsonl $T/journal.avant 2>/dev/null
reg STATS_URL "http://127.0.0.1:8091/api/ianpf/stats/v1"

# 0. case jamais cochée (box neuve) : rien ne part
reg STATS_ANONYMES non; reg STATS_CHOIX ""
python3 /opt/ianpf/agent/ianpf_stats.py quotidien >/dev/null; sleep 1
n=$(wc -l < $J 2>/dev/null || echo 0)
r S0 "Case jamais cochée (défaut, D-STATS-1)" "rien n'est envoyé" "$n message(s)" $([ "$n" = 0 ]; echo $?)

# 1. refus : rien ne part
choix non
python3 /opt/ianpf/agent/ianpf_stats.py quotidien >/dev/null; sleep 1
n=$(wc -l < $J 2>/dev/null || echo 0)
r S1 "Statistiques refusées par l'utilisateur" "rien n'est envoyé" "$n message(s)" $([ "$n" = 0 ]; echo $?)

# 1 bis. passage 30 (16/12) : box pas encore mise en service (batterie partie d'une box NEUVE, sans admin.json) :
# même avec l'accord, rien ne part (la question est posée à la mise en service). Prouvé ici, puis les essais
# suivants simulent la mise en service par IANPF_STATS_ESSAI (comme essai-stats-optin), sans créer de compte.
if [ ! -e /etc/ianpf/admin.json ]; then
  choix oui
  res=$(python3 /opt/ianpf/agent/ianpf_stats.py maj); sleep 1
  n=$(wc -l < $J 2>/dev/null || echo 0)
  r S1b "Accord donné, box pas encore mise en service" "rien n'est envoyé (en attente de la mise en service)" "$res ; $n message(s)" \
    $([ "$n" = 0 ] && [ "$res" = "en attente de la mise en service" ]; echo $?)
  choix non; rm -f /var/lib/ianpf/stats/stats.json
  export IANPF_STATS_ESSAI=1
fi

# 2. accord : installation puis « actif », une seule fois par jour
choix oui
python3 /opt/ianpf/agent/ianpf_stats.py quotidien >/dev/null; python3 /opt/ianpf/agent/ianpf_stats.py quotidien >/dev/null; sleep 1
ev=$(python3 -c "import json,sys;print(' '.join(json.loads(l)['evenement'] for l in open(sys.argv[1])))" $J)
r S2 "Accord donné, deux passages le même jour" "installation + actif, une seule fois" "${ev:-rien}" $([ "$ev" = "installation actif" ]; echo $?)

# 3. contenu : exactement les champs annoncés, aucune donnée personnelle
verif=$(python3 - $J <<'EOF'
import json, re, sys
attendu = {"id", "evenement", "jour", "version", "langue", "offre", "alertes_traitees", "menaces_bloquees"}
mauvais = []
for l in open(sys.argv[1]):
    m = json.loads(l)
    if set(m) != attendu: mauvais.append("champs " + ",".join(sorted(set(m) ^ attendu)))
    brut = l
    if re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", brut): mauvais.append("adresse IP")
    if re.search(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", brut, re.I): mauvais.append("adresse matérielle")
    if re.search(r"[a-z0-9-]+\.(com|net|org|fr|xyz|test|example)\b", brut, re.I): mauvais.append("nom de domaine")
    if not re.fullmatch(r"[0-9a-f-]{36}", m["id"]): mauvais.append("identifiant")
print(" ; ".join(sorted(set(mauvais))) or "conforme")
EOF
)
r S3 "Contenu du message" "8 champs annoncés, aucune IP, adresse matérielle ni domaine" "$verif" $([ "$verif" = conforme ]; echo $?)
id=$(python3 -c "import json,sys;print(json.loads(open(sys.argv[1]).readline())['id'])" $J)
mid=$(cat /etc/machine-id); mac=$(cat /sys/class/net/*/address 2>/dev/null | tr '\n' ' ')
lien=$(echo "$mid $mac $(hostname)" | grep -ci "${id//-/}" )
r S4 "Identifiant sans lien avec la machine" "aléatoire" "${id:0:8}… ; lien trouvé : $lien" $([ "$lien" = 0 ]; echo $?)

# 4. adresse non chiffrée vers l'extérieur : refusée
reg STATS_URL "http://198.51.100.90:8090/x"
res=$(python3 /opt/ianpf/agent/ianpf_stats.py maj)
r S5 "Adresse de collecte en clair hors de la machine" "refusée" "$res" $([ "$res" = "adresse refusée" ]; echo $?)

# 5. aperçu : montre le message sans l'envoyer
reg STATS_URL "http://127.0.0.1:8091/api/ianpf/stats/v1"
avant=$(wc -l < $J); python3 /opt/ianpf/agent/ianpf_stats.py apercu >/dev/null; apres=$(wc -l < $J)
r S6 "Commande « apercu »" "affiche sans envoyer" "$avant → $apres message(s)" $([ "$avant" = "$apres" ]; echo $?)

# 6. AE-B2 (vérification de a1168d0) : un VRAI « non » en fin (service d'actions) : identifiant, journal (anciens et
# nouveaux noms, restes) et marque EFFACÉS, constaté ici
choix non; sleep 1
reste=$(for f in stats/stats.json stats/stats-envoyes.jsonl stats.json stats-envoyes.jsonl stats/stats.json.tmp stats/stats-envoyes.jsonl.tmp stats-oui; do
  { [ -e "/var/lib/ianpf/$f" ] || [ -L "/var/lib/ianpf/$f" ]; } && printf '%s ' "$f"; done)
r S7 "Refus donné après un accord (« non »)" "identifiant, journal et marque effacés" "${reste:-rien ne reste}" $([ -z "$reste" ]; echo $?)

# état d'avant du banc : remis par le service d'actions (marque comprise), jamais par une écriture directe ; les
# fichiers d'avant ne reviennent QUE si l'accord d'avant était donné (sinon ils restent effacés, comme il se doit)
if [ "${AVANT_S:-non}" = oui ] && [ -n "${AVANT_C:-}" ]; then
  choix oui
  [ -f $T/stats.avant ] && cp -a $T/stats.avant /var/lib/ianpf/stats/stats.json
  [ -f $T/journal.avant ] && cp -a $T/journal.avant /var/lib/ianpf/stats/stats-envoyes.jsonl
fi
echo >> $OUT; echo "**Bilan : $OK réussis, $KO échoués.** ($(date '+%d/%m/%Y %H:%M'))" >> $OUT
echo "Bilan : $OK réussis, $KO échoués."
# passage 8 (09/12) : code de sortie = échecs comptés (une série ne finit JAMAIS à 0 avec un essai en échec)
[ "${KO:-1}" = 0 ]
