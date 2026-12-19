#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve du FILTRAGE WEB PAR CATÉGORIES sur le banc isolé (MODE=banc).
# Listes de catégories de TEST locales (aucun téléchargement réel) : la preuve porte sur le mécanisme
# (étiquettes par réseau source, zones RPZ, horaires, liste blanche, refus des listes invalides, statistiques).
#   rp-pc  10.99.0.10 -> politique « bureau » (adulte toujours, réseaux sociaux aux horaires)
#   rp-cam 10.99.0.20 -> politique « cameras » (aucune catégorie)
#   rp-pc2 10.99.0.11 -> politique « defaut »  (aucune catégorie dans cette preuve)
# L'état du filtrage d'avant la preuve (politiques, listes, statistiques) est mis de côté puis remis.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : essais réservés au banc (MODE=banc)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-web.md}
PC="ip netns exec rp-pc"; PC2="ip netns exec rp-pc2"; CAM="ip netns exec rp-cam"; BOX="ip netns exec rp-box"
AG=/opt/ianpf/agent/ianpf_categories.py
W="python3 -I $AG"
CONF=/etc/ianpf/categories.json; D=/var/lib/ianpf/categories; SAUVE=/var/lib/ianpf/.preuve-web-sauvegarde
T=$(mktemp -d); SRC=$T/src
DEBUT=$(date +%s)
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
etat_dns() { $1 dig +time=3 +tries=1 "$2" @10.99.0.254 2>/dev/null | grep -o 'status: [A-Z]*' | cut -d' ' -f2; }
reponse() { $1 dig +short +time=3 +tries=1 "$2" @10.99.0.254 2>/dev/null | tail -1; }
pid_unbound() { systemctl show -p MainPID --value ianpf-unbound; }
rss_unbound() { awk '/^VmRSS:/{print $2}' "/proc/$(pid_unbound)/status" 2>/dev/null || echo 0; }
compte() { python3 -c "import json,sys;s=json.load(open('$D/stats.json'));print(sum(v.get(sys.argv[1],{}).get(sys.argv[2],0) for v in s.get('jours',{}).values()))" "$1" "$2" 2>/dev/null || echo 0; }
ecrire_conf() {   # $1 : texte JSON des politiques ; validé comme par l'interface, puis appliqué
  python3 -I - "$1" "${2:-nxdomain}" <<'PY' || return 1
import json, sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_categories as W
c = W.valider_conf({"reponse": sys.argv[2], "journal_nominatif": {"actif": False, "jours": 7}, "politiques": json.loads(sys.argv[1])})
W.ecrire_json(W.CONF, c, 0o640)
PY
}

# ---------------------------------------------------------------- mise de côté de l'état existant
fin() {
  [ -n "${SUIVI:-}" ] && kill "$SUIVI" 2>/dev/null
  rm -rf "$D"
  [ -d "$SAUVE/categories" ] && mv "$SAUVE/categories" "$D"
  if [ -f "$SAUVE/categories.json" ]; then mv -f "$SAUVE/categories.json" "$CONF"; else rm -f "$CONF"; fi
  rmdir "$SAUVE" 2>/dev/null
  $W appliquer >/dev/null 2>&1
  systemctl try-restart ianpf-categories
  garder_journaux "$T"; rm -rf "$T"
}
[ -e "$SAUVE" ] && { echo "Une preuve précédente n'a pas remis l'état ($SAUVE) : à remettre à la main d'abord."; exit 1; }
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués
mkdir -p "$SAUVE"
[ -d "$D" ] && mv "$D" "$SAUVE/categories"
[ -f "$CONF" ] && cp -a "$CONF" "$SAUVE/categories.json"
mkdir -p "$D"; chmod 755 "$D"
# le service « suivre » (ProtectSystem=strict) voit ce dossier par un montage pris à son démarrage : après le
# remplacement du dossier par l'essai, il écrivait dans l'ancien (« Read-only file system ») -> relancé ici et à la fin
systemctl try-restart ianpf-categories

# ---------------------------------------------------------------- listes de test (format UT1 : <liste>/domains)
mkdir -p "$SRC"/{adult,social_networks,games,gambling,warez}
printf 'adulte.web-banc.test\n# commentaire\n203.0.113.7\n' > "$SRC/adult/domains"
printf 'social.web-banc.test\nwww.social.web-banc.test\n' > "$SRC/social_networks/domains"
{ echo jeu.web-banc.test; for i in $(seq 1 1999); do echo "g$i.web-banc.test"; done; } > "$SRC/games/domains"
# liste empoisonnée : injection de directives de zone, guillemets, débordement
{ echo ok.web-banc.test; for i in 1 2 3; do echo '$INCLUDE /etc/shadow'; echo 'x.test. CNAME rpz-passthru.'; echo 'a"; local-zone: "." always_transparent'; done; } > "$SRC/gambling/domains"
python3 -c "
import random
random.seed(7)
print('\n'.join(f'l{i}-{random.randrange(10**9)}.lourd-web-banc.test' for i in range(100000)))" > "$SRC/warez/domains"

JOUR=$(date +%u); DEMAIN=$(( JOUR % 7 + 1 ))
POL_BASE='{"id":"cameras","nom":"Caméras","reseaux":["10.99.0.20/32"],"categories":{}}'
bureau() {   # $1 jours des horaires, $2 liste blanche (JSON), $3 catégories en plus (JSON, fragment)
  echo "[{\"id\":\"bureau\",\"nom\":\"Bureau\",\"reseaux\":[\"10.99.0.10/32\"],\"categories\":{\"adulte\":\"toujours\",\"reseaux_sociaux\":\"horaire\",\"jeux\":\"toujours\",\"jeux_argent\":\"toujours\"${3:-}},\"horaires\":[{\"jours\":[$1],\"debut\":\"00:00\",\"fin\":\"24:00\"}],\"blanche\":${2:-[]}},$POL_BASE]"
}

# ---------------------------------------------------------------- W1 compilation depuis les listes locales
ecrire_conf "$(bureau "$JOUR")"
$W maj --source-locale "$SRC" > "$T/maj.json" 2>"$T/maj.err"
res=$(python3 -c "import json;m=json.load(open('$T/maj.json'));print(' '.join(f\"{k}:{'ok' if v['ok'] else 'refus'}\" for k,v in sorted(m.items())))")
r W1 "Listes de test validées et compilées" "adult, games, social ok ; gambling refusée" "$res" \
  $([ "$res" = "adult:ok gambling:refus games:ok social_networks:ok" ]; echo $?)
cc=$(/usr/sbin/unbound-checkconf /etc/ianpf/unbound.conf >/dev/null 2>&1; echo $?)
inc=$(grep -c 'categories/unbound-categories.conf' /etc/ianpf/unbound.conf)
r W2 "Configuration DNS après compilation" "unbound-checkconf OK, fichier inclus" "checkconf=$cc, inclus=$inc" $([ "$cc" = 0 ] && [ "$inc" -ge 1 ]; echo $?)

# P14B-W3 (10/12/2026) : passage 14, W3 « '' / NXDOMAIN ». La compilation de W1 tourne hors de l'espace de la box :
# elle ne voit pas les adresses IPv6 des postes (« ip -6 neigh » de rp-box). Le minuteur de la minute
# (ianpf-categories-horaires, espace de la box) les a trouvées à 08:07:00, a recompilé et rechargé Unbound à 08:07:17
# (~5 s sans réponse : rechargement complet, 127 449 noms de menaces) : la 1re question de W3 (attente 3 s) est
# tombée dedans, la réponse NXDOMAIN est partie à 08:07:22, trop tard. Remède : relever les voisins IPv6 DANS l'espace
# de la box maintenant (même code que le minuteur, sous le même verrou ; le minuteur n'a ensuite plus rien de neuf),
# puis attendre que le DNS de la box réponde avant de juger (W3 n'est pas assoupli : NXDOMAIN exigé, un seul essai).
dns_pret() { local i; for i in $(seq 1 60); do [ -n "$(etat_dns "$1" sain.ianpf.test)" ] && return 0; sleep 1; done; return 1; }
$BOX $W horaires >/dev/null 2>&1 || echo "relevé des voisins IPv6 dans l'espace de la box : code $?" >&2
dns_pret "$PC" || echo "DNS de la box muet 60 s après la compilation (W3 jugé quand même)" >&2

# ---------------------------------------------------------------- W3-W5 catégorie bloquée par zone
s1=$(etat_dns "$PC" adulte.web-banc.test); s2=$(etat_dns "$PC" www.adulte.web-banc.test)
r W3 "Zone PC : site de la catégorie « adulte » (et sous-domaine)" "NXDOMAIN" "$s1 / $s2" $([ "$s1" = NXDOMAIN ] && [ "$s2" = NXDOMAIN ]; echo $?)
a=$(reponse "$CAM" adulte.web-banc.test)
r W4 "Zone caméras : même site" "résolu (198.51.100.80)" "${a:-rien}" $([ "$a" = 198.51.100.80 ]; echo $?)
a=$(reponse "$PC2" adulte.web-banc.test)
r W5 "PC hors politique (rp-pc2, politique « defaut » vide)" "résolu" "${a:-rien}" $([ "$a" = 198.51.100.80 ]; echo $?)

# ---------------------------------------------------------------- W6-W7 horaires
s=$(etat_dns "$PC" social.web-banc.test); a=$(reponse "$CAM" social.web-banc.test)
r W6 "Réseaux sociaux, horaire ACTIF (aujourd'hui toute la journée)" "PC NXDOMAIN, caméras résolu" "PC $s, caméras ${a:-rien}" $([ "$s" = NXDOMAIN ] && [ "$a" = 198.51.100.80 ]; echo $?)
p1=$(pid_unbound)
ecrire_conf "$(bureau "$DEMAIN")"
$W horaires; sleep 1
s=$(etat_dns "$PC" social.web-banc.test); p2=$(pid_unbound)
r W7 "Horaire INACTIF (plage seulement demain) : bascule à la minute" "PC NOERROR, Unbound non redémarré" "PC $s, pid $p1 → $p2" $([ "$s" = NOERROR ] && [ "$p1" = "$p2" ]; echo $?)
s=$(etat_dns "$PC" adulte.web-banc.test)
r W8 "Catégorie permanente pendant ce temps" "toujours NXDOMAIN" "$s" $([ "$s" = NXDOMAIN ]; echo $?)

# ---------------------------------------------------------------- W9-W10 liste blanche, menaces
ecrire_conf "$(bureau "$JOUR" '["adulte.web-banc.test","c2-test.banc-ianpf.example"]')"
$W appliquer >/dev/null 2>&1
a=$(reponse "$PC" www.adulte.web-banc.test); s=$(etat_dns "$PC" social.web-banc.test)
r W9 "Liste blanche « adulte.web-banc.test » sur la zone PC" "résolu (prioritaire sur la catégorie), réseaux sociaux toujours bloqués" "${a:-rien} ; social $s" $([ "$a" = 198.51.100.80 ] && [ "$s" = NXDOMAIN ]; echo $?)
s=$(etat_dns "$PC" w9.c2-test.banc-ianpf.example)
r W10 "Menace connue mise en liste blanche" "toujours bloquée (menaces avant liste blanche)" "$s" $([ "$s" = NXDOMAIN ]; echo $?)

# ---------------------------------------------------------------- W11-W13 listes et saisies invalides
ecrire_conf "$(bureau "$JOUR")"
{ for i in $(seq 1 500); do echo "g$i.web-banc.test"; done; } > "$SRC/games/domains"
$W maj --source-locale "$SRC" > "$T/maj2.json" 2>/dev/null
n=$(wc -l < "$D/listes/ut1-games.txt"); g=$(python3 -c "import json;print(json.load(open('$T/maj2.json'))['games']['message'])")
r W11 "Liste qui fond de 2000 à 500 domaines" "refusée, ancienne gardée" "$g ; $n lignes en service" $([ "$n" = 2000 ]; echo $?)
cc=$(/usr/sbin/unbound-checkconf /etc/ianpf/unbound.conf >/dev/null 2>&1; echo $?)
pj=$(grep -c 'shadow\|always_transparent\|rpz-passthru' "$D"/zones/c-*.zone 2>/dev/null | awk -F: '{s+=$2} END{print s+0}')
a=$(reponse "$PC" sain.ianpf.test); s=$(etat_dns "$PC" jeu.web-banc.test)
r W12 "Liste empoisonnée (gambling) : Unbound intact" "checkconf OK, rien d'injecté, DNS répond, autres catégories actives" "checkconf=$cc, injections=$pj, sain=${a:-rien}, jeux=$s" \
  $([ "$cc" = 0 ] && [ "$pj" = 0 ] && [ "$a" = 198.51.100.80 ] && [ "$s" = NXDOMAIN ]; echo $?)
ref=$(python3 -I - <<'PY'
import sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_categories as W
out = []
for pol in ({"id": "x", "blanche": ['a.test"; local-zone: "." always_transparent']}, {"id": "y", "reseaux": ["0.0.0.0/0"]},
            {"id": "z", "reseaux": ["8.8.8.8/32"]}, {"id": "Z;", "categories": {}}):
    try:
        W.action({"op": "politique", "politique": pol}); out.append("ACCEPTÉ")
    except W.Refus as e:
        out.append(e.code)
print(" ".join(out))
PY
)
r W13 "Saisies piégées par l'interface (guillemets, 0.0.0.0/0, adresse publique, identifiant)" "toutes refusées" "$ref" $([ "$ref" = "domaine reseau reseau identifiant" ]; echo $?)

# ---------------------------------------------------------------- W14-W16 statistiques agrégées, pas d'indice de menace
if systemctl is-active -q ianpf-categories; then SUIVI=""; else
  $BOX python3 -I "$AG" suivre >/dev/null 2>&1 </dev/null & SUIVI=$!; sleep 2; fi
avant=$(compte bureau adulte)
for k in 1 2 3; do $PC dig +short +time=2 "s$k.adulte.web-banc.test" @10.99.0.254 >/dev/null; done
for i in $(seq 1 30); do apres=$(compte bureau adulte); [ "$apres" -ge $((avant + 3)) ] && break; sleep 1; done
r W14 "Statistiques : 3 blocages « adulte » depuis le PC" "+3 pour bureau / adulte" "$avant → $apres" $([ "$apres" -ge $((avant + 3)) ]; echo $?)
fuite=$(grep -Ec '10\.99\.|web-banc' "$D/stats.json")
r W15 "Contenu des statistiques" "aucune adresse ni nom de site" "$fuite occurrence(s)" $([ "$fuite" = 0 ]; echo $?)
ind=$(python3 -c "
import json,sys
n=0
for l in open('/var/lib/ianpf/evenements.jsonl'):
    try: e=json.loads(l)
    except ValueError: continue
    if e.get('ts',0)>=$DEBUT and 'web-banc' in json.dumps(e.get('params',{})): n+=1
print(n)")
r W16 "Blocage de catégorie ≠ menace (agent ianpf_agent.py ne lit que [menaces])" "aucun événement « DNS malveillant », aucun indice d'isolement" "$ind événement(s)" $([ "$ind" = 0 ]; echo $?)
j=$([ -e "$D/journal-nominatif.jsonl" ] && echo présent || echo absent)
r W17 "Journal nominatif (désactivé par défaut)" "aucun fichier" "$j" $([ "$j" = absent ]; echo $?)

# ---------------------------------------------------------------- W18 page de blocage (HTTP seulement)
ecrire_conf "$(bureau "$JOUR")" page; $W appliquer >/dev/null 2>&1; sleep 6
a=$(reponse "$PC" adulte.web-banc.test)
c=$($PC curl -s -m 5 -o "$T/page.html" -w '%{http_code}' http://adulte.web-banc.test/ 2>/dev/null)
mot=$(grep -c 'web-banc' "$T/page.html" 2>/dev/null || echo 0)
r W18 "Réponse « page » : site bloqué en http" "adresse de la box, page 403 qui nomme le site" "${a:-rien}, HTTP ${c:-000}, page : $mot" \
  $([ "$a" = "$BOX_IP" ] && [ "$c" = 403 ] && [ "$mot" -ge 1 ]; echo $?)
ecrire_conf "$(bureau "$JOUR")"; $W appliquer >/dev/null 2>&1

# ---------------------------------------------------------------- W19 mémoire réelle d'Unbound par domaine (mesure)
r1=$(rss_unbound)
ecrire_conf "$(bureau "$JOUR" '[]' ',"telechargement":"toujours"')"; $W maj --source-locale "$SRC" >/dev/null 2>&1; sleep 3
r2=$(rss_unbound)
o=$(( (r2 - r1) * 1024 / 100000 ))
# le budget mémoire du code (OCTETS_PAR_DOMAINE) ne doit pas sous-estimer la mesure (sinon la box déborde)
h=$(python3 -I -c "import sys; sys.path.insert(0, '/opt/ianpf/agent'); import ianpf_categories as W; print(W.OCTETS_PAR_DOMAINE)")
s=$($W tester bureau "$(sed -n 6p "$SRC/warez/domains")" | grep -o '"verdict": "[a-z]*"' | cut -d'"' -f4)
r W19 "100 000 domaines chargés (mesure de la mémoire d'Unbound)" "≤ budget du code ($h octets par domaine)" "$(( r1 / 1024 )) → $(( r2 / 1024 )) Mo, ≈ $o octets/domaine ; domaine chargé : $s" $([ "$o" -gt 0 ] && [ "$o" -le "$h" ] && [ "$s" = bloque ]; echo $?)

echo >> "$OUT"; echo "**Bilan : $OK réussis, $KO échoués.** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
echo "Bilan : $OK réussis, $KO échoués."
# passage 8 (09/12) : code de sortie = échecs comptés (une série ne finit JAMAIS à 0 avec un essai en échec)
[ "${KO:-1}" = 0 ]
