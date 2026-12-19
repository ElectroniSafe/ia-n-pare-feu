#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { :; }; garder_journaux() { :; }; }
# IA-N Pare-feu — BANC : P14B-GARDE-IDS (10/12/2026). Chaîne complète d'une panne de l'inspection chez un client :
# feu ROUGE, bandeau « Protection en panne », COURRIEL reçu. Au passage 14 bis, Suricata n'analysait plus rien depuis
# 08:12 et seule l'alerte « files manquantes » est partie.
#   sudo banc/preuve-alerte-inspection.sh [fichier-résultat]
# Récepteur de TEST : le faux serveur SMTP du banc (banc/courrier-essais/faux_smtp.py) lancé dans rp-box (127.0.0.1,
# TLS, compte d'essai créé pour cette preuve) ; le produit y envoie par IANPF_SENDMAIL (surcharge /run de
# ianpf-inspection-garde, retirée à la fin). Réglage d'alerte du produit (ALERTE_COURRIEL de /etc/ianpf/ianpf.conf)
# SAUVEGARDÉ, posé sur l'adresse d'essai, puis REMIS à l'octet (vérifié). La vraie boîte mail du banc, ses comptes et
# ses jetons ne sont jamais touchés. Toute la remise est liée à une unité de garde (banc/garde-mesure.sh) : même tuée,
# la preuve ne laisse rien. Limite : le relais Postfix de la box n'est pas dans le chemin (le banc n'a pas de sortie).
#   A1  inspection arrêtée (Suricata stoppé) : les DEUX alertes critiques (files manquantes ET détection inactive)
#   A2  interface : bandeau « Protection en panne » (files ET détection) et feu ROUGE
#   A3  courriel reçu pour chacune : objet attendu dans la langue du site (LANGUE), aucune donnée personnelle
#   A4  une fois par heure au plus : rien de plus pendant 3 passages de la garde
#   A5  remise : réglage d'alerte identique à l'octet, surcharge retirée, Suricata relancé
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
ICI=$(cd "$(dirname "$0")" && pwd -P)
OUT=${1:-/var/lib/ianpf/preuve-alerte-inspection.md}
. "$ICI/garde-mesure.sh"
mesure_dans_unite "$0" "$@" || exit $?
CONF=/etc/ianpf/ianpf.conf
DI=/run/systemd/system/ianpf-inspection-garde.service.d
T=$(mktemp -d /run/ianpf-preuve-alerte.XXXXXX)
case "$T" in ""|/|/run) echo "dossier refusé : $T"; exit 1 ;; esac
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-300) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
cp -p "$CONF" "$T/conf.avant"; H0=$(sha256sum < "$CONF" | cut -c1-64)
# remise COMPLÈTE (jouée par l'unité de garde quand la preuve s'arrête, de quelque façon que ce soit)
cat > "$T/remettre.sh" <<EOF
#!/bin/bash
rm -f "$DI/zz-banc-alertes.conf"; systemctl daemon-reload
if [ -s "$T/conf.avant" ] && ! cmp -s "$T/conf.avant" "$CONF"; then cp -p "$T/conf.avant" "$CONF"; fi
[ -s "$T/smtp.pid" ] && kill "\$(cat "$T/smtp.pid")" 2>/dev/null
systemctl start ianpf-suricata 2>/dev/null
exit 0
EOF
chmod 700 "$T/remettre.sh"
fin() { lever_garde; garder_journaux "$T"; rm -rf "$T"; }
trap fin EXIT; trap "exit 1" TERM INT
GM_NETTOYAGE="/bin/bash $T/remettre.sh"; garde_surcharge || exit 1; surveiller_client
# récepteur d'essai : faux SMTP (TLS, compte d'essai propre à cette preuve) dans rp-box
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=faux-smtp.banc.test" -keyout "$T/k.pem" -out "$T/c.pem" >/dev/null 2>&1
head -c 18 /dev/urandom | base64 | tr -d '/+=' > "$T/mdp"; chmod 600 "$T/mdp" "$T/k.pem"
mkdir -p "$T/recus"; cp "$ICI/courrier-essais/faux_smtp.py" "$ICI/sendmail-faux-smtp.py" "$T/"
ip netns exec rp-box python3 -I "$T/faux_smtp.py" --ecoute 127.0.0.1:2465 --cert "$T/c.pem" --cle "$T/k.pem" \
  --dossier "$T/recus" --utilisateur essai-alertes --mdp-fichier "$T/mdp" > "$T/faux-smtp.log" 2>&1 </dev/null & echo $! > "$T/smtp.pid"
printf '#!/bin/bash\nexec ip netns exec rp-box python3 -I %s/sendmail-faux-smtp.py 2465 essai-alertes %s/mdp\n' "$T" "$T" > "$T/sendmail"
chmod 755 "$T/sendmail"
mkdir -p "$DI"; printf '[Service]\nEnvironment=IANPF_SENDMAIL=%s/sendmail\n' "$T" > "$DI/zz-banc-alertes.conf"; systemctl daemon-reload
# réglage d'alerte : adresse d'essai (détail NON choisi : mode minimal, comme par défaut chez un client)
sed -e '/^ALERTE_COURRIEL=/d' "$T/conf.avant" > "$T/conf.essai"; echo 'ALERTE_COURRIEL="alertes@banc-ianpf.test"' >> "$T/conf.essai"
install -m "$(stat -c %a "$CONF")" -o "$(stat -c %u "$CONF")" -g "$(stat -c %g "$CONF")" "$T/conf.essai" "$CONF"
L=$(sed -n 's/^LANGUE="\{0,1\}\([a-z]*\)"\{0,1\}$/\1/p' "$CONF" | tail -1); L=${L:-fr}
rm -f /run/ianpf/inspection-garde/alerte-manque /run/ianpf/inspection-garde/alerte-detection   # pas de reste de l'heure
T0=$(date +%s)
systemctl stop ianpf-suricata
# A1 : les deux alertes (files après 3 min ; détection : statistiques figées 10 min)
ev() { python3 -I -c 'import json,sys
t0=float(sys.argv[1]); n=0
for l in open("/var/lib/ianpf/evenements.jsonl",encoding="utf-8",errors="replace"):
    try: e=json.loads(l)
    except ValueError: continue
    if e.get("cle")==sys.argv[2] and float(e.get("ts",0))>=t0: n+=1
print(n)' "$T0" "$1" 2>/dev/null; }
for _ in $(seq 1 100); do
  [ "$(ev msg.inspection_files_manquantes)" -ge 1 ] && [ "$(ev msg.inspection_detection_inactive)" -ge 1 ] && [ "$(ls "$T/recus"/*.eml 2>/dev/null | wc -l)" -ge 2 ] && break
  sleep 10
done
nf=$(ev msg.inspection_files_manquantes); nd=$(ev msg.inspection_detection_inactive)
r A1 "Inspection arrêtée : les deux alertes critiques" "files manquantes ET détection inactive" "files=$nf détection=$nd ($(( $(date +%s) - T0 )) s)" \
  $([ "$nf" -ge 1 ] && [ "$nd" -ge 1 ]; echo $?)
# A2 : interface (code installé), jugée sous le compte de l'INTERFACE (ianpf-ui), comme la vraie page.
# P20 (11/12/2026) : lancée en root DANS l'unité de mesure (mesure_dans_unite), la lecture du journal par action.sock
# était REFUSÉE par le service d'actions (journal du banc, 13:04:12 : « refus : appelant uid=0
# (ianpf-banc-mesure-….service) », audit ROO-2/ROO-3 : root admis depuis une session seulement, jamais depuis un service).
# pannes_protection ne voyait alors aucun évènement : « files - rouge » au passage 20 alors que l'alerte « détection
# inactive » était au journal (A1 = 1) et que le même appel, admis, la rend. Si la lecture échoue encore, A2 le DIT.
ui=$(cd / && setpriv --reuid=ianpf-ui --regid=ianpf-ui --init-groups python3 -I -c 'import sys; sys.path[:0]=["/opt/ianpf/ui","/opt/ianpf/agent"]
import ianpf_ui as U, ianpf_action_client as K
lu = K.appeler("lire", {"fichier": "evenements"}, delai=15)
U._CACHE.clear(); p=dict(U.pannes_protection()); s=U.synthese(evts=[], etat={"isolees": {}})
print(*[x for x in ("files" if "pp.inspection_files" in p else "-", "detection" if "pp.detection" in p else "-", s.get("couleur"),
        "" if lu.get("ok") else "(journal illisible : %s)" % lu.get("erreur")) if x])' 2>&1 | tail -1)
r A2 "Interface : bandeau « Protection en panne » et feu" "files detection rouge" "$ui" $([ "$ui" = "files detection rouge" ]; echo $?)
# A3 : courriels reçus par le faux SMTP
python3 -I - "$T/recus" "$L" /opt/ianpf/ui/langues > "$T/a3.txt" 2>&1 <<'PY'
import email, email.header, json, os, re, sys
d, l, lg = sys.argv[1:4]
tr = json.load(open(os.path.join(lg, l + ".json"), encoding="utf-8"))
pre = "[IA-N Pare-feu] " + tr.get("courriel.panne_sujet", "§") + " "
titres = {re.split(r"\s*[:：]\s", tr.get(k, "§"), 1)[0].strip()[:90] for k in ("msg.inspection_files_manquantes", "msg.inspection_detection_inactive")}
perso = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])|(?i:[0-9a-f]{2}(?::[0-9a-f]{2}){5})")
vus, defauts = set(), []
for n in sorted(os.listdir(d)):
    if not n.endswith(".eml"): continue
    m = email.message_from_bytes(open(os.path.join(d, n), "rb").read())
    s = str(email.header.make_header(email.header.decode_header(m.get("Subject", ""))))
    c = m.get_payload(decode=True).decode("utf-8", "replace") if not m.is_multipart() else ""
    if perso.search(s + c): defauts.append("donnée personnelle dans " + n)
    if s.startswith(pre): vus.add(s[len(pre):].split(" (")[0])
attendus = {t.split(" (")[0] for t in titres}
ok = attendus <= vus and not defauts
print("OK" if ok else "KO", "langue=" + l, "reçus=" + str(sorted(vus)), "attendus=" + str(sorted(attendus)), " ".join(defauts))
PY
a3=$(tail -1 "$T/a3.txt")
r A3 "Courriel reçu pour chaque alerte (objet dans la langue du site, aucune donnée personnelle)" "les 2 objets, langue $L" "$a3" $([[ $a3 == OK* ]]; echo $?)
# A4 : une fois par heure au plus (3 passages de la garde)
n1=$(ls "$T/recus"/*.eml 2>/dev/null | wc -l); f1=$nf; d1=$nd
sleep 200
n2=$(ls "$T/recus"/*.eml 2>/dev/null | wc -l)
python3 -I - "$T/recus" > "$T/a4.txt" 2>&1 <<'PY'
import collections, email, email.header, os, sys
c = collections.Counter()
for n in os.listdir(sys.argv[1]):
    if n.endswith(".eml"):
        m = email.message_from_bytes(open(os.path.join(sys.argv[1], n), "rb").read())
        c[str(email.header.make_header(email.header.decode_header(m.get("Subject", ""))))] += 1
print(max(c.values()) if c else 0)
PY
r A4 "Une fois par heure au plus (3 passages de la garde)" "aucune alerte ni courriel répété" \
  "files $f1->$(ev msg.inspection_files_manquantes), détection $d1->$(ev msg.inspection_detection_inactive), courriels $n1->$n2, même objet max $(tail -1 "$T/a4.txt")" \
  $([ "$(ev msg.inspection_files_manquantes)" = "$f1" ] && [ "$(ev msg.inspection_detection_inactive)" = "$d1" ] && [ "$(tail -1 "$T/a4.txt")" = 1 ]; echo $?)
cp -p "$T/recus"/*.eml "$(dirname "$OUT")/" 2>/dev/null || true
# A5 : remise
lever_garde
for _ in $(seq 1 30); do systemctl -q is-active ianpf-suricata && break; sleep 2; done
H1=$(sha256sum < "$CONF" | cut -c1-64)
r A5 "Remise : réglage d'alerte à l'octet, surcharge retirée, Suricata relancé" "identique, absente, actif" \
  "$([ "$H0" = "$H1" ] && echo identique || echo DIFFÉRENT), $([ -e "$DI/zz-banc-alertes.conf" ] && echo PRÉSENTE || echo absente), $(systemctl is-active ianpf-suricata)" \
  $([ "$H0" = "$H1" ] && [ ! -e "$DI/zz-banc-alertes.conf" ] && systemctl -q is-active ianpf-suricata; echo $?)
echo; echo "Bilan : $OK réussis, $KO en échec — $OUT"
echo "" >> "$OUT"; echo "**Bilan : $OK réussis, $KO en échec** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
[ "$KO" = 0 ]
