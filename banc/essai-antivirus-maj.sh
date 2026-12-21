#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : mises à jour de l'antivirus coupables par l'exploitant (FRESHCLAM, décision
# option a du 10/12/2026 : User-Agent de freshclam inchangé, aucun essai réel).
#   A1-A4  bin/ianpf-antivirus-maj : non = clamav-freshclam désactivé et arrêté ; oui = réactivé (jamais au banc) ;
#          état JSON (choix, âge des signatures, seuil 7 jours)
#   A5-A8  bin/ianpf-signatures clamav, mises à jour coupées : AUCUN freshclam ; alerte « signatures antivirus
#          anciennes » à partir de 7 jours (pas avant) ; aucune base = alerte ; coupure levée = comportement d'avant
#   A9-A12 action root « antivirus_maj » (code exigé pour changer), écran Courrier (case + ligne d'information),
#          textes dans les 24 langues, install.sh applique le choix enregistré
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); RACINE=${IANPF_ESSAI_RACINE:-$(dirname "$ICI")}
. "$ICI/sans-droits.sh"   # P29-ESSAIS-ROOT : jamais en root (vrais chemins de la box)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok + 1)); echo "OK    $1"; else ko=$((ko + 1)); echo "ECHEC $1 ${3:+— $3}"; fi; }
mkdir -p "$T/b" "$T/db" "$T/etc"
for f in ianpf-antivirus-maj ianpf-signatures; do tr -d '\r' < "$RACINE/bin/$f" > "$T/$f"; done
printf '#!/bin/sh\n[ "$1" = -q ] && shift\necho "systemctl $*" >> %s/appels\ncase "$1" in is-active) [ -f %s/actif ] ;; *) exit 0 ;; esac\n' "$T" "$T" > "$T/b/systemctl"
printf '#!/bin/sh\necho "freshclam $*" >> %s/appels\n' "$T" > "$T/b/freshclam"
printf '#!/bin/sh\necho "ALERTE $1 $2" >> %s/alertes\n' "$T" > "$T/b/alerte"
chmod +x "$T"/b/*
av() { PATH="$T/b:$PATH" IANPF_ANTIVIRUS_MAJ=$T/etc/antivirus-maj IANPF_CLAMAV_DB=$T/db IANPF_SYSTEMCTL=systemctl IANPF_CONF=${CONF:-/dev/null} bash "$T/ianpf-antivirus-maj" "$@"; }
sig() { PATH="$T/b:$PATH" IANPF_ANTIVIRUS_MAJ=$T/etc/antivirus-maj IANPF_CLAMAV_DB=$T/db IANPF_SIGNATURES_ETAT=$T/etat.json IANPF_AGENT_DIR=$RACINE/agent \
  IANPF_ANTIVIRUS_ALERTE=$T/b/alerte bash "$T/ianpf-signatures" clamav 2>/dev/null; }
: > "$T/appels"; av non; grep -qx 'systemctl disable --now clamav-freshclam.service' "$T/appels" && [ "$(cat "$T/etc/antivirus-maj")" = non ]
v "A1 non : clamav-freshclam désactivé et arrêté, réglage /etc/ianpf/antivirus-maj = non" $? "$(cat "$T/appels")"
: > "$T/appels"; av oui; grep -qx 'systemctl enable --now clamav-freshclam.service' "$T/appels" && [ "$(cat "$T/etc/antivirus-maj")" = oui ]
v "A2 oui : clamav-freshclam réactivé" $? "$(cat "$T/appels")"
echo 'MODE=banc' > "$T/banc.conf"; : > "$T/appels"; CONF=$T/banc.conf av oui; ! grep -q enable "$T/appels"   && grep -qx 'systemctl disable --now clamav-freshclam.service' "$T/appels" && [ "$(cat "$T/etc/antivirus-maj")" = oui ]
v "A3 banc : jamais de téléchargement lancé, clamav-freshclam arrêté et désactivé (oui enregistré seulement)" $? "$(cat "$T/appels")"
touch -d '-3 days' "$T/db/daily.cld"; e=$(av etat)
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["choix"]=="oui" and d["age_jours"]==3 and d["limite_jours"]==7' "$e"
v "A4 état JSON : choix, âge des signatures (3 jours), seuil 7" $? "$e"
av non >/dev/null; : > "$T/appels"; rm -f "$T/alertes"; sig
! grep -q freshclam "$T/appels" && [ ! -s "$T/alertes" ]; v "A5 coupées, signatures de 3 jours : aucun freshclam, pas d'alerte" $? "$(cat "$T/appels" "$T/alertes" 2>/dev/null)"
touch -d '-8 days' "$T/db/daily.cld"; : > "$T/appels"; rm -f "$T/alertes"; sig
! grep -q freshclam "$T/appels" && grep -qx 'ALERTE 8 7' "$T/alertes"; v "A6 coupées, signatures de 8 jours : alerte « signatures antivirus anciennes » (8 j, seuil 7)" $? "$(cat "$T/alertes" 2>/dev/null)"
rm -f "$T/db/daily.cld"; rm -f "$T/alertes"; sig; grep -qx 'ALERTE aucune_base 7' "$T/alertes"; v "A7 coupées, aucune base : alerte" $?
av oui >/dev/null; : > "$T/appels"; sig; grep -q '^freshclam' "$T/appels"; v "A8 réactivées (service arrêté) : freshclam lancé comme avant" $?
A=$(tr -d '\r' < "$RACINE/agent/ianpf_action.py")
grep -q '^    "antivirus_maj": a_antivirus_maj,' <<<"$A" && grep -q '^    "antivirus_maj": lambda p: p.get("choix") != "etat",' <<<"$A" \
  && grep -q 'ANTIVIRUS_MAJ_BIN = "/opt/ianpf/bin/ianpf-antivirus-maj"' <<<"$A"
v "A9 action root « antivirus_maj » enregistrée, code exigé pour changer (lecture libre)" $?
grep -q '@app.post("/courrier/antivirus-maj")' "$RACINE/ui/modules/courrier.py" && grep -q 'action_sensible(req, s, f, "antivirus_maj"' "$RACINE/ui/modules/courrier.py" \
  && grep -q "_('co.av.info')" "$RACINE/ui/gabarits/courrier.html" && grep -q 'name="antivirus_maj"' "$RACINE/ui/gabarits/courrier.html"
v "A10 écran Courrier : case et ligne d'information (code exigé)" $?
python3 - "$RACINE" <<'PY'
import json, glob, os, sys
r = sys.argv[1]; manque = []
fr = json.load(open(os.path.join(r, "ui/langues/courrier/fr.json"), encoding="utf-8"))
# texte imposé à l'identique (choix ElectroniSafe, 10/12/2026 : « du pare-feu », nom du produit dans toute l'interface)
assert fr["co.av.info"] == "Les mises à jour de l'antivirus contactent les serveurs de ClamAV (Cisco, États-Unis) avec l'adresse IP du pare-feu et un identifiant aléatoire propre à l'installation.", "texte imposé : " + fr["co.av.info"]
for f in glob.glob(os.path.join(r, "ui/langues/courrier/*.json")):
    if ".bak" in f: continue
    d = json.load(open(f, encoding="utf-8"))
    manque += [os.path.basename(f) + ":" + k for k in ("co.av.titre", "co.av.case", "co.av.info", "co.av.coupe", "co.av.figees", "co.m.antivirus_maj", "co.m.antivirus_maj_echec") if not d.get(k)]
    if "{n}" not in d.get("co.av.coupe", ""): manque.append(os.path.basename(f) + ":{n}")
n = 0
for f in glob.glob(os.path.join(r, "ui/langues/*.json")):
    if ".bak" in f: continue
    n += 1; d = json.load(open(f, encoding="utf-8"))
    for k in ("msg.antivirus_signatures_anciennes", "msg.antivirus_maj_activee", "msg.antivirus_maj_coupee", "msg.antivirus_maj_echec", "msg.listes_echec"):
        if not d.get(k): manque.append(os.path.basename(f) + ":" + k)
assert n == 24 and not manque, manque
PY
v "A11 textes dans les 24 langues (texte français imposé à l'identique)" $?
grep -ac '^/opt/ianpf/bin/ianpf-antivirus-maj appliquer' <(tr -d '\r' < "$RACINE/install.sh") | grep -qvx 0 && ! grep -ac 'systemctl enable --now clamav-freshclam' <(tr -d '\r' < "$RACINE/install.sh") | grep -qvx 0
v "A12 install.sh applique le choix enregistré (plus d'activation inconditionnelle de freshclam)" $?
echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
