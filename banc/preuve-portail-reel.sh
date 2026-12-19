#!/bin/bash
# IA-N Pare-feu — preuve de bout en bout CONTRE LE VRAI PORTAIL (option 2 du 16/12/2026) : « J'ai déjà une clé », liaison
# (licence SIGNÉE vérifiée), options payées proposées, sauvegarde chiffrée reçue, alerte reçue, puis RÉINSTALLATION COMPLÈTE de la
# box et retour de la licence (même échéance) et de la configuration (restauration avec le code de récupération d'avant).
# HORS BATTERIE (la batterie interdit tout contact avec le portail réel) : liste d'exceptions banc/essais-exceptions.txt.
# Le connecteur tourne dans l'espace réseau de l'HÔTE du banc (aucune règle nft posée) ; aucun service n'est redémarré.
#   sudo banc/preuve-portail-reel.sh avant <fichier-clé> [résultat.md]   clé d'ESSAI générée par ElectroniSafe (fichier 600)
#     … puis « Libérer pour réinstallation » (espace client ou ElectroniSafe), désinstallation complète et réinstallation …
#   sudo banc/preuve-portail-reel.sh apres <fichier-clé> [résultat.md]
#   sudo banc/preuve-portail-reel.sh nettoyer                              délie la box, remet PORTAIL_URL comme avant
# Le code de récupération et la clé ne sont jamais affichés ni journalisés : /root/preuve-portail-reel (700) seulement.
# Licence : GPL-3.0-or-later
set -u
PHASE=${1:-}
CLEF=${2:-}
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
export AGENT_DIR=$SRC/agent
URL=https://portail.electronisafe.cloud/api/ianpf
W=/root/preuve-portail-reel; mkdir -p $W; chmod 700 $W
# Témoin : une adresse bloquée (menaces-locales.txt, fichier de la LISTE POSITIVE V-B2 du 17/12, plage de documentation
# RFC 5737) ; un fichier hors liste n'est plus sauvegardé (voulu) et ne peut pas servir de témoin
TEMOIN_F=/etc/ianpf/menaces-locales.txt
temoin_present() { [ -s $W/temoin ] && grep -qF "temoin-preuve-reel-$(cat $W/temoin)" "$TEMOIN_F" 2>/dev/null; }
temoin_retirer() { [ -f "$TEMOIN_F" ] || return 0; local t; t=$(mktemp); grep -v "temoin-preuve-reel-" "$TEMOIN_F" > "$t"; cat "$t" > "$TEMOIN_F"; rm -f "$t"; }
OUT=${3:-/var/lib/ianpf/preuve-portail-reel-$PHASE.md}
OK=0; KO=0
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-220) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
py() { env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I - "$@"; }
etat() { python3 -c "import json,sys;e=json.load(open('/var/lib/ianpf/portail/etat.json'));v=e;exec('for k in sys.argv[1].split(\".\"):\n v=v.get(k) if isinstance(v,dict) else None');print('' if v is None else v)" "$1" 2>/dev/null; }
conf_url() {   # PORTAIL_URL : valeur d'avant gardée une seule fois, remise par « nettoyer »
  [ -e $W/portail_url_avant ] || { grep -E '^PORTAIL_URL=' /etc/ianpf/ianpf.conf > $W/portail_url_avant 2>/dev/null || true; }
  py "$1" <<'PY'
import os, sys
sys.path.insert(0, os.environ["AGENT_DIR"]); import ianpf_commun as C
C.ecrire_conf("PORTAIL_URL", sys.argv[1])
PY
}
empreinte_conf() {
  py <<'PY'
import hashlib, os, sys
sys.path.insert(0, os.environ["AGENT_DIR"]); import ianpf_portail as P
h = hashlib.sha256()
for rel in P.fichiers_conf():
    if not rel.startswith("tls/"):
        h.update(rel.encode() + b"\0" + hashlib.sha256(open(os.path.join(P.ETC, rel), "rb").read()).digest())
print(h.hexdigest())
PY
}
photo_conf() {   # {fichier restaurable: contenu} (tls/ exclu, comme la sauvegarde)
  py <<'PY'
import base64, json, os, sys
sys.path.insert(0, os.environ["AGENT_DIR"]); import ianpf_portail as P
print(json.dumps({r: base64.b64encode(P.lire_fichier(r) or b"").decode() for r in P.fichiers_conf() if not r.startswith(P.TLS_GARDES)}))
PY
}
comparer_conf() {   # R10 : fichier par fichier ; ianpf.conf par réglage (filtrer_conf du produit : réglages propres à l'installation gardés)
  py $W/avant.json <<'PY'
import base64, json, os, sys
sys.path.insert(0, os.environ["AGENT_DIR"]); import ianpf_portail as P
avant = {r: base64.b64decode(v) for r, v in json.load(open(sys.argv[1])).items()}
maint = {r: P.lire_fichier(r) or b"" for r in P.fichiers_conf() if not r.startswith(P.TLS_GARDES)}
diff = []
for r in sorted(set(avant) | set(maint)):
    if r not in maint:
        diff.append("absent:" + r)
    elif r not in avant:
        diff.append("en_plus:" + r)
    elif r == "ianpf.conf":
        attendu = P.valeurs_conf(P.filtrer_conf(avant[r], maint[r])[0])
        if attendu != P.valeurs_conf(maint[r]):
            diff.append("ianpf.conf:" + ",".join(sorted(k for k in set(attendu) | set(P.valeurs_conf(maint[r]))
                                                         if attendu.get(k) != P.valeurs_conf(maint[r]).get(k)))[:120])
    elif avant[r] != maint[r]:
        diff.append("diff:" + r)
print("fichiers=%d identiques=%s %s" % (len(avant), "oui" if not diff else "NON", " ".join(diff)[:160]))
sys.exit(1 if diff else 0)
PY
}
activer() {   # « J'ai déjà une clé » par le vrai chemin du produit (ianpf_abonnement.op_activation -> relier)
  py "$1" <<'PY'
import os, sys
sys.path.insert(0, os.environ["AGENT_DIR"]); import ianpf_abonnement as A, ianpf_portail as P
cle = open(sys.argv[1]).read().strip()
try:
    st = A.op_activation(cle)
except P.ErreurPortail as e:
    print("REFUSÉ", e.code, getattr(e, "detail", "")); sys.exit(1)
ab = st.get("abonnement") or {}
print("liaison=%s etat=%s echeance=%s signature=%s" % (st.get("liaison"), ab.get("etat"), ab.get("echeance"),
      "vérifiée" if ab.get("signature") == "verifiee" and os.path.exists(A.CLE_PUBLIQUE) else "NON VÉRIFIÉE"))
PY
}
cycle() { env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT_DIR/ianpf_portail.py" cycle 2>&1; }
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"

case "$PHASE" in
nettoyer)
  [ -e /etc/ianpf/portail.json ] && env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT_DIR/ianpf_portail.py" delier >/dev/null 2>&1
  py <<'PY'
import os, sys
sys.path.insert(0, os.environ["AGENT_DIR"]); import ianpf_commun as C
a = open("/root/preuve-portail-reel/portail_url_avant").read().strip() if os.path.exists("/root/preuve-portail-reel/portail_url_avant") else ""
C.ecrire_conf("PORTAIL_URL", a.split("=", 1)[1] if "=" in a else "")
PY
  temoin_retirer; rm -f -- $W/temoin $W/avant.json /var/lib/ianpf-restauration/code-a-montrer 2>/dev/null
  rm -f $W/portail_url_avant
  echo "nettoyé : délié=$([ -e /etc/ianpf/portail.json ] && echo NON || echo oui), PORTAIL_URL=$(grep -E '^PORTAIL_URL=' /etc/ianpf/ianpf.conf || echo '(vide)')"
  exit 0 ;;
avant|apres) ;;
*) echo "usage : $0 avant|apres <fichier-clé> [résultat.md] | nettoyer"; exit 2 ;;
esac
[ -f "$CLEF" ] && [ "$(stat -c %a "$CLEF")" = 600 ] || { echo "Fichier de clé absent ou pas en 600."; exit 1; }
[ ! -e /etc/ianpf/portail.json ] || { echo "Refusé : la box est déjà reliée (nettoyer d'abord)."; exit 1; }
python3 -c "import cryptography" 2>/dev/null || { echo "python3-cryptography absent."; exit 1; }
inst() { sha256sum /etc/ianpf/abonnement-installation 2>/dev/null | cut -c1-12; }   # empreinte courte, jamais l'identifiant lui-même
conf_url "$URL"

if [ "$PHASE" = avant ]; then
  m=$(activer "$CLEF"); c=$?
  r R1 "« J'ai déjà une clé » sur le vrai portail" "licence active, signée, box reliée" "$m" $([ $c = 0 ] && grep -q "liaison=ok etat=active" <<<"$m" && grep -q "signature=vérifiée" <<<"$m" && [ -e /etc/ianpf/portail.json ]; echo $?)
  CODE_F=/var/lib/ianpf-restauration/code-a-montrer   # dossier du produit depuis la revue « restauration » du 17/12
  [ -s "$CODE_F" ] && install -m 600 "$CODE_F" $W/code
  r R2 "Code de récupération montré une fois" "présent (gardé en 600 hors journal)" "$([ -s $W/code ] && echo présent || echo ABSENT)" $([ -s $W/code ]; echo $?)
  ech=$(grep -o 'echeance=[0-9-]*' <<<"$m" | cut -d= -f2); echo "$ech" > $W/echeance; inst > $W/installation
  m=$(cycle); c=$?
  r R3 "Rapport au vrai portail : options payées proposées" "maj_auto, sauvegarde, alertes proposées" "rc=$c propositions=$(etat propositions)" \
    $([ $c = 0 ] && [ "$(etat propositions.sauvegarde)" = True ] && [ "$(etat propositions.alertes)" = True ] && [ "$(etat propositions.maj_auto)" = True ]; echo $?)
  temoin_retirer; openssl rand -hex 8 > $W/temoin
  printf '198.51.100.77  # temoin-preuve-reel-%s\n' "$(cat $W/temoin)" >> "$TEMOIN_F"
  empreinte_conf > $W/h0
  photo_conf > $W/avant.json; chmod 600 $W/avant.json   # fichiers restaurables tels que sauvegardés (comparés en R10)
  m=$(env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT_DIR/ianpf_portail.py" sauvegarder 2>&1); c=$?
  r R4 "Sauvegarde chiffrée envoyée au vrai portail" "acceptée" "rc=$c $(tail -1 <<<"$m")" $([ $c = 0 ]; echo $?)
  m=$(py <<'PY'
import os, sys, time
sys.path.insert(0, os.environ["AGENT_DIR"]); import ianpf_portail as P
c = P.conf_portail()
try:
    r = P.appeler(c["url"], "/api/v1/alerte", {"protocole": P.PROTOCOLE, "site": c["site"], "type": "preuve-reelle",
                                               "heure": P.heure_utc(time.time()), "gravite": "critique"}, c["jeton"])
    print("ok" if r.get("ok") else "réponse=%s" % r)
except P.ErreurPortail as e:
    print("REFUSÉ", e.code)
PY
)
  r R5 "Alerte critique reçue par le vrai portail" "acceptée" "$m" $([ "$m" = ok ]; echo $?)
  m=$(echo "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA" | env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT_DIR/ianpf_portail.py" restaurer 2>&1); c=$?
  r R6 "Restauration avec un faux code" "refusée, configuration inchangée" "rc=$c $(grep -o 'code_faux' <<<"$m" | head -1)" $([ $c != 0 ] && [ "$(empreinte_conf)" = "$(cat $W/h0)" ]; echo $?)
  # la box ne reste pas reliée entre les deux phases (aucun contact du service avec le portail réel) : le jeton est oublié
  # SANS « délier » (qui effacerait les sauvegardes du portail, comme promis) : c'est la panne / réinstallation simulée
  rm -f /etc/ianpf/portail.json
  r R7 "Fin de phase : la box oublie sa liaison (panne simulée)" "portail.json retiré, sauvegarde gardée au portail" "$([ -e /etc/ianpf/portail.json ] && echo PRÉSENT || echo retiré)" $([ ! -e /etc/ianpf/portail.json ]; echo $?)
else
  r R8 "Box réinstallée : aucun identifiant d'installation ni liaison" "absents" "identifiant=$([ -e /etc/ianpf/abonnement-installation ] && echo PRÉSENT || echo absent) liaison=$([ -e /etc/ianpf/portail.json ] && echo PRÉSENTE || echo absente)" $([ ! -e /etc/ianpf/abonnement-installation ] && [ ! -e /etc/ianpf/portail.json ]; echo $?)
  temoin_present && r R8b "Configuration d'avant absente" "témoin absent" "témoin PRÉSENT" 1 || r R8b "Configuration d'avant absente" "témoin absent" "absent" 0
  m=$(activer "$CLEF"); c=$?
  r R9 "« J'ai déjà une clé » après réinstallation" "licence revenue, même échéance (temps restant gardé)" "$m ; avant=$(cat $W/echeance)" \
    $([ $c = 0 ] && grep -q "liaison=ok etat=active" <<<"$m" && grep -q "echeance=$(cat $W/echeance)" <<<"$m"; echo $?)
  I=$(inst)
  r R9b "Nouvelle installation reconnue par le portail" "identifiant neuf, différent de celui d'avant" "avant=$(cat $W/installation) maintenant=$I" $([ -n "$I" ] && [ -s $W/installation ] && [ "$I" != "$(cat $W/installation)" ]; echo $?)
  m=$(cycle); c=$?
  # revue du 17/12 : deux temps (ouvrir et montrer, puis appliquer après confirmation)
  m=$(env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT_DIR/ianpf_portail.py" restaurer < $W/code 2>&1) \
    && m=$(env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT_DIR/ianpf_portail.py" appliquer-restauration 2>&1); c=$?
  d=$(comparer_conf); dc=$?
  r R10 "Restauration de la sauvegarde d'avant (ancien code)" "chaque fichier restaurable identique (ianpf.conf : réglages repris identiques, ceux de CETTE installation gardés), témoin revenu" "rc=$c $(tail -1 <<<"$m") $d témoin=$(temoin_present && echo revenu || echo absent)" \
    $([ $c = 0 ] && [ $dc = 0 ] && temoin_present; echo $?)
  m=$(env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT_DIR/ianpf_portail.py" delier 2>&1); c=$?
  r R11 "Délier : le portail est prévenu (effacement promis)" "délié, secrets locaux effacés" "rc=$c portail.json=$([ -e /etc/ianpf/portail.json ] && echo PRÉSENT || echo effacé)" $([ $c = 0 ] && [ ! -e /etc/ianpf/portail.json ]; echo $?)
  shred -u $W/code 2>/dev/null || rm -f $W/code
fi
echo; echo "$OK OK, $KO échec(s) — détail : $OUT"
[ $KO = 0 ]
