#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve « IA locale en un clic » sur le banc isolé (docs/IA-AUTONOME.md §6).
# Aucun accès à Internet : un FAUX SERVEUR DE FICHIERS (127.0.0.1) sert un faux moteur « Ollama » (petit
# programme Python qui répond à /api/tags et /api/chat, emballé en .tar.zst) et un faux modèle (manifeste +
# couches), décrits avec LEURS empreintes dans /etc/ianpf/ia-locale-banc.json (lu SEULEMENT en MODE=banc ;
# l'empreinte reste vérifiée). Le parcours passe par le VRAI chemin : action root ia_locale → unité passagère
# durcie → téléchargement sous ianpf-ollama → extraction → service ianpf-ollama → test → assistant « locale ».
# Prouve : pas d'installation sans le code ; parcours complet jusqu'à « Prête » ; service sur 127.0.0.1 seulement,
# utilisateur dédié, aucune sortie réseau ; fichier ALTÉRÉ refusé (rien installé) puis « Réessayer » ; reprise
# après coupure ; annulation ; désinstallation un clic ; hôtes de téléchargement jamais bloqués par nos filtres.
# Remise en état à la fin (IA locale désinstallée, fichier de banc retiré, ia.json d'origine).
# Usage : sudo /opt/ianpf/banc/preuve-ia-locale.sh [fichier.md]
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
command -v zstd >/dev/null || { echo "zstd absent (install.sh l'installe)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-ia-locale.md}
L=/opt/ianpf/agent/ianpf_ia_locale.py
BANC=/etc/ianpf/ia-locale-banc.json
TMPD=$(mktemp -d); chmod 755 "$TMPD"
PORT=18931
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ') | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
py() { python3 -B - "$@" <<<"import sys; sys.path.insert(0, '/opt/ianpf/agent'); sys.path.insert(0, '/opt/ianpf/ui')
$(cat)"; }
# Clic de la page : par le compte de l'INTERFACE (ianpf-ui), seul appelant non-root admis par action.sock. En root
# depuis une unité systemd (la batterie tourne dans batterie-*.service), l'appel est refusé AVANT tout contrôle de
# code (« refuse », audit interne ROO-2/ROO-3) : l'essai ne mesurerait plus l'exigence du code.
py_ui() { ( cd / && setpriv --reuid=ianpf-ui --regid=ianpf-ui --init-groups python3 -B - "$@" <<<"import sys; sys.path.insert(0, '/opt/ianpf/ui')
$(cat)" ); }
[ -f /etc/ianpf/ia.json ] && cp -p /etc/ianpf/ia.json "$TMPD/ia.json.origine"

# ------------------------------------------------------------------ faux moteur, faux modèle, faux serveur
mkdir -p "$TMPD/moteur/bin" "$TMPD/srv/v2/blobs" "$TMPD/srv/moteur"
cat > "$TMPD/moteur/bin/ollama" <<'PY'
#!/usr/bin/python3
# faux moteur du banc : écoute OLLAMA_HOST, liste les modèles présents dans OLLAMA_MODELS, répond « OK »
import http.server, json, os, sys
hote, port = os.environ.get("OLLAMA_HOST", "127.0.0.1:11434").rsplit(":", 1)
racine = os.path.join(os.environ.get("OLLAMA_MODELS", ""), "manifests/registry.ollama.ai/library")
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def rep(self, d):
        b = json.dumps(d).encode(); self.send_response(200); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        noms = [f"{m}:{t}" for m in (os.listdir(racine) if os.path.isdir(racine) else []) for t in os.listdir(os.path.join(racine, m))]
        self.rep({"models": [{"name": n} for n in noms]})
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0))); self.rep({"message": {"role": "assistant", "content": "OK"}})
if sys.argv[1:2] == ["serve"]:
    http.server.HTTPServer((hote, int(port)), H).serve_forever()
PY
chmod 755 "$TMPD/moteur/bin/ollama"
tar --zstd -cf "$TMPD/srv/moteur/ollama-linux.tar.zst" -C "$TMPD/moteur" bin
head -c 3145728 /dev/urandom > "$TMPD/couche1"; printf '{"num_ctx": 2048}' > "$TMPD/couche2"
printf '{"model_format":"gguf","model_family":"qwen3"}' > "$TMPD/config"
python3 - "$TMPD" "$PORT" "$BANC" <<'PY'
import base64, hashlib, json, os, shutil, sys
t, port, banc = sys.argv[1], sys.argv[2], sys.argv[3]
H = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
for n in ("couche1", "couche2", "config"):
    shutil.copy(f"{t}/{n}", f"{t}/srv/v2/blobs/sha256:{H(f'{t}/{n}')}")
man = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + H(f"{t}/config"), "size": os.path.getsize(f"{t}/config")},
                  "layers": [{"digest": "sha256:" + H(f"{t}/{n}"), "size": os.path.getsize(f"{t}/{n}")} for n in ("couche1", "couche2")]}).encode()
base = f"http://127.0.0.1:{port}"
mot = f"{t}/srv/moteur/ollama-linux.tar.zst"
f = {"url": base + "/moteur/ollama-linux.tar.zst", "sha256": H(mot), "taille": os.path.getsize(mot)}
modele = lambda tag: {"nom_affiche": "Modèle d'essai", "licence": "Apache-2.0", "registre": base + "/v2",
                      "chemin_manifeste": "manifests/registry.ollama.ai/library/qwen3/" + tag.split(":")[1],
                      "manifeste_sha256": hashlib.sha256(man).hexdigest(), "manifeste_b64": base64.b64encode(man).decode(),
                      "couches": [{"digest": "sha256:" + H(f"{t}/{n}"), "taille": os.path.getsize(f"{t}/{n}")} for n in ("config", "couche1", "couche2")],
                      "taille_totale": sum(os.path.getsize(f"{t}/{n}") for n in ("config", "couche1", "couche2"))}
d = {"version_fichier": 1, "hotes_permis": ["127.0.0.1"], "marge_disque_mo": 64,
     "moteur": {"nom": "Ollama (essai)", "version": "0.0.1", "licence": "MIT", "installe_mo_estime": {"amd64": 1, "arm64": 1},
                "exclure_sans_carte": [], "fichiers": {"amd64": f, "arm64": f}},
     "modeles": {tag: modele(tag) for tag in ("qwen3:0.6b", "qwen3:1.7b", "qwen3:4b", "qwen3:8b", "qwen3:14b", "qwen3:30b")}}
json.dump(d, open(banc, "w"), indent=1); os.chmod(banc, 0o644)
PY
# faux serveur de fichiers : sert $TMPD/srv ; COUPER=n coupe après n octets (une fois), ALTERER=1 inverse 1 bit
cat > "$TMPD/serveur.py" <<'PY'
import http.server, os, re, sys, time
racine, port = sys.argv[1], int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        p = os.path.join(racine, self.path.lstrip("/"))
        if not os.path.isfile(p):
            self.send_response(404); self.end_headers(); return
        b = open(p, "rb").read()
        if os.path.exists(racine + "/../ALTERER"):
            b = b[:-1] + bytes([b[-1] ^ 1])
        m = re.fullmatch(r"bytes=(\d+)-", self.headers.get("Range", "")); d = int(m.group(1)) if m else 0
        self.send_response(206 if m else 200)
        if m: self.send_header("Content-Range", f"bytes {d}-{len(b) - 1}/{len(b)}")
        self.send_header("Content-Length", str(len(b) - d)); self.end_headers()
        if os.path.exists(racine + "/../LENT"):
            time.sleep(15)                       # téléchargement lent : le temps d'annuler (IL11)
        c = racine + "/../COUPER"
        if os.path.exists(c) and len(b) - d > int(open(c).read()):   # coupe le 1er fichier PLUS GROS que n (pas le moteur)
            n = int(open(c).read()); os.remove(c); self.wfile.write(b[d:d + n]); self.wfile.flush(); self.connection.close(); return
        self.wfile.write(b[d:])
with open(racine + "/../serveur.log", "a") as j:
    pass
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
python3 "$TMPD/serveur.py" "$TMPD/srv" "$PORT" </dev/null >/dev/null 2>&1 & SRV=$!
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger 'kill $SRV 2>/dev/null; rm -f "$BANC"; garder_journaux "$TMPD"; rm -rf "$TMPD"'   # P19 : EXIT, INT, TERM ; descendants tués
sleep 1

etat() { py <<'PY'
import ianpf_ia_locale as L
e = L.etat()
print(e["etape"] or "-", e["erreur"] or "-", "installee" if e["installee"] else "non")
PY
}
installer() { py <<'PY'     # le clic, APRÈS le code (l'action est appelée directement, comme le service le fait)
import ianpf_action as A
try:
    A.a_ia_locale({"op": "installer"}); print("lancee")
except A.Refus as e:
    print(e.code)
PY
}
attendre() { for _ in $(seq 1 ${1:-180}); do systemctl is-active -q ianpf-ia-locale-operation || break; sleep 1; done; }

# ------------------------------------------------------------------ 1. sans code : rien
R=$(py_ui <<'PY'
import ianpf_action_client as K
print(K.appeler("ia_locale", {"op": "installer"}).get("erreur", "ok"), K.appeler("ia_locale", {"op": "etat", "url": "http://x"}).get("erreur", "ok"))
PY
)
r IL1 "Installer SANS code / paramètre libre" "elevation_requise parametre" "$R" "$([ "$R" = "elevation_requise parametre" ]; echo $?)"
r IL2 "Aucun téléchargement sans clic" "aucun fichier téléchargé" "$(ls /var/lib/ianpf-ia-locale/telechargements 2>/dev/null | wc -l) fichier(s)" \
  "$([ "$(ls /var/lib/ianpf-ia-locale/telechargements 2>/dev/null | wc -l)" = 0 ]; echo $?)"

# ------------------------------------------------------------------ 2. fichier altéré : refusé, puis Réessayer
touch "$TMPD/ALTERER"
installer >/dev/null; attendre
E=$(etat); rm -f "$TMPD/ALTERER"
r IL3 "Fichier ALTÉRÉ (1 bit)" "échec « empreinte », rien installé" "$E ; moteur : $(ls /opt/ianpf-ia-locale 2>/dev/null | wc -l)" \
  "$(case "$E" in *empreinte*non) [ ! -e /opt/ianpf-ia-locale/actuel ]; echo $?;; *) echo 1;; esac)"

# ------------------------------------------------------------------ 3. reprise après coupure, parcours complet
echo 1048576 > "$TMPD/COUPER"
installer >/dev/null; attendre
E=$(etat)
# partiels : moteur dans telechargements/, couches du modèle dans modeles/blobs/.partiel/ (la coupure tombe sur une couche)
NP=$(ls /var/lib/ianpf-ia-locale/telechargements/*.partiel /var/lib/ianpf-ia-locale/modeles/blobs/.partiel/*.partiel 2>/dev/null | wc -l)
r IL4 "Coupure à 1 Mo puis « Réessayer »" "échec « reseau », partiel gardé" "$E ; partiels : $NP" \
  "$(case "$E" in *reseau*) [ "$NP" -ge 1 ]; echo $?;; *) echo 1;; esac)"
installer >/dev/null; attendre 600
E=$(etat)
r IL5 "Parcours complet (reprise, extraction, service, test)" "pret - installee" "$E" "$([ "$E" = "pret - installee" ]; echo $?)"
U=$(systemctl show -p User --value ianpf-ollama); A4=$(ss -ltnH 'sport = :11434' | awk '{print $4}' | sort -u | tr '\n' ' ')
r IL6 "Service ianpf-ollama" "actif, utilisateur ianpf-ollama, 127.0.0.1:11434 seulement" "$(systemctl is-active ianpf-ollama) ; $U ; $A4" \
  "$(systemctl is-active -q ianpf-ollama && [ "$U" = ianpf-ollama ] && [ "$(echo $A4)" = "127.0.0.1:11434" ]; echo $?)"
# passage 30 (16/12) : l'essai tournait dans l'espace réseau de l'HÔTE, où 10.99.0.254 n'existe pas : le SYN partait
# vers la vraie passerelle (eno2) et la garde de la batterie le jetait avant le filtre du service (ARRÊT 97). Il
# tourne maintenant dans rp-box, où 10.99.0.254 (la « Freebox » du banc) est JOIGNABLE (témoin : sans le filtre, elle
# répond, connexion acceptée ou refusée) ; avec les règles du service, rien ne lui parvient (délai ou refus local).
NSP=""; [ -e /run/netns/rp-box ] && NSP="-p NetworkNamespacePath=/run/netns/rp-box"
essai_sortie() { systemd-run --wait --pipe -q $NSP -p User=ianpf-ollama "$@" \
    python3 -c "import socket,errno; s=socket.socket(); s.settimeout(3); e=s.connect_ex(('10.99.0.254', 80)); print('sortie' if e in (0, errno.ECONNREFUSED) else 'bloquee' if e in (errno.EPERM, errno.EAGAIN, errno.ETIMEDOUT) else 'autre:%d' % e)" 2>&1; }
# sans rp-box, aucun témoin (il partirait par la vraie passerelle de l'hôte) : IL7 en échec
if [ -n "$NSP" ]; then TEMOIN=$(essai_sortie); S=$(essai_sortie -p IPAddressDeny=any -p IPAddressAllow=localhost)
else TEMOIN="rp-box absent"; S="non essayé"; fi
r IL7 "Aucune sortie réseau (mêmes règles que le service)" "témoin sans filtre : sortie ; service : bloquee" "témoin : $TEMOIN ; service : $S" \
  "$([ "$TEMOIN" = sortie ] && [ "$S" = bloquee ]; echo $?)"
F=$(py <<'PY'
import json
c = json.load(open("/etc/ianpf/ia.json")); print(c.get("fournisseur"), c.get("adresse"), c.get("droits"))
PY
)
r IL8 "Assistant réglé seul" "locale http://127.0.0.1:11434 lecture" "$F" "$([ "$F" = "locale http://127.0.0.1:11434 lecture" ]; echo $?)"
P=$(stat -c '%U' /opt/ianpf-ia-locale/actuel/bin/ollama 2>&1)
r IL9 "Moteur installé" "propriétaire root (ianpf-ollama ne peut pas le modifier)" "$P" "$([ "$P" = root ]; echo $?)"

# ------------------------------------------------------------------ 4. annulation, désinstallation
py >/dev/null <<'PY'
import ianpf_action as A
A.a_ia_locale({"op": "desinstaller"})
PY
r IL10 "Désinstaller (un clic)" "service, moteur, modèles retirés ; assistant « aucune »" \
  "$(systemctl is-active ianpf-ollama 2>&1) ; $(ls /opt/ianpf-ia-locale 2>/dev/null | wc -l) ; $(python3 -c 'import json;print(json.load(open("/etc/ianpf/ia.json")).get("fournisseur"))')" \
  "$(! systemctl is-active -q ianpf-ollama && [ ! -e /opt/ianpf-ia-locale/actuel ] && python3 -c 'import json,sys;sys.exit(json.load(open("/etc/ianpf/ia.json")).get("fournisseur")!="aucune")'; echo $?)"
touch "$TMPD/LENT"
installer >/dev/null; sleep 4
py >/dev/null <<'PY'
import ianpf_action as A
A.a_ia_locale({"op": "annuler"})
PY
rm -f "$TMPD/LENT"
attendre 60; E=$(etat)
r IL11 "Annuler en cours d'installation" "arrêt, rien d'installé" "$E" "$(case "$E" in annule*non|*annule*) [ ! -e /opt/ianpf-ia-locale/actuel ]; echo $?;; *) echo 1;; esac)"

# ------------------------------------------------------------------ 5. nos filtres ne bloquent pas les hôtes officiels
H=$(py <<'PY'
import glob, json, ianpf_commun as C, ianpf_categories as K
hotes = json.load(open("/opt/ianpf/etc-modeles/ia-locale.json"))["hotes_permis"]
bloques = []
for h in hotes:
    if not any(h == d or h.endswith("." + d) for d in C.DOMAINES_PROTEGES):
        for z in [K.MENACES_ZONE] + glob.glob(K.ZONES + "/*.zone"):
            try:
                if any(l.split()[0].rstrip(".") in (h, "*." + h) for l in open(z, encoding="utf-8") if l.strip() and not l.startswith(";")):
                    bloques.append(h)
            except OSError:
                pass
print(" ".join(bloques) or "aucun")
PY
)
r IL12 "Hôtes de téléchargement dans nos listes de blocage" "aucun" "$H" "$([ "$H" = aucun ]; echo $?)"

# ------------------------------------------------------------------ remise en état
py >/dev/null 2>&1 <<'PY'
import ianpf_action as A
A.a_ia_locale({"op": "desinstaller"})
PY
if [ -f "$TMPD/ia.json.origine" ]; then cp -p "$TMPD/ia.json.origine" /etc/ianpf/ia.json; else rm -f /etc/ianpf/ia.json; fi   # absent avant = absent après
echo; echo "Bilan : $OK réussis, $KO échoués (détail : $OUT)"
[ "$KO" = 0 ]
