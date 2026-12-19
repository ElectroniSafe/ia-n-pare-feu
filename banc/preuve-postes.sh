#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves du battement de cœur des postes Windows, sur le banc isolé UNIQUEMENT.
#   sudo banc/preuve-postes.sh [fichier-resultat.md]
# Pas de VM Windows sur le serveur de test : un FAUX AGENT (python, même protocole que l'agent C#)
# tourne dans le PC simulé (rp-pc, 10.99.0.10) ; le récepteur et le surveillant tournent dans l'espace
# réseau de la box (rp-box), comme en production :
#   - récepteur SANS droits root (setpriv vers l'utilisateur du service ianpf-postes, aucune capacité), clé TLS copiée comme le
#     ferait LoadCredential de systemd ;
#   - surveillant root, qui isole par C.isoler (vrais ensembles nftables de la box du banc).
# Prouve : appairage par code (défi : la box prouve connaître le code AVANT que l'agent l'envoie),
# code faux refusé, jeton faux refusé, empreinte épinglée fausse = rien n'est envoyé, message trop gros
# refusé, chemin/méthode inconnus refusés, débit borné ; poste « compromis » -> isolé (ensemble
# quarantaine) ; libération -> incident acquitté, pas de ré-isolement ; arrêt propre -> pas d'isolement ;
# poste muet toujours branché -> isolé ; arrêt du SERVICE (sc stop par un attaquant) -> isolé ; le journal
# de transparence ne contient ni jeton ni code ; le récepteur ne tourne pas en root.
# Le port 8444 n'est pas encore ouvert par bin/ianpf-pare-feu (lignes décrites dans docs/AGENT-POSTES.md) :
# l'essai ajoute une règle TEMPORAIRE « preuve-postes » dans la chaîne box, retirée à la fin.
# Les fichiers du module vont dans un dossier temporaire ; seuls le journal de la box (événements de
# type « poste ») et les ensembles de quarantaine (vidés à la fin) sont touchés.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
for n in rp-box rp-pc; do ip netns list | grep -qw "$n" || { echo "Refusé : espace réseau $n absent (banc non monté)."; exit 1; }; done
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
MOD=$SRC/agent/ianpf_postes.py
[ -f "$MOD" ] || { echo "agent/ianpf_postes.py introuvable."; exit 1; }
# paire TLS propre au récepteur des postes (bin/ianpf-certificats) ; ancienne box à clé unique : tls/
TLSP=/etc/ianpf/tls-postes; [ -s $TLSP/cert.pem ] && [ -s $TLSP/cle.pem ] || TLSP=/etc/ianpf/tls
[ -s $TLSP/cert.pem ] && [ -s $TLSP/cle.pem ] || { echo "Certificat du récepteur des postes absent."; exit 1; }
command -v setpriv >/dev/null || { echo "setpriv absent (paquet util-linux)."; exit 1; }
OUT=${1:-/var/lib/ianpf-banc/preuve-postes.md}
PC=10.99.0.10; BOX=${BOX_IP:-10.99.0.1}; PORT=8444; DELAI=20
install -d -m 755 /var/lib/ianpf-banc   # AC-B5 (vérification de a68fa54) : dossier d'essai à ianpf-postes HORS de /var/lib/ianpf
T=$(mktemp -d /var/lib/ianpf-banc/preuve-postes.XXXXXX); chmod 755 "$T"
# identité du récepteur : celle du service de production (ianpf-postes, sans droits root, membre du groupe qui
# lit /etc/ianpf/postes en 0640) ; « nobody » seulement si l'installation ne l'a pas créée. Avec « nobody »,
# les codes d'appairage (root:ianpf-postes 0640) étaient illisibles : « DEFI 404 code » sur un bon code.
if id ianpf-postes >/dev/null 2>&1; then RU=ianpf-postes; RG=ianpf-postes; else RU=nobody; RG=nogroup; fi
mkdir -p "$T/var" "$T/etc" "$T/agent"; chown "$RU:$RG" "$T/var"; chmod 750 "$T/var"
chmod 755 "$T/etc"
install -m 600 -o "$RU" $TLSP/cle.pem "$T/cle"      # comme LoadCredential=cle:… de systemd
install -m 644 $TLSP/cert.pem "$T/cert.pem"
# le récepteur (sans droits) ne lit pas forcément les sources : copie lisible du module
install -d -m 755 "$T/code"; install -m 644 "$SRC/agent/ianpf_postes.py" "$SRC/agent/ianpf_commun.py" "$SRC/agent/ianpf_variables.py" "$T/code/"   # AA-M2 : dépendances d'import comprises
export IANPF_POSTES_DOSSIER=$T/var IANPF_POSTES_ETC=$T/etc IANPF_POSTES_SURV=$T/surveillant.json
export IANPF_POSTES_PORT=$PORT IANPF_POSTES_CLE=$T/cle IANPF_POSTES_CERT=$T/cert.pem
RP=""; SP=""; H8444=""
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-200) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
vrai() { [ "$@" ] && echo 0 || echo 1; }
agent() { ip netns exec rp-pc python3 -I "$T/agent/faux-agent.py" --box "$BOX" --port $PORT --etat "$T/agent" "$@" 2>&1; }
quarantaine() { ip netns exec rp-box nft list set bridge ianpf quarantaine 2>/dev/null | grep -qw "$PC"; }
liberer() { python3 -I -c "import sys; sys.path.insert(0,'$SRC/agent'); import ianpf_commun as C; C.liberer('$PC', auteur='preuve-postes')" >/dev/null 2>&1; }
attendre_quarantaine() { local i; for i in $(seq 1 "$1"); do quarantaine && return 0; sleep 1; done; return 1; }
surv() { python3 -c "import json,sys; s=json.load(open('$T/surveillant.json')); print(s.get(sys.argv[1],{}).get(sys.argv[2],''))" "$1" "$2" 2>/dev/null; }
fin() {
  [ -n "$RP" ] && kill "$RP" 2>/dev/null; [ -n "$SP" ] && kill "$SP" 2>/dev/null; wait 2>/dev/null
  quarantaine && liberer
  [ -n "$H8444" ] && ip netns exec rp-box nft delete rule inet ianpf box handle "$H8444" 2>/dev/null
  garder_journaux "$T"; rm -rf -- "$T"
  for u in $PROD_ACTIFS; do systemctl start "$u"; done
}
# Les services de production (ianpf-postes-recepteur / -surveillant) écoutent le même port 8444 dans
# rp-box et lisent /etc/ianpf/postes : ils répondraient à la place du récepteur d'essai (« DEFI 404 code »).
# Arrêtés pendant l'essai, relancés à la fin s'ils tournaient.
PROD_ACTIFS=""
for u in ianpf-postes-recepteur ianpf-postes-surveillant; do
  systemctl is-active --quiet "$u" && { PROD_ACTIFS="$PROD_ACTIFS $u"; systemctl stop "$u"; }
done
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués

# ------------------------------------------------------------------ faux agent (même protocole que l'agent C#)
cat > "$T/agent/faux-agent.py" <<'PY'
import argparse, base64, hashlib, hmac, http.client, json, os, secrets, socket, ssl, sys
a = argparse.ArgumentParser()
a.add_argument("--box"); a.add_argument("--port", type=int); a.add_argument("--etat")
a.add_argument("cmd"); a.add_argument("args", nargs="*")
o = a.parse_args()
F = os.path.join(o.etat, "etat.json")
def lire():
    try: return json.load(open(F))
    except (OSError, ValueError): return {}
def ecrire(e): json.dump(e, open(F, "w"))
def post(chemin, corps, jeton=None, empreinte=None, brut=None, methode="POST"):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    c = http.client.HTTPSConnection(o.box, o.port, context=ctx, timeout=8)
    c.connect()
    vue = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
    if empreinte and not hmac.compare_digest(vue, empreinte):
        c.close(); return "EMPREINTE_REFUSEE", {}, vue
    d = brut if brut is not None else json.dumps(corps).encode()
    h = {"Content-Type": "application/json"}
    if jeton: h["Authorization"] = "Bearer " + jeton
    c.request(methode, chemin, body=d if methode == "POST" else None, headers=h)
    r = c.getresponse(); t = r.read()
    try: j = json.loads(t)
    except ValueError: j = {}
    return r.status, j, vue
def battement(etat="sain", incidents=(), jeton=None, seq=None):
    e = lire(); e["seq"] = e.get("seq", 0) + 1; ecrire(e)
    corps = {"v": 1, "poste": e["poste"], "seq": seq if seq is not None else e["seq"], "etat": etat, "agent": "0.4.0",
             "systeme": "10.0.22631", "defender": {"temps_reel": True, "cloud": True, "cfa": "audit",
             "asr": {"bloque": 0, "audit": 16, "arret": 0}, "falsification": True, "mode": "normal", "signatures_jours": 0},
             "pare_feu": {"regles": "apprentissage", "profils_actifs": 3, "doublon_script": False},
             "appats": {"poses": 6, "surveilles": 2}, "incidents": list(incidents), "prises_en_main": [],
             "apprentissage": {"entrants": [{"ip": "10.99.0.30", "service": "smb", "n": 2}], "asr_audit": [], "outils_vus": ["anydesk"]},
             "blocages": []}
    return post("/v1/battement", corps, jeton or e["jeton"], e["empreinte"])
c, x = o.cmd, o.args
if c == "appairer":            # appairer CODE : défi puis appairage
    code = x[0].replace("-", "").upper(); nonce = secrets.token_urlsafe(32)
    s, j, vue = post("/v1/defi", {"v": 1, "code_id": code[:4], "nonce": nonce})
    if s != 200: print("DEFI", s, j); sys.exit(1)
    k = hashlib.sha256(("ianpf-postes-v1|" + code).encode()).digest()
    attendu = hmac.new(k, f"defi|{nonce}|{vue}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(attendu, j.get("preuve", "")):
        print("PREUVE_FAUSSE (le code n'a PAS été envoyé)"); sys.exit(3)
    s, j, _ = post("/v1/appairer", {"v": 1, "code": code, "agent": "0.4.0"}, empreinte=vue)
    if s != 200: print("APPAIRER", s, j); sys.exit(1)
    ecrire({"poste": j["poste"], "jeton": j["jeton"], "empreinte": vue, "seq": 0}); print("OK", j["poste"])
elif c == "appairer-direct":   # attaquant qui saute le défi
    s, j, _ = post("/v1/appairer", {"v": 1, "code": x[0], "agent": "0.4.0"}); print(s, j.get("erreur", ""))
elif c == "battement":         # battement [sain|compromis] [id_incident] [processus]
    inc = [{"id": int(x[1]), "type": "appat_renomme", "lieu": "amovible", "processus": x[2] if len(x) > 2 else "rancon.exe",
            "arret": "fait", "heure": 0}] if len(x) > 1 else []
    s, j, _ = battement(x[0] if x else "sain", inc); print(s, json.dumps(j))
elif c == "jeton-faux":
    s, j, _ = battement(jeton="A" * 43); print(s, j.get("erreur", ""))
elif c == "empreinte-fausse":
    e = lire(); vraie = e["empreinte"]; e["empreinte"] = "0" * 64; ecrire(e)
    s, j, _ = battement(); e = lire(); e["empreinte"] = vraie; ecrire(e); print(s)
elif c == "trop-gros":
    e = lire(); s, j, _ = post("/v1/battement", None, e["jeton"], e["empreinte"], brut=b'{"v":1,"x":"' + b"A" * 20000 + b'"}')
    print(s, j.get("erreur", ""))
elif c == "chemin":
    e = lire(); s, j, _ = post(x[0], {"v": 1}, e["jeton"], e["empreinte"], methode=x[1] if len(x) > 1 else "POST"); print(s)
elif c == "arret":
    e = lire(); s, j, _ = post("/v1/arret", {"v": 1, "poste": e["poste"], "raison": x[0]}, e["jeton"], e["empreinte"]); print(s)
elif c == "rafale":
    n = {}
    for _ in range(int(x[0])):
        try: s, j, _ = battement()
        except OSError: s = "err"
        n[s] = n.get(s, 0) + 1
    print(json.dumps(n))
elif c == "jeton":
    print(lire().get("jeton", ""))
PY

# ------------------------------------------------------------------ préparation
printf '{"delai_muet_s": %d, "apprentissage_jours": 7}\n' $DELAI > "$T/etc/reglages.json"
H8444=$(ip netns exec rp-box nft --echo --handle insert rule inet ianpf box tcp dport $PORT accept comment \"preuve-postes\" 2>/dev/null | grep -o 'handle [0-9]*' | cut -d' ' -f2)
recepteur_lancer() {   # passage 30 : fonction, relancée avant les essais 23-25 (limite d'appairages en mémoire)
  ip netns exec rp-box env IANPF_POSTES_ECOUTE="$BOX" BOX_IP="$BOX" MODE=banc setpriv --reuid="$RU" --regid="$RG" --clear-groups --inh-caps=-all \
    --bounding-set=-all --no-new-privs python3 -I "$T/code/ianpf_postes.py" recepteur >> "$T/recepteur.log" 2>&1 </dev/null &
  RP=$!
}
recepteur_lancer
python3 -I "$MOD" surveillant > "$T/surveillant.log" 2>&1 </dev/null &
SP=$!
for _ in $(seq 1 30); do ip netns exec rp-pc bash -c "echo > /dev/tcp/$BOX/$PORT" 2>/dev/null && break; sleep 0.3; done
quarantaine && liberer

# ------------------------------------------------------------------ essais
U=$( { echo "$RP"; pgrep -P "$RP"; } | xargs -r ps -o user= -p | sort -u | tr '\n' ' ')
r 1 "Récepteur sans droits root" "$RU (pas root)" "$U" "$(vrai "$(tr -d ' ' <<<"$U")" = "$RU")"

CODE=$(python3 -I "$MOD" action '{"op":"code","type":"unique","max":1,"heures":1}' | python3 -c "import json,sys;print(json.load(sys.stdin)['code'])")
FAUX=${CODE:0:4}-ZZZZ-ZZZZ-ZZZZ
o=$(agent appairer "$FAUX"); r 2 "Défi avec un code faux" "preuve fausse, code non envoyé" "$o" "$(vrai "$(grep -c PREUVE_FAUSSE <<<"$o")" = 1)"
o=$(agent appairer-direct "$FAUX"); r 3 "Appairage direct avec un code faux" "403" "$o" "$(vrai "${o%% *}" = 403)"
o=$(agent appairer "$CODE"); r 4 "Appairage avec le bon code" "OK p…" "$o" "$(vrai "$(grep -c '^OK p' <<<"$o")" = 1)"
o=$(agent appairer "$CODE"); r 5 "Code à usage unique réutilisé" "refusé" "$o" "$(vrai "$(grep -c '^OK' <<<"$o")" = 0)"
o=$(agent battement sain); r 6 "Battement sain" "200 + réglages" "$o" "$(vrai "$(grep -c '^200 .*apprentissage_fin' <<<"$o")" = 1)"
o=$(agent jeton-faux); r 7 "Jeton faux" "401" "$o" "$(vrai "${o%% *}" = 401)"
o=$(agent empreinte-fausse); r 8 "Empreinte épinglée différente" "rien envoyé" "$o" "$(vrai "$o" = EMPREINTE_REFUSEE)"
o=$(agent trop-gros); r 9 "Message de 20 Ko" "413" "$o" "$(vrai "${o%% *}" = 413)"
o=$(agent chemin /v1/commande); r 10 "Chemin inconnu" "404" "$o" "$(vrai "$o" = 404)"
o=$(agent chemin /v1/battement GET); r 11 "Méthode GET" "405" "$o" "$(vrai "$o" = 405)"

o=$(agent battement compromis 1 rancon-simule.exe)
attendre_quarantaine 20; q=$?
r 12 "Poste compromis (appât renommé)" "isolé (quarantaine)" "$o / quarantaine=$q" "$q"
liberer; sleep 12
a=$(surv acquitte "$(python3 -c "import json;print(json.load(open('$T/agent/etat.json'))['poste'])")")
r 13 "Libération en un clic" "acquitté=1, plus en quarantaine" "acquitte=$a" "$(quarantaine && echo 1 || vrai "$a" = 1)"
o=$(agent battement compromis 1 rancon-simule.exe); sleep 12
r 14 "Même incident redit après libération" "acquitte=1 dans la réponse, pas de ré-isolement" "$o" "$(quarantaine && echo 1 || vrai "$(grep -c '"acquitte": 1' <<<"$o")" = 1)"

agent battement sain >/dev/null; o=$(agent arret extinction); T15=$(date +%s); sleep $((DELAI + 20))
r 15 "Arrêt propre puis silence > délai" "pas d'isolement" "arret=$o" "$(quarantaine && echo 1 || echo 0)"
# audit M6 : un « arrêt propre » forgé (jeton volé) ne rend plus le poste invisible : passé le délai de grâce (banc :
# 60 s), le PC simulé répond toujours (ping) -> arrêt faux, isolé comme un poste muet
sleep $(( T15 + 60 - $(date +%s) > 0 ? T15 + 60 - $(date +%s) : 0 )); attendre_quarantaine 40; q=$?
r 15b "Arrêt annoncé mais le poste répond toujours, délai de grâce passé (audit M6)" "isolé (arrêt faux)" "quarantaine=$q" "$q"
liberer; sleep 12

agent battement sain >/dev/null; sleep $((DELAI + 5)); attendre_quarantaine 30; q=$?
r 16 "Poste muet mais branché (agent tué)" "isolé" "quarantaine=$q" "$q"
liberer; sleep $((DELAI + 15))
r 17 "Après libération, toujours muet" "pas de ré-isolement avant un battement sain" "" "$(quarantaine && echo 1 || echo 0)"

agent battement sain >/dev/null; o=$(agent arret service); sleep $((DELAI + 5)); attendre_quarantaine 30; q=$?
r 18 "Service arrêté (sc stop) puis silence" "isolé" "arret=$o quarantaine=$q" "$q"
liberer

J=$(agent jeton)
n=$(grep -c -- "$J" "$T/var/recus.jsonl" 2>/dev/null); n2=$(grep -c "\"code\": \"${CODE}\"" "$T/var/recus.jsonl" 2>/dev/null)
r 19 "Transparence : messages reçus sans jeton ni code" "0 / 0" "${n:-0} / ${n2:-0}" "$(vrai "${n:-0}${n2:-0}" = 00)"
c=$(grep -c '"cle": "msg.poste_appaire"' /var/lib/ianpf/evenements.jsonl 2>/dev/null)
r 20 "Événements relayés au journal de la box (par le surveillant)" "appairage journalisé" "$c" "$(vrai "${c:-0}" -ge 1)"
sleep 61
o=$(agent rafale 45); r 21 "Rafale de 45 battements en 1 min" "des 429" "$o" "$(vrai "$(grep -c '"429"' <<<"$o")" = 1)"

# audit M12 : une même adresse ne prend jamais plus de 4 places ; une connexion lente est coupée au plus tard en 15 s
o=$(ip netns exec rp-pc python3 -I - "$BOX" "$PORT" <<'PY'
import socket, sys, time
h, p = sys.argv[1], int(sys.argv[2])
cs = [socket.create_connection((h, p), 3) for _ in range(5)]
time.sleep(1)
fermees = 0
for c in cs:
    c.settimeout(0.5)
    try:
        fermees += c.recv(1) == b""
    except socket.timeout:
        pass
    except OSError:
        fermees += 1
import ssl
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
for c in cs:
    c.close()
time.sleep(1)
lente = ctx.wrap_socket(socket.create_connection((h, p), 5))   # poignée de main TLS complète, puis requête au goutte-à-goutte
t0 = time.time(); coupee = None
lente.settimeout(4)
for o in b"POST /v1/battement HTTP/1.1\r\nHost: x\r\nX-Lent: " + b"a" * 40:
    try:
        lente.send(bytes([o]))
        time.sleep(2)
    except OSError:
        coupee = round(time.time() - t0); break
    if time.time() - t0 > 40:
        break
print(f"fermees={fermees} lente_coupee_apres={coupee}")
PY
)
f=$(sed -n 's/.*fermees=\([0-9]*\).*/\1/p' <<<"$o"); c=$(sed -n 's/.*coupee_apres=\([0-9None]*\).*/\1/p' <<<"$o")
r 22 "5 connexions simultanées d'une même adresse, puis une connexion « goutte à goutte » (audit M12)" \
  "la 5e refusée tout de suite ; la lente (requête valide après TLS, 1 octet / 2 s) coupée vers 15 s, pas avant" "$o" \
  $([ "${f:-0}" -ge 1 ] && [ "$c" != None ] && [ -n "$c" ] && [ "$c" -ge 13 ] && [ "$c" -le 21 ]; echo $?)

# revue de sécurité n° 17 (15/12) : un code consommé le reste (retrait du poste, redémarrage) ; deux appairages simultanés
# avec un code à 1 place : un seul passe
# passage 30 (16/12) : les essais 3 à 22 ont déjà usé la limite de 10 appairages par heure et par adresse (23 recevait
# « 429 debit ») : le récepteur d'essai est relancé (limite en mémoire remise à zéro ; codes et consommations restent
# sur disque, ce que 25 prouve).
kill "$RP" 2>/dev/null; wait "$RP" 2>/dev/null; recepteur_lancer
for _ in $(seq 1 30); do ip netns exec rp-pc bash -c "echo > /dev/tcp/$BOX/$PORT" 2>/dev/null && break; sleep 0.3; done
code_nouveau() { python3 -I "$MOD" action "{\"op\":\"code\",\"type\":\"$1\",\"max\":1,\"heures\":1}" | python3 -c "import json,sys;print(json.load(sys.stdin)['code'])"; }
C2=$(code_nouveau unique)
o=$(agent appairer-direct "$C2")
P2=$(python3 -c "import json,sys; p=json.load(open('$T/var/postes.json')); print(next(k for k,v in p.items() if v.get('code')==sys.argv[1]))" "${C2:0:4}" 2>/dev/null)
python3 -I "$MOD" action "{\"op\":\"poste\",\"id\":\"$P2\",\"quoi\":\"retirer\"}" >/dev/null 2>&1
for _ in $(seq 1 30); do python3 -c "import json,sys; sys.exit(sys.argv[1] in json.load(open('$T/var/postes.json')))" "$P2" 2>/dev/null && break; agent chemin /v1/inconnu >/dev/null; sleep 1; done
o2=$(agent appairer-direct "$C2")
r 23 "Code unique consommé, poste RETIRÉ, puis code rejoué (revue de sécurité 17)" "1er 200, poste retiré, 2e 403 code_epuise" "$o / retiré=$P2 / $o2" \
  $([ "${o%% *}" = 200 ] && [ -n "$P2" ] && [ "$o2" = "403 code_epuise" ]; echo $?)
C3=$(code_nouveau deploiement)
# passage 30 : « wait » sans argument attendait AUSSI le récepteur et le surveillant (jamais finis) : série tuée au
# bout d'une heure (rc=124). On n'attend que les 5 appairages.
# passage 30 : 4 et non 5 : le récepteur ne donne que 4 places simultanées par adresse (CONNEXIONS_PAR_IP, audit M12,
# prouvé par 22) ; la 5e était refusée faute de place, ni acceptée ni « code_epuise ».
PIDS=""; for i in 1 2 3 4; do agent appairer-direct "$C3" </dev/null > "$T/simul.$i" 2>&1 & PIDS="$PIDS $!"; done; wait $PIDS
n=$(cat "$T"/simul.* | grep -c '^200'); e=$(cat "$T"/simul.* | grep -c 'code_epuise')
r 24 "4 appairages SIMULTANÉS (4 places par adresse), code à 1 place (revue de sécurité 17)" "exactement 1 accepté, 3 code_epuise" "acceptés=$n épuisés=$e" \
  $([ "$n" = 1 ] && [ "$e" = 3 ]; echo $?)
c=$(python3 -c "import json; print(json.load(open('$T/var/codes-essais.json')).get('conso',{}).get('${C2:0:4}'))" 2>/dev/null)
r 25 "Consommation gardée sur disque (redémarrage du récepteur sans effet)" "conso[code]=1 dans codes-essais.json" "conso=$c" "$(vrai "$c" = 1)"

echo; echo "Résultat : $OK réussis, $KO ratés. Tableau : $OUT"
echo >> "$OUT"; echo "**Résultat : $OK réussis, $KO ratés** ($(date '+%Y-%m-%d %H:%M'))" >> "$OUT"
[ "$KO" = 0 ]
