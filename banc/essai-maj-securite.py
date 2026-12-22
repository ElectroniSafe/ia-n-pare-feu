#!/usr/bin/env python3
# IA-N Pare-feu — essai LOCAL du canal des correctifs de sécurité (22/12/2026), compte SANS droits, Linux ou WSL.
#   python3 -I banc/essai-maj-securite.py
# Faux miroir HTTPS local (certificat jetable, CURL_CA_BUNDLE), clé de versions JETABLE (IANPF_MAJ_CLE : jamais la
# vraie clé), vrai bin/ianpf-maj (sources, verifier-signature), vrai agent/ianpf_maj_securite.py. Le lancement de
# l'installation (systemd-run) et les évènements sont remplacés par des enregistreurs : l'installation réelle
# (téléchargement, contrôle de santé, retour automatique) est prouvée sur une box (docs/PREUVES-MISES-A-JOUR-SECURITE.md).
# Contrôle :
#   S1  fichier signé, version plus récente, mode auto        -> installation lancée pour CETTE version
#   S2  même version, box déjà à jour                         -> rien
#   S3  fichier signé par une autre clé                       -> rien lancé, alerte « signature » (une fois par jour)
#   S4  fichier modifié après signature                       -> idem
#   S5  version plus ANCIENNE que la box                      -> rien
#   S6  mode avertir                                          -> alerte « disponible », rien lancé
#   S7  mode non                                              -> aucune connexion au miroir
#   S8  report 24 h                                           -> rien lancé, évènement « reportée » ; report annulé -> lancé
#   S9  source muette depuis plus de 3 jours                  -> alerte « injoignable » une fois, puis « rétablie »
#   S10 version revenue en arrière il y a moins de 24 h       -> pas de nouvel essai
#   S11 fichier SECURITE mal formé mais signé                 -> refusé (traité comme non fiable)
# Licence : GPL-3.0-or-later
import http.server, json, os, shutil, socketserver, ssl, subprocess, sys, tempfile, threading, time

RACINE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if os.geteuid() == 0:
    sys.exit("à lancer avec un compte SANS droits")
T = tempfile.mkdtemp(prefix="essai-secu-")
ok = ko = 0


def v(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK    " + nom)
    else:
        ko += 1
        print("ECHEC " + nom + (("\n      " + str(detail)[:600]) if detail else ""))


def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)


# ------------------------------------------------------------------ clés, certificat, arbre de la box simulée
for n in ("bonne", "autre"):
    sh("openssl", "genpkey", "-algorithm", "ed25519", "-out", f"{T}/{n}.key")
    sh("openssl", "pkey", "-in", f"{T}/{n}.key", "-pubout", "-out", f"{T}/{n}.pem")
sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
   "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", f"{T}/tls.key", "-out", f"{T}/tls.crt")
os.makedirs(f"{T}/miroir")
os.makedirs(f"{T}/versions/0.4.3")
os.symlink(f"{T}/versions/0.4.3", f"{T}/lien")
BIN = f"{T}/ianpf-maj"
shutil.copy(os.path.join(RACINE, "bin", "ianpf-maj"), BIN)
with open(BIN, "rb") as f:
    b = f.read().replace(b"\r\n", b"\n")
with open(BIN, "wb") as f:
    f.write(b)
os.chmod(BIN, 0o755)


def publier(version, cle="bonne", texte=None, alterer=False, numero="0.4.9"):
    t = texte if texte is not None else f"IA-N Pare-feu securite 1\nversion {version}\n"
    with open(f"{T}/miroir/SECURITE", "w") as f:
        f.write(t)
    sh("openssl", "pkeyutl", "-sign", "-inkey", f"{T}/{cle}.key", "-rawin", "-in", f"{T}/miroir/SECURITE",
       "-out", f"{T}/miroir/SECURITE.sig")
    if alterer:
        with open(f"{T}/miroir/SECURITE", "a") as f:
            f.write("# ajout\n")
    with open(f"{T}/miroir/DERNIERE", "w") as f:
        f.write(numero + "\n")


# ------------------------------------------------------------------ faux miroir HTTPS
REQUETES = []


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=f"{T}/miroir", **k)

    def log_message(self, *a):
        REQUETES.append(self.path)


srv = socketserver.TCPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(f"{T}/tls.crt", f"{T}/tls.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
COUPE = {"oui": False}


def conf(mode="auto"):
    with open(f"{T}/ianpf.conf", "w") as f:
        f.write(f"MODE=production\nMAJ_URL=https://127.0.0.1:{'1' if COUPE['oui'] else PORT}\nMAJ_SOURCES_PUBLIQUES=non\n"
                f"MAJ_SECURITE={mode}\nMAJ_SECURITE_ALERTE_J=3\n")


os.environ.update(IANPF_CONF=f"{T}/ianpf.conf", IANPF_MAJ_CLE=f"{T}/bonne.pem", IANPF_MAJ_CLE_SECOURS=f"{T}/absente.pem",
                  IANPF_MAJ_REVOQUEES=f"{T}/revoquees.txt", CURL_CA_BUNDLE=f"{T}/tls.crt", IANPF_MAJ_SECU_ESSAI="1",
                  IANPF_MAJ_LIEN=f"{T}/lien", IANPF_MAJ_BIN=BIN, IANPF_MAJ_SECU_ETAT=f"{T}/securite.json",
                  IANPF_MAJ_DEPOT=f"{T}/depot", IANPF_MAJ_SECU_CYCLES=f"{T}/cycles.jsonl")
conf()
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_maj_securite as S  # noqa: E402

EVTS, LANCES = [], []
S.C.evenement = lambda g, t, m, cle, auteur="", **p: EVTS.append((g, cle, p))
S.C.prevenir = lambda *a, **k: EVTS.append(("alerte", k.get("cle"), k.get("params")))
S.operation_en_cours = lambda: False
_run = subprocess.run


def faux_run(cmd, *a, **k):
    if cmd and cmd[0] == "systemd-run":
        LANCES.append(cmd[-1])
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return _run(cmd, *a, **k)


S.subprocess.run = faux_run


def tour():
    EVTS.clear()
    LANCES.clear()
    REQUETES.clear()
    S.controler()
    return S.lire_etat()


def cles():
    return [c for _g, c, _p in EVTS]


# S1
publier("0.4.4")
e = tour()
v("S1 fichier signé 0.4.4 > 0.4.3, mode auto -> installation de 0.4.4 lancée", LANCES == ["0.4.4"] and e.get("resultat") == "ok",
  f"lances={LANCES} etat={e}")
def dernier_cycle():
    return json.loads(open(f"{T}/cycles.jsonl").read().splitlines()[-1])


c = dernier_cycle()
v("S1 journal des vérifications : décision installation_lancee, source MAJ_URL signature ok, déclenchement manuel noté",
  c.get("decision") == "installation_lancee" and c["sources"][0].get("signature_catalogue") == "ok"
  and c["sources"][0].get("version_securite") == "0.4.4" and c["declencheur"]["manuel"] is True, c)
v("S1 requêtes : DERNIERE puis SECURITE et SECURITE.sig", {"/DERNIERE", "/SECURITE", "/SECURITE.sig"} <= set(REQUETES), REQUETES)
# S2
os.remove(f"{T}/lien")
os.makedirs(f"{T}/versions/0.4.4", exist_ok=True)
os.symlink(f"{T}/versions/0.4.4", f"{T}/lien")
e = tour()
v("S2 box déjà en 0.4.4 -> rien lancé, attente vide", LANCES == [] and e.get("attente") == "", f"{LANCES} {e.get('attente')}")
# S3
publier("0.4.5", cle="autre")
e = tour()
v("S3 signé par une autre clé -> rien lancé, alerte « signature »", LANCES == [] and "msg.maj_secu_signature" in cles()
  and ("alerte", "msg.maj_secu_signature", {"source": "MAJ_URL"}) in EVTS, EVTS)
e = tour()
v("S3 alerte « signature » au plus une fois par jour", "msg.maj_secu_signature" not in cles(), EVTS)
# S4
st = S.lire_etat(); st.pop("alerte_signature", None); S.ecrire_etat(st)
publier("0.4.5", alterer=True)
e = tour()
v("S4 fichier modifié après signature -> rien lancé, alerte « signature »", LANCES == [] and "msg.maj_secu_signature" in cles(), EVTS)
# S5
publier("0.4.2")
e = tour()
v("S5 journal : version publiée plus récente (0.4.9) non marquée sécurité -> « ignoree »",
  dernier_cycle().get("decision") == "ignoree", dernier_cycle())
# minuteur monotone : systemd laisse dans TRIGGER_TIMER_REALTIME_USEC l'heure du 1er départ (ici : 1 h plus tôt) ;
# TRIGGER_TIMER_MONOTONIC_USEC aussi figé (mesuré sur systemd 259) : l'heure réelle est le démarrage du processus
os.environ.update(TRIGGER_UNIT="ianpf-maj-securite.timer", TRIGGER_TIMER_REALTIME_USEC=str(int((time.time() - 3600) * 1e6)),
                  TRIGGER_TIMER_MONOTONIC_USEC=str(int((time.clock_gettime(time.CLOCK_MONOTONIC) - 7) * 1e6)))
tour()
d = dernier_cycle()["declencheur"]
_ch = open("/proc/self/stat").read().rsplit(")", 1)[1].split()
_bt = next(int(l.split()[1]) for l in open("/proc/stat") if l.startswith("btime "))
attendu = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_bt + int(_ch[19]) / os.sysconf("SC_CLK_TCK")))   # départ = démarrage du processus
v("S5 journal : départ par le minuteur noté (nom, heure RÉELLE du départ, pas celle du 1er départ, manuel=false)",
  d["minuteur"] == "ianpf-maj-securite.timer" and d["manuel"] is False and d["depart_utc"]
  and abs(time.mktime(time.strptime(d["depart_utc"], "%Y-%m-%dT%H:%M:%SZ")) - time.mktime(time.strptime(attendu, "%Y-%m-%dT%H:%M:%SZ"))) <= 5, (d, attendu))
del os.environ["TRIGGER_UNIT"], os.environ["TRIGGER_TIMER_REALTIME_USEC"], os.environ["TRIGGER_TIMER_MONOTONIC_USEC"]
v("S5 version sûre plus ancienne que la box -> rien", LANCES == [] and e.get("resultat") == "ok" and e.get("attente") == "", e)
# S6
publier("0.4.6")
conf("avertir")
e = tour()
v("S6 mode avertir -> alerte « disponible », rien lancé", LANCES == [] and ("alerte", "msg.maj_secu_disponible", {"version": "0.4.6", "courante": "0.4.4"}) in EVTS, EVTS)
e = tour()
v("S6 « disponible » annoncé une seule fois pour une même version", "msg.maj_secu_disponible" not in cles(), EVTS)
# S7
conf("non")
e = tour()
v("S7 mode non -> aucune requête, état « desactive »", REQUETES == [] and LANCES == [] and e.get("resultat") == "desactive", REQUETES)
# S8
conf("auto")
S.reporter(24)
e = tour()
v("S8 report 24 h -> rien lancé, évènement « reportée »", LANCES == [] and "msg.maj_secu_reportee" in cles(), EVTS)
S.reporter(0)
e = tour()
v("S8 report annulé -> installation lancée", LANCES == ["0.4.6"], LANCES)
try:
    S.reporter(5)
    v("S8 report hors liste refusé", False)
except ValueError:
    v("S8 report hors liste refusé", True)
# S9
st = S.lire_etat(); st["dernier_succes"] = time.time() - 4 * 86400; S.ecrire_etat(st)
COUPE["oui"] = True
conf("auto")
e = tour()
v("S9 aucune source depuis 4 jours -> alerte « injoignable » (réseau)", ("alerte", "msg.maj_secu_injoignable_reseau", {"jours": "4"}) in EVTS
  and e.get("en_alerte"), EVTS)
e = tour()
v("S9 alerte « injoignable » au plus une fois par jour", "msg.maj_secu_injoignable_reseau" not in cles(), EVTS)
COUPE["oui"] = False
conf("auto")
e = tour()
v("S9 source revenue -> « rétablie »", "msg.maj_secu_retablie" in cles() and not e.get("en_alerte"), EVTS)
# S10
st = S.lire_etat(); st.update(echec_version="0.4.6", echec_t=time.time()); S.ecrire_etat(st)
e = tour()
v("S10 version revenue en arrière il y a moins de 24 h -> pas de nouvel essai", LANCES == [], LANCES)
st = S.lire_etat(); st["echec_t"] = time.time() - 2 * 86400; S.ecrire_etat(st)
e = tour()
v("S10 au-delà de 24 h -> nouvel essai", LANCES == ["0.4.6"], LANCES)
# S11
st = S.lire_etat(); st.pop("alerte_signature", None); S.ecrire_etat(st)
publier("", texte="IA-N Pare-feu securite 1\nversion 0.4.7; rm -rf /\n")
e = tour()
v("S11 fichier signé mais mal formé -> refusé, rien lancé", LANCES == [] and "msg.maj_secu_signature" in cles(), EVTS)
# S12 installer() : réponses d'ianpf-maj simulées (téléchargement refusé, injoignable, installée, retour automatique)
FAUX = f"{T}/faux-maj"


def faux_maj(tele_rc, tele_err, inst_rc, nouveau=None):
    with open(FAUX, "w") as f:
        f.write("#!/bin/bash\n"
                f'if [ "$1" = telecharger ]; then echo "{tele_err}" >&2; exit {tele_rc}; fi\n'
                + (f'[ "$1" = installer ] && {{ rm -f "{T}/lien"; mkdir -p "{T}/versions/{nouveau}"; ln -s "{T}/versions/{nouveau}" "{T}/lien"; }}\n' if nouveau else "")
                + f"exit {inst_rc}\n")
    os.chmod(FAUX, 0o755)


S.MAJ_BIN = FAUX


def inst(v):
    EVTS.clear()
    S.installer(v)
    return S.lire_etat()


faux_maj(4, "  MAJ_URL : 0.4.7 REFUSÉE (signature absente)", 0)
e = inst("0.4.7")
v("S12 archive refusée au téléchargement -> « refusée » + alerte, rien installé, nouvel essai dans 24 h",
  ("alerte", "msg.maj_secu_refusee", {"version": "0.4.7"}) in EVTS and e.get("echec_version") == "0.4.7"
  and os.path.basename(os.readlink(f"{T}/lien")) == "0.4.4" if os.path.islink(f"{T}/lien") else False, (EVTS, e))
faux_maj(4, "  MAJ_URL : 0.4.7 injoignable", 0)
e = inst("0.4.7")
v("S12 source injoignable -> « en attente » (info, sans alerte)", [c for _g, c, _p in EVTS] == ["msg.maj_secu_attente"], EVTS)
e = inst("0.4.7")
v("S12 « en attente » annoncé une seule fois par version", EVTS == [], EVTS)
faux_maj(0, "", 0, nouveau="0.4.7")
e = inst("0.4.7")
v("S12 installation réussie -> « installée » + alerte (version, précédente)",
  ("alerte", "msg.maj_secu_installee", {"version": "0.4.7", "precedente": "0.4.4"}) in EVTS and e.get("dernier_install_resultat") == "installee", EVTS)
faux_maj(0, "", 3)
e = inst("0.4.8")
v("S12 contrôle de santé raté (code 3) -> « retour automatique » critique + alerte",
  ("alerte", "msg.maj_secu_retour", {"version": "0.4.8", "precedente": "0.4.7"}) in EVTS and e.get("echec_version") == "0.4.8", EVTS)
# état lisible et sans secret
st = json.load(open(f"{T}/securite.json"))
v("état : JSON lisible, aucune clé privée ni chemin de clé", "PRIVATE" not in json.dumps(st) and "bonne.key" not in json.dumps(st))
srv.shutdown()
shutil.rmtree(T, ignore_errors=True)
print(f"\nBilan : {ok} réussis, {ko} échoués.")
sys.exit(1 if ko else 0)
