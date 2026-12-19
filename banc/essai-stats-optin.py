#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau sortant) : compteurs anonymes = participation VOLONTAIRE
# (D-STATS-1, décision du 09/12/2026 : case non cochée).
#   A. Box fraîchement installée (modèle etc/ianpf.conf + bloc STATS d'install.sh) : STATS_ANONYMES=non, et
#      envoyer() ne part pas : 0 requête HTTP, 0 nom demandé au DNS (getaddrinfo simulé et noté), aucun nom ElectroniSafe.
#   B. Mise à jour d'une box : « oui » hérité de l'ancien défaut (aucun choix noté) -> « non » ; « oui » posé par
#      l'administrateur (évènement msg.config STATS_ANONYMES=oui) -> gardé et daté ; dernier choix « non » -> non.
#   C. Case cochée (action root « stats_anonymes oui », code exigé, évènement) : l'envoi part vers le FAUX portail
#      (http://127.0.0.1, serveur local de l'essai) ; puis « non » : plus rien ne part (réversible).
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import http.server, json, os, re, shutil, socket, subprocess, sys, tempfile, threading

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-stats-optin-")
CONF = os.path.join(TMP, "ianpf.conf")
os.environ.update(IANPF_CONF=CONF, IANPF_STATS_ESSAI="1")
sys.path.insert(0, os.path.join(RACINE, "agent"))
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail and not cond else "", flush=True)


# ---- bloc STATS d'install.sh, joué sur un dossier temporaire (chemins remplacés, rien d'autre)
src = open(os.path.join(RACINE, "install.sh"), encoding="utf-8").read()
debut = src.index("grep -q '^STATS_ANONYMES=' /etc/ianpf/ianpf.conf")
fin = src.index("\nfi\n", src.index("if ! grep -Eq '^STATS_CHOIX=\"?[0-9]{4}-' /etc/ianpf/ianpf.conf; then")) + 4
BLOC = src[debut:fin]


# ABO (11/12/2026) : le bloc recevait des chemins ABSOLUS du système hôte. Sous Windows, « bash » est souvent celui de
# WSL (System32) : « C:\\Users\\…\\etc\\ianpf.conf » y perdait ses barres inverses et le bloc écrivait
# « C:UsersADMINI~1…etcianpf.conf » dans le dossier COURANT (la racine du dépôt : 7 fichiers parasites). Le bloc
# reçoit désormais des chemins RELATIFS et tourne dans le dossier temporaire (cwd) : même effet sous Linux, WSL et
# Git Bash, et rien ne peut plus atterrir dans le dépôt.
def bash_dans(d, bloc):
    return subprocess.run(["bash", "-c", "set -euo pipefail\n" + bloc], capture_output=True, text=True,
                          cwd=os.path.realpath(d))


def installer(conf_initiale, evenements=None):
    d = tempfile.mkdtemp(dir=TMP)
    os.makedirs(os.path.join(d, "etc"), exist_ok=True); os.makedirs(os.path.join(d, "var"), exist_ok=True)
    open(os.path.join(d, "etc", "ianpf.conf"), "w").write(conf_initiale)
    if evenements:
        with open(os.path.join(d, "var", "evenements.jsonl"), "w") as f:
            for e in evenements:
                f.write(json.dumps(e) + "\n")
    bloc = BLOC.replace("/etc/ianpf/ianpf.conf", "etc/ianpf.conf").replace("/var/lib/ianpf", "var")
    r = bash_dans(d, bloc)
    conf = open(os.path.join(d, "etc", "ianpf.conf")).read()
    val = lambda k: (re.findall(rf'(?m)^{k}="?([^"\n]*)"?$', conf) or [None])[-1]
    return r.returncode, val("STATS_ANONYMES"), val("STATS_CHOIX"), r.stderr + r.stdout


modele = open(os.path.join(RACINE, "etc", "ianpf.conf"), encoding="utf-8").read()
rc, v, ch, out = installer(modele)
verifier("A0 installation neuve (modèle) : STATS_ANONYMES=non, aucun choix", rc == 0 and v == "non" and not ch, (rc, v, ch, out))
rc, v, ch, out = installer('MODE="pont"\n')
verifier("A0b installation neuve (conf sans ligne STATS) : non", rc == 0 and v == "non" and ch == "", (rc, v, ch, out))
rc, v, ch, out = installer('MODE="pont"\nSTATS_ANONYMES=oui\nSTATS_URL=\n')
verifier("B1 mise à jour, « oui » hérité de l'ancien défaut (aucun choix noté) : passe à non", rc == 0 and v == "non" and not ch, (rc, v, ch, out))
ev = lambda q, t, auteur="administrateur": {"t": t, "cle": "msg.config", "auteur": auteur, "params": {"quoi": q}}
rc, v, ch, out = installer('MODE="pont"\nSTATS_ANONYMES=oui\n', [ev("ISOLEMENT_AUTO=oui, STATS_ANONYMES=oui", "2026-11-02T10:00:00")])
verifier("B2 mise à jour, « oui » posé par l'administrateur : gardé et daté", rc == 0 and v == "oui" and ch == "2026-11-02T10:00:00", (rc, v, ch, out))
rc, v, ch, out = installer('MODE="pont"\nSTATS_ANONYMES=oui\n', [ev("STATS_ANONYMES=oui", "2026-11-02T10:00:00"),
                                                                ev("STATS_ANONYMES=non", "2026-11-03T10:00:00")])
verifier("B3 dernier choix de l'administrateur = non : non", rc == 0 and v == "non", (rc, v, ch, out))
rc, v, ch, out = installer('MODE="pont"\nSTATS_ANONYMES=oui\n', [ev("STATS_ANONYMES=oui", "2026-11-02T10:00:00", auteur="interface")])
verifier("B4 « oui » venu d'un autre auteur que l'administrateur : non", rc == 0 and v == "non", (rc, v, ch, out))
rc, v, ch, out = installer('MODE="pont"\nSTATS_ANONYMES="oui"\nSTATS_CHOIX="2026-12-01T09:00:00"\n')
verifier("B5 choix déjà daté (oui) : gardé tel quel", rc == 0 and v == "oui" and ch == "2026-12-01T09:00:00", (rc, v, ch, out))

# ---- A. box neuve, case non cochée : aucun envoi, aucun nom demandé
import ianpf_commun as C
C.EVTS, C.VERROU, C.ETAT = (os.path.join(TMP, n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
import ianpf_stats as S
import ianpf_action as A
# passage 11b : marque du choix daté et minuteur, jamais ceux de la machine qui joue l'essai
A.MARQUE_STATS = os.path.join(TMP, "stats-oui")
SYSTEMCTL = []
A.systemctl = lambda op, unite, delai=120: SYSTEMCTL.append((op, unite)) or True
S.ETAT, S.JOURNAL = os.path.join(TMP, "stats.json"), os.path.join(TMP, "stats-envoyes.jsonl")
DEMANDES, RECUS = [], []
_vrai_gai = socket.getaddrinfo


def faux_getaddrinfo(hote, *a, **k):
    DEMANDES.append(hote)
    if hote in ("127.0.0.1", "localhost"):
        return _vrai_gai(hote, *a, **k)
    raise socket.gaierror("essai hors ligne")


socket.getaddrinfo = faux_getaddrinfo


class Faux(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        RECUS.append(self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)))
        self.send_response(200); self.end_headers(); self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


srv = http.server.HTTPServer(("127.0.0.1", 0), Faux)
threading.Thread(target=srv.serve_forever, daemon=True).start()
FAUX = f"http://127.0.0.1:{srv.server_port}/api/ianpf/stats/v1"

open(CONF, "w").write(modele)   # box fraîchement installée : le modèle tel quel (MODE de production, STATS_URL vide)
DEMANDES.clear(); RECUS.clear()
r = [S.envoyer(e) for e in ("installation", "actif")]
verifier("A1 box neuve, case non cochée : envoyer() refusé", all(x == "désactivé" for x in r), r)
verifier("A2 … aucune requête, aucun nom demandé au DNS (ElectroniSafe compris)", not RECUS and not DEMANDES, (DEMANDES, len(RECUS)))
C.ecrire_conf("STATS_URL", FAUX)
DEMANDES.clear(); RECUS.clear()
r = S.envoyer("actif")
verifier("A3 même avec l'adresse du faux portail écrite : rien ne part sans choix", r == "désactivé" and not RECUS and not DEMANDES, (r, DEMANDES))
C.ecrire_conf("STATS_ANONYMES", "oui")   # « oui » écrit sans passer par l'administrateur (ancien défaut)
r = S.envoyer("actif")
verifier("A4 « oui » sans choix daté de l'administrateur : rien ne part", r == "désactivé" and not RECUS, r)
C.ecrire_conf("STATS_ANONYMES", "non")

# ---- C. case cochée par l'administrateur (action root, code exigé)
verifier("C0 action stats_anonymes : changer le choix exige le code, lire l'état non",
         A.SENSIBLES["stats_anonymes"]({"choix": "oui"}) and A.SENSIBLES["stats_anonymes"]({"choix": "non"})
         and not A.SENSIBLES["stats_anonymes"]({"choix": "etat"}))
verifier("C1 état avant : non", A.a_stats_anonymes({"choix": "etat"}).get("choix") == "non")
verifier("M0 sans « oui » : aucune marque (ianpf-stats.service sauté par systemd)", not os.path.exists(A.MARQUE_STATS))
A.a_stats_anonymes({"choix": "oui"})
verifier("M1 « oui » de l'administrateur : marque datée posée, minuteur démarré",
         os.path.exists(A.MARQUE_STATS) and re.match(r"\d{4}-", open(A.MARQUE_STATS).read() or "") is not None
         and ("start", "ianpf-stats.timer") in SYSTEMCTL, (os.path.exists(A.MARQUE_STATS), SYSTEMCTL))
evts = [json.loads(l) for l in open(C.EVTS, encoding="utf-8")] if os.path.exists(C.EVTS) else []
verifier("C2 case cochée : évènement « important » de l'administrateur", any(e.get("cle") == "msg.stats_anonymes_oui"
         and e.get("gravite") == "important" for e in evts), [e.get("cle") for e in evts][-3:])
DEMANDES.clear(); RECUS.clear()
r = S.envoyer("actif")
verifier("C3 case cochée : l'envoi part vers le FAUX portail (127.0.0.1)", len(RECUS) == 1, (r, len(RECUS)))
verifier("C4 … et aucun nom ElectroniSafe demandé", not any("electronisafe" in str(h) for h in DEMANDES), DEMANDES)
A.a_stats_anonymes({"choix": "non"})
RECUS.clear()
r = S.envoyer("actif")
verifier("C5 décochée de nouveau (réversible) : plus rien ne part", r == "désactivé" and not RECUS, r)
verifier("M2 « non » : marque retirée (le service ne s'exécute plus du tout)", not os.path.exists(A.MARQUE_STATS))
SYSTEMCTL.clear(); C.ecrire_conf("MODE", "banc")
A.a_stats_anonymes({"choix": "oui"})
verifier("M2b au banc (MODE=banc) : « oui » pose la marque mais ne démarre PAS le minuteur (batterie : minuteur inactif)",
         os.path.exists(A.MARQUE_STATS) and not SYSTEMCTL, SYSTEMCTL)
A.a_stats_anonymes({"choix": "non"})

# ---- M. passage 11b : ianpf-stats.service a tourné PENDANT l'installation (minuteur relancé, Persistent=true)
u = re.search(r"cat > \$UNITS/ianpf-stats\.service <<EOF\n(.*?)\nEOF\n", src, re.S)
unite = u.group(1) if u else ""
verifier("M3 unité ianpf-stats.service : ConditionPathExists=/var/lib/ianpf/stats-oui dans [Unit]",
         re.search(r"\[Unit\][^\[]*\nConditionPathExists=/var/lib/ianpf/stats-oui\n", unite) is not None, unite[:300])
boucle = src[src.index("\nfor s in $LISTE; do\n  systemctl enable $s"):]
boucle = boucle[:boucle.index("\ndone\n")]
verifier("M4 installation : le minuteur des compteurs n'est ni démarré ni relancé (« ianpf-stats.timer) : ;; »)",
         re.search(r"\n\s*ianpf-stats\.timer\) : ;;", boucle) is not None
         and boucle.index("ianpf-stats.timer)") < boucle.index("*) systemctl restart"), boucle[-400:])
verifier("M5 installation : aucun « systemctl start/restart » des compteurs ailleurs",
         not re.search(r"systemctl[^\n]*(start|restart)[^\n]*ianpf-stats", src), "")
m = re.search(r"\n(install -d -m 755 /var/lib/ianpf\nif grep -Eq '\^STATS_ANONYMES.*?\nfi\n)", src, re.S)
bloc_m = m.group(1) if m else "false"
for nom, conf_t, attendu in (("oui daté", 'STATS_ANONYMES=oui\nSTATS_CHOIX="2026-12-09T10:00:00"\n', True),
                             ("oui sans date", "STATS_ANONYMES=oui\nSTATS_CHOIX=\n", False),
                             ("non daté", 'STATS_ANONYMES=non\nSTATS_CHOIX="2026-12-09T10:00:00"\n', False)):
    d = tempfile.mkdtemp(dir=TMP)
    open(os.path.join(d, "ianpf.conf"), "w").write(conf_t)
    open(os.path.join(d, "stats-oui"), "w").write("vieille marque\n")
    b = bloc_m.replace("/etc/ianpf/ianpf.conf", "ianpf.conf").replace("/var/lib/ianpf", ".")
    rr = bash_dans(d, b)
    marque = open(os.path.join(d, "stats-oui")).read().strip() if os.path.exists(os.path.join(d, "stats-oui")) else None
    ok_ = rr.returncode == 0 and ((marque == "2026-12-09T10:00:00") if attendu else marque is None)
    verifier(f"M6 installation, {nom} : marque {'posée (date du choix)' if attendu else 'retirée'}", ok_, (rr.returncode, marque, rr.stderr[-200:]))
verifier("C6 retrait tracé (msg.stats_anonymes_non)",
         any(json.loads(l).get("cle") == "msg.stats_anonymes_non" for l in open(C.EVTS, encoding="utf-8")))

srv.shutdown()
shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(0 if OK[1] == 0 else 1)
