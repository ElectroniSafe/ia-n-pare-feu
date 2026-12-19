#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau) : « Antivirus du courrier inactif » (10/12/2026).
# Faux clamd (socket Unix qui répond « PONG »), faux systemctl (relance qui réussit ou non), vrai code :
# agent/ianpf_antivirus_garde.py (garde) et ianpf_courrier.noter_antivirus (compteur des courriers non analysés).
#   A. clamd arrêté, relance réussie : UNE relance, aucune alerte, état « ok » ;
#   B. clamd arrêté, relance ratée : alerte critique avec la cause et le BON compteur, état « panne » (feu rouge) ;
#   C. panne qui dure : ni 2e relance ni 2e alerte dans l'heure ;
#   D. clamd remis en marche : état « ok », compteur remis à zéro, l'alerte disparaît ;
#   E. antivirus NON choisi : ni relance ni alerte, état « non_choisi » ;
#   F. base de signatures absente : cause « signatures » ;
#   G. page : la panne ne s'affiche que si l'état vaut « panne » ;
#   H. (PREUVE-MAJ) clamd en DÉMARRAGE (activating, ou actif depuis moins de 180 s : chargement des signatures) : ni
#      relance (elle le tuerait et recommencerait le chargement) ni alerte ; actif depuis longtemps et muet : relance.
# L'ancien code (sans garde) échoue : le module n'existe pas.
#   python3 banc/essai-antivirus.py
# Licence : GPL-3.0-or-later
import importlib, json, os, shutil, socket, sys, tempfile, threading, time, types

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.environ.get("IANPF_ESSAI_RACINE") or os.path.dirname(ICI)
sys.path.insert(0, os.path.join(RACINE, "agent"))
ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1; print("OK    " + nom)
    else:
        ko += 1; print("ECHEC " + nom + (" — " + str(detail)[:300] if detail else ""))


T = tempfile.mkdtemp(prefix="ianpf-essai-antivirus.")
FAUX = os.path.join(T, "faux"); FB = os.path.join(T, "bin"); BASE = os.path.join(T, "clamav")
for d in (FAUX, FB, BASE):
    os.makedirs(d)
SOCK = os.path.join(T, "clamd.ctl")
with open(os.path.join(FB, "systemctl"), "w") as f:
    f.write('#!/bin/sh\necho "$*" >> "%s/appels"\ncase "$1" in\n'
            '  is-active) [ -f "%s/actif" ] && exit 0 || exit 3 ;;\n'
            '  restart) [ -f "%s/relance-ok" ] && { touch "%s/actif"; touch "%s/demarrer"; } ; exit 0 ;;\n'
            '  show) [ -f "%s/show" ] && cat "%s/show" ; exit 0 ;;\n'
            '  *) exit 0 ;;\nesac\n' % ((FAUX,) * 7))
with open(os.path.join(FB, "logger"), "w") as f:
    f.write("#!/bin/sh\nexit 0\n")
for x in ("systemctl", "logger"):
    os.chmod(os.path.join(FB, x), 0o755)
os.environ.update(PATH=FB + ":/usr/bin:/bin", IANPF_CLAMD=SOCK, IANPF_CLAMAV_BASE=BASE, IANPF_CLAMD_BIN=os.path.join(T, "clamd"),
                  IANPF_ANTIVIRUS_ETAT=os.path.join(T, "antivirus-garde.json"), IANPF_COURRIER_DIR=os.path.join(T, "courrier"),
                  IANPF_ANTIVIRUS_COMPTEUR=os.path.join(T, "courrier", "antivirus.json"), IANPF_ANTIVIRUS_ATTENTE="3",
                  IANPF_ANTIVIRUS_DELAI_PING="1", IANPF_COURRIER_ANTIVIRUS="oui", IANPF_CONF=os.path.join(T, "ianpf.conf"))
open(os.environ["IANPF_CONF"], "w").write("MODE=banc\n")
for n in ("main.cvd", "daily.cld"):
    open(os.path.join(BASE, n), "w").write("x")

# faux ianpf_commun : évènements et alertes notés (jamais de courriel ni de portail pendant l'essai)
EVTS, ALERTES = [], []
C = types.ModuleType("ianpf_commun")
C.evenement = lambda g, ty, m, cle, auteur="agent", **p: EVTS.append((g, cle, p))
C.prevenir = lambda sujet, texte, **k: ALERTES.append((sujet, texte))
sys.modules["ianpf_commun"] = C


class FauxClamd:
    def __init__(self):
        self.s = None; self.fin = False
        threading.Thread(target=self.veille, daemon=True).start()

    def demarrer(self):
        if self.s:
            return
        try:
            os.unlink(SOCK)
        except OSError:
            pass
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(SOCK); s.listen(5); self.s = s
        threading.Thread(target=self.servir, args=(s,), daemon=True).start()

    def arreter(self):
        if self.s:
            self.s.close(); self.s = None
        for p in (SOCK, os.path.join(FAUX, "actif"), os.path.join(FAUX, "demarrer")):
            try:
                os.unlink(p)
            except OSError:
                pass

    def servir(self, s):
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                if c.recv(64).startswith(b"zPING"):
                    c.sendall(b"PONG\0")
            except OSError:
                pass
            c.close()

    def veille(self):   # « systemctl restart » réussi -> le faux clamd démarre (comme socket + service)
        while not self.fin:
            if os.path.exists(os.path.join(FAUX, "demarrer")) and not self.s:
                self.demarrer()
            time.sleep(0.1)


def appels():
    try:
        return open(os.path.join(FAUX, "appels")).read().split("\n")
    except OSError:
        return []


def remise():
    EVTS.clear(); ALERTES.clear()
    for p in (os.path.join(FAUX, "appels"), os.path.join(FAUX, "relance-ok")):
        try:
            os.unlink(p)
        except OSError:
            pass


try:
    G = importlib.import_module("ianpf_antivirus_garde")
    S = importlib.import_module("ianpf_courrier")
except Exception as e:
    verifier("module de garde de l'antivirus présent (ianpf_antivirus_garde) et nettoyeur importable", False, repr(e))
    print(f"Bilan : {ok} réussis, {ko} échoués."); shutil.rmtree(T, ignore_errors=True); sys.exit(1)
verifier("module de garde de l'antivirus présent et nettoyeur importable", hasattr(S, "noter_antivirus"))
FC = FauxClamd()
critiques = lambda: [e for e in EVTS if e[0] == "critique"]

# A. arrêté, relance réussie
remise(); FC.arreter(); open(os.path.join(FAUX, "relance-ok"), "w").close()
v = G.garde()
verifier("A arrêté, relance réussie : UNE relance, état « ok », AUCUNE alerte",
         v.get("etat") == "ok" and v.get("relance") == "reussie" and sum(a.startswith("restart") for a in appels()) == 1
         and not critiques() and not ALERTES and any(e[1] == "msg.antivirus_relance" for e in EVTS), (v, appels(), EVTS))

# B. arrêté, relance ratée, 3 courriers non analysés pendant la panne (vrai compteur du nettoyeur)
remise(); FC.arreter()
S.noter_antivirus(True, True)
for _ in range(3):
    S.noter_antivirus(False, True)
S.noter_antivirus(False, False)            # antivirus non attendu : jamais compté
v = G.garde()
cr = critiques()
verifier("B arrêté, relance ratée : alerte critique « Antivirus du courrier inactif », cause « arrete », 3 non analysés",
         v.get("etat") == "panne" and v.get("cause") == "arrete" and v.get("non_analyses") == 3 and v.get("relance") == "ratee"
         and len(cr) == 1 and cr[0][1] == "msg.inspection_antivirus_inactif" and cr[0][2].get("n") == "3"
         and cr[0][2].get("cause") == "arrete" and len(ALERTES) == 1 and "3 courrier(s)" in ALERTES[0][1]
         and sum(a.startswith("restart") for a in appels()) == 1, (v, cr, ALERTES, appels()))
etat = json.load(open(os.environ["IANPF_ANTIVIRUS_ETAT"]))
verifier("B état écrit pour la page (feu rouge) : etat=panne, lisible par tous (0644)",
         etat.get("etat") == "panne" and oct(os.stat(os.environ["IANPF_ANTIVIRUS_ETAT"]).st_mode & 0o777) == "0o644", etat)

# C. la panne dure : ni 2e relance, ni 2e alerte dans l'heure ; le compteur suit
remise(); S.noter_antivirus(False, True)
v = G.garde()
verifier("C panne qui dure : aucune 2e relance ni 2e alerte dans l'heure ; compteur à 4",
         v.get("etat") == "panne" and v.get("non_analyses") == 4 and not any(a.startswith("restart") for a in appels())
         and not critiques() and not ALERTES, (v, appels(), EVTS))
v = G.garde(maintenant=time.time() + 3700)
verifier("C après une heure : l'alerte est redonnée (au plus une fois par heure)", len(critiques()) == 1 and v.get("alerte"), (v, EVTS))

# D. remis en marche
remise(); FC.demarrer(); open(os.path.join(FAUX, "actif"), "w").close()
S.noter_antivirus(True, True)
v = G.garde()
verifier("D clamd remis en marche : état « ok » (l'alerte disparaît de la page), compteur remis à zéro, aucune relance",
         v.get("etat") == "ok" and json.load(open(os.environ["IANPF_ANTIVIRUS_COMPTEUR"])).get("non_analyses") == 0
         and not any(a.startswith("restart") for a in appels()) and any(e[1] == "msg.antivirus_retabli" for e in EVTS), (v, EVTS))

# E. antivirus non choisi
remise(); FC.arreter(); os.environ["IANPF_COURRIER_ANTIVIRUS"] = "non"
v = G.garde()
verifier("E antivirus NON choisi : état « non_choisi », ni relance ni alerte", v.get("etat") == "non_choisi" and not appels()
         and not EVTS and not ALERTES, (v, appels(), EVTS))
os.environ["IANPF_COURRIER_ANTIVIRUS"] = "auto"
v = G.garde()
verifier("E « auto » sans clamd installé : non choisi, aucune alerte", v.get("etat") == "non_choisi" and not EVTS, v)
os.environ["IANPF_COURRIER_ANTIVIRUS"] = "oui"

# F. signatures absentes
remise(); FC.demarrer()
for n in ("main.cvd", "daily.cld"):
    os.unlink(os.path.join(BASE, n))
v = G.garde()
verifier("F base de signatures absente : cause « signatures », alerte (relance inutile mais tentée une fois)",
         v.get("etat") == "panne" and v.get("cause") == "signatures" and len(critiques()) == 1, (v, EVTS))

# G. page : panne affichée seulement si etat == panne (code de la page, lu tel quel)
ui = open(os.path.join(RACINE, "ui", "ianpf_ui.py"), encoding="utf-8").read()
fr = json.load(open(os.path.join(RACINE, "ui", "langues", "fr.json"), encoding="utf-8"))
verifier("G page : « pp.antivirus » quand etat=panne (lu par le service root), textes français présents",
         'lire_var("antivirus-garde")' in ui and 'av.get("etat") == "panne"' in ui and "pp.antivirus" in fr
         and "antivirus.non_active" in fr and all("antivirus.cause." + c in fr for c in ("arrete", "muet", "signatures")))
act = open(os.path.join(RACINE, "agent", "ianpf_action.py"), encoding="utf-8").read()
ins = open(os.path.join(RACINE, "install.sh"), encoding="utf-8").read()
verifier("G service root et installation : lecture « antivirus-garde », minuterie ianpf-antivirus-garde.timer activée, jamais freshclam",
         '"antivirus-garde": ("/var/lib/ianpf/antivirus-garde.json"' in act and "ianpf-antivirus-garde.timer\"" in ins
         and "freshclam" not in open(os.path.join(RACINE, "agent", "ianpf_antivirus_garde.py"), encoding="utf-8").read().split("# Licence")[1])

# H. démarrage en cours (même défaut que la garde du DNS : Unbound tué en plein démarrage, P8 à 103 s)
for n in ("main.cvd", "daily.cld"):
    open(os.path.join(BASE, n), "w").write("x")
SHOW = os.path.join(FAUX, "show")
mono = lambda s: int((time.monotonic() - s) * 1e6)
for nom, contenu in (("activating depuis 10 s", "ActiveState=activating\nActiveEnterTimestampMonotonic=0\nInactiveExitTimestampMonotonic=%d\n" % mono(10)),
                     ("actif depuis 10 s", "ActiveState=active\nActiveEnterTimestampMonotonic=%d\n" % mono(10))):
    remise(); FC.arreter(); json.dump({"etat": "ok"}, open(os.environ["IANPF_ANTIVIRUS_ETAT"], "w"))
    open(SHOW, "w").write(contenu); open(os.path.join(FAUX, "actif"), "w").close()
    v = G.garde()
    verifier(f"H clamd en démarrage ({nom}) : ni relance ni alerte, état « demarrage »",
             v.get("etat") == "demarrage" and not any(a.startswith("restart") for a in appels()) and not critiques()
             and not ALERTES, (v, appels(), EVTS))
remise(); FC.arreter(); open(SHOW, "w").write("ActiveState=active\nActiveEnterTimestampMonotonic=%d\n" % mono(600)); open(os.path.join(FAUX, "actif"), "w").close()
open(os.path.join(FAUX, "relance-ok"), "w").close()
v = G.garde()
verifier("H clamd actif depuis 10 min et muet : relancé (cause « muet »)",
         v.get("relance") == "reussie" and v.get("cause_avant") == "muet" and sum(a.startswith("restart") for a in appels()) == 1,
         (v, appels()))
# QUATRE POINTS (10/12/2026) : délai BORNÉ ; clamd encore « activating » après le délai = contrôle normal, alerte
for nom, contenu in (("activating depuis 10 min", "ActiveState=activating\nActiveEnterTimestampMonotonic=0\nInactiveExitTimestampMonotonic=%d\n" % mono(600)),
                     ("activating, heure inconnue", "ActiveState=activating\nActiveEnterTimestampMonotonic=0\nInactiveExitTimestampMonotonic=0\n")):
    remise(); FC.arreter(); json.dump({"etat": "ok"}, open(os.environ["IANPF_ANTIVIRUS_ETAT"], "w"))
    open(SHOW, "w").write(contenu)
    v = G.garde()
    verifier(f"H clamd pas revenu à la fin du délai ({nom}) : relance tentée PUIS alerte « Antivirus du courrier inactif »",
             v.get("etat") == "panne" and sum(a.startswith("restart") for a in appels()) == 1 and critiques(), (v, appels(), EVTS))
os.unlink(SHOW)

FC.fin = True; FC.arreter()
shutil.rmtree(T, ignore_errors=True)
print(f"Bilan : {ok} réussis, {ko} échoués.")
sys.exit(1 if ko else 0)
