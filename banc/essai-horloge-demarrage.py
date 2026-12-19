#!/usr/bin/env python3
# IA-N Pare-feu — essai « machine tout juste démarrée » (17/12/2026, après 03e4400).
# Défaut trouvé par essai-ia-effets : un cache ou un délai initialisé à 0.0 puis comparé à time.monotonic() vaut
# « fait à l'instant 0 » de l'horloge monotone, c'est-à-dire AU DÉMARRAGE du système. Dans la première minute après
# le démarrage de la box, le cache passait pour frais (conf de l'IA vue VIDE), le délai pour non écoulé (instantané
# refusé, DNS local non rechargé, inventaire non écrit). Correctif : « jamais » = float("-inf") (ou None).
#   1. relevé de agent/, bin/ et ui/ : toute valeur de départ comparée à time.monotonic() doit être « jamais »
#      (-inf / None) ou gardée (« and X » / « not X ») ; jamais un 0 nu ;
#   2. chaque cas relevé joué « machine à 5 s » (horloge monotone = 5 s) : la fenêtre est vue écoulée ;
#   3. joués pour de vrai, horloge à 5 s (et 0,3 s pour la fenêtre de 1 s) : _install_ralentir ne fait pas attendre,
#      lire_conf_box de l'IA demande la conf à root.
#   python3 -I banc/essai-horloge-demarrage.py [racine]       Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import os, re, sys, tempfile, types

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
OK = [0, 0]
try:
    sys.stdout.reconfigure(errors="replace")
except (AttributeError, ValueError):
    pass


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else " — " + str(detail)[:600]), flush=True)


def essai(nom, f):
    try:
        f()
    except Exception as e:
        verifier(nom, False, "exception %s : %s" % (type(e).__name__, e))


def fichiers():
    for d in ("agent", "bin", "ui"):
        for r, ds, fs in os.walk(os.path.join(RACINE, d)):
            ds[:] = [x for x in ds if x != "__pycache__"]
            for f in fs:
                p = os.path.join(r, f)
                if ".bak" in f or f.endswith((".pyc", ".json", ".html", ".css", ".js", ".md", ".txt")):
                    continue
                try:
                    t = open(p, encoding="utf-8").read().replace("\r\n", "\n")
                except (OSError, UnicodeDecodeError):
                    continue
                if f.endswith(".py") or t.startswith("#!") and "python" in t.split("\n", 1)[0]:
                    yield os.path.relpath(p, RACINE).replace(os.sep, "/"), t


CIBLE = r"[A-Za-z_][\w.]*(?:\[[^\]\n]{1,20}\])?"
RE_MOINS = re.compile(r"time\.monotonic\(\)\s*-\s*(" + CIBLE + ")")
RE_PLUS = re.compile(r"(" + CIBLE + r")\s*\+[^\n]{0,80}?-\s*time\.monotonic\(\)")
SURS = {"float": float, "__builtins__": {}}


def depart(texte, cible):
    """Valeur de départ de la cible (texte de l'expression), ou None si introuvable / calculée."""
    m = re.fullmatch(r"([A-Za-z_]\w*)\[(\"\w+\"|'\w+'|\d+)\]", cible)
    if m:
        nom, cle = m.groups()
        if cle.isdigit():
            r = re.search(r"^%s\s*=\s*\[([^,\]\n]+)" % re.escape(nom), texte, re.M)
        else:
            r = re.search(r"^%s\s*=\s*\{[^}\n]*?%s\s*:\s*([^,}\n]+)" % (re.escape(nom), re.escape(cle)), texte, re.M)
        return r.group(1).strip() if r else None
    if cible.startswith("self."):
        for l in texte.split("\n"):
            if "=" not in l or cible not in l.split("=", 1)[0]:
                continue
            g, d = l.split("=", 1)
            if "==" in l or g.strip().startswith(("if ", "elif ", "while ")):
                continue
            noms = [x.strip() for x in g.split(",")]
            if cible not in noms:
                continue
            vals = [x.strip() for x in re.split(r",(?![^(]*\))", d.split("#", 1)[0])]
            if len(vals) == len(noms):
                return vals[noms.index(cible)]
        return None
    if re.fullmatch(r"[A-Za-z_]\w*", cible):
        r = re.search(r"^%s\s*=\s*([^\n#]+)" % re.escape(cible), texte, re.M)
        return r.group(1).strip() if r else None
    return None


def valeur(expr):
    try:
        return eval(expr, SURS)   # expressions de départ seulement (0.0, float("-inf"), None…), sans fonctions
    except Exception:
        return "calculée"


CAS = []


def releve():
    defauts = []
    for rel, t in fichiers():
        for no, l in enumerate(t.split("\n"), 1):
            if "time.monotonic()" not in l:
                continue
            for c in RE_MOINS.findall(l) + RE_PLUS.findall(l):
                # durées (constantes en capitales : FENETRE_CONFLIT…) et instants locaux : pas des valeurs de départ
                if c.startswith("time.") or c in ("fin", "debut", "limite", "t0", "maintenant", "now", "m") \
                        or re.fullmatch(r"[A-Z][A-Z0-9_]*", c):
                    continue
                e = depart(t, c)
                if e is None:
                    continue
                v = valeur(e)
                # garde explicite : « and X » / « not X » (0 = jamais fait, vérifié à part)
                garde = re.search(r"\b(and|not)\s+%s(?![\w\[.])" % re.escape(c), l) is not None
                CAS.append((rel, no, c, e, v, garde))
                if isinstance(v, (int, float)) and not isinstance(v, bool) and v == 0 and not garde:
                    defauts.append("%s:%d %s = %s" % (rel, no, c, e))
    verifier("relevé agent/ bin/ ui/ : aucune valeur de départ à 0 comparée à time.monotonic() (cache frais / délai "
             "non écoulé pendant la première minute après le démarrage)", not defauts, defauts)
    noms = {(r, c) for r, _n, c, *_ in CAS}
    attendus = {("agent/ianpf_ia.py", '_CONF_CACHE["t"]'), ("agent/ianpf_action.py", "_INSTALL_DERNIER[0]"),
                ("agent/ianpf_action.py", 'INSTANTANE["t"]'), ("agent/ianpf_adresses.py", '_DNS["t"]'),
                ("ui/modules/sauvegardes.py", 'INSTANTANE["t"]'), ("agent/ianpf_inventaire.py", "self.derniere_sauvegarde"),
                ("agent/ianpf_ia_locale.py", "self.dernier"), ("agent/ianpf_commun.py", '_horloge["t"]')}
    verifier("relevé non vide : les 8 cas connus sont vus (le relevé lit vraiment les comparaisons)",
             attendus <= noms, sorted(attendus - noms))
    # machine à 5 s : la fenêtre de chaque cas, mesurée depuis sa valeur de départ, est écoulée
    for rel, no, c, e, v, garde in CAS:
        if v == "calculée":
            continue
        ecoule = v is None or garde or (isinstance(v, float) and 5.0 - v > 3600)
        verifier("machine à 5 s : %s:%d %s (départ %s) vu « jamais fait »" % (rel, no, c, e), ecoule, (v, garde))


essai("relevé", releve)


def essais_remise_a_zero():
    """Les ESSAIS aussi : vider un cache de l'horloge monotone en y remettant 0 le rend « frais » sur une machine
    démarrée depuis moins que sa durée (Z-M2 de essai-verification-c287570, 3 échecs juste après un démarrage)."""
    bases = sorted({re.match(r"[A-Za-z_]\w*", c).group(0) for _r, _n, c, *_ in CAS
                    if not c.startswith("self.") and re.match(r"[A-Za-z_]\w*", c)})
    vus = []
    for f in sorted(os.listdir(os.path.join(RACINE, "banc"))):
        if not f.endswith(".py") or ".bak" in f:
            continue
        t = open(os.path.join(RACINE, "banc", f), encoding="utf-8", errors="replace").read()
        for b in bases:
            for m in re.finditer(r"\b%s(?:\.update\(\s*t\s*=\s*0(?:\.0)?\b|\[(?:\"t\"|'t'|0)\]\s*=\s*0(?:\.0)?\b)" % re.escape(b), t):
                vus.append("%s:%d %s" % (f, t.count("\n", 0, m.start()) + 1, m.group(0)))
    verifier("essais du banc : aucun cache de l'horloge monotone remis à 0 (%d cache(s) suivis)" % len(bases),
             bases and not vus, vus)


essai("essais : remise à zéro", essais_remise_a_zero)


# ------------------------------------------------------------------ joués pour de vrai
class Horloge:
    def __init__(self, t):
        import time as _t
        self.t, self.dormi, self._t = t, [], _t

    def monotonic(self):
        return self.t

    def sleep(self, s):
        self.dormi.append(s)

    def __getattr__(self, n):
        return getattr(self._t, n)


def preparer_env():
    tmp = tempfile.mkdtemp(prefix="ianpf-horloge-")
    for k in [k for k in os.environ if k.startswith("IANPF_")]:
        os.environ.pop(k, None)
    os.environ.update(IANPF_CONF=os.path.join(tmp, "ianpf.conf"), IANPF_ETC=tmp, IANPF_VAR=tmp,
                      IANPF_EVTS=os.path.join(tmp, "evenements.jsonl"), IANPF_ETAT=os.path.join(tmp, "etat.json"),
                      IANPF_VERROU=os.path.join(tmp, ".verrou"), IANPF_IA_DOSSIER=os.path.join(tmp, "ia"),
                      IANPF_IA_EFFETS=os.path.join(tmp, "effets.sock"), IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"))
    os.makedirs(os.path.join(tmp, "ia"))
    open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_RESEAU="10.99.0.0/24"\n')
    sys.path.insert(0, os.path.join(RACINE, "agent"))


preparer_env()


def joue_ia():
    import ianpf_ia as IA
    vrai = IA.time
    demandes = []
    IA._demande = lambda op, **p: demandes.append((op, p)) or {"ok": True, "fait": True, "conf": {"LANGUE": "de"}}
    IA.time = Horloge(5.0)
    try:
        r = IA.lire_conf_box()
    finally:
        IA.time = vrai
    verifier("ianpf_ia.lire_conf_box, machine à 5 s : conf DEMANDÉE à root, jamais un cache vide « frais »",
             r.get("LANGUE") == "de" and demandes == [("lire", {"quoi": "conf"})], (r, demandes))


def joue_action():
    import ianpf_action as A
    vrai = A.time
    for t in (0.3, 5.0):
        A._INSTALL_DERNIER[0] = A._INSTALL_DERNIER_DEPART if hasattr(A, "_INSTALL_DERNIER_DEPART") else float("-inf")
        h = Horloge(t)
        A.time = h
        try:
            A._install_ralentir()
        finally:
            A.time = vrai
        verifier("ianpf_action._install_ralentir, machine à %.1f s : premier code vérifié sans attente" % t,
                 not h.dormi, h.dormi)


def depart_reel_action():
    # valeur de départ RÉELLE du module (relue dans le source : le module chargé a pu déjà s'en servir)
    t = open(os.path.join(RACINE, "agent", "ianpf_action.py"), encoding="utf-8").read()
    import ianpf_action as A
    A._INSTALL_DERNIER_DEPART = valeur(depart(t, "_INSTALL_DERNIER[0]") or "None")
    verifier("ianpf_action : valeur de départ de _INSTALL_DERNIER lisible", A._INSTALL_DERNIER_DEPART != "calculée",
             A._INSTALL_DERNIER_DEPART)


essai("ianpf_ia", joue_ia)
essai("ianpf_action départ", depart_reel_action)
essai("ianpf_action", joue_action)

print("\nBilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(1 if OK[1] else 0)
