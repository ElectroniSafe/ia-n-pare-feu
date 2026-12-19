#!/usr/bin/env python3
# IA-N Pare-feu — essai LOCAL du principe « refus par défaut » de l'assistance à distance (aucun réseau, aucun root).
#   python3 banc/essai-refus-par-defaut.py
# Travaille dans un dossier temporaire (IANPF_ASSISTANCE_DOSSIER), unités désactivées (IANPF_ASSISTANCE_SANS_UNITES).
# « executer » est remplacé par un compteur : on prouve qu'AUCUNE action de dépannage ne part sans la décision EXACTE
# « accepter », et que l'accord est tracé au journal chaîné AVANT l'exécution.
# Couvre : refus explicite, valeurs inconnues (oui, True, 1, ACCEPTER, « accepter  », refus, None, vide, liste…),
# opérations d'interface inconnues ou vides, double décision contradictoire (dans les deux ordres), valeur de session
# « accord » inconnue ou absente, origine inconnue, IA autonome (ianpf_ia.decider) et défi courriel (liste fermée).
# Licence : GPL-3.0-or-later
import json, os, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="ianpf-refus-")
os.environ["IANPF_ASSISTANCE_DOSSIER"] = TMP
os.environ["IANPF_ASSISTANCE_SANS_UNITES"] = "1"
sys.path.insert(0, os.path.join(ICI, "..", "agent"))
import ianpf_assistance as A  # noqa: E402

A.evenement = lambda *a, **k: None          # pas d'écriture dans le journal du pare-feu réel
EXECUTIONS = []


def faux_executer(x, s, d=None):
    accords = [json.loads(l) for l in open(A.JOURNAL, encoding="utf-8") if l.strip()]
    trace = any(e["quoi"] == "accord_client" and e["d"].get("id") == x["id"] for e in accords)
    EXECUTIONS.append((x["id"], trace))
    return "fait", {}


A.executer = faux_executer
OK = KO = 0


def verifier(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1
        print(f"✅ {nom}")
    else:
        KO += 1
        print(f"❌ {nom} → {detail}")


def nouvelle_session(accord="chaque", **extra):
    s = {"id": "s-" + "a" * 20, "etat": "active", "niveau": 2, "accord": accord, "debut": time.time(),
         "fin": time.time() + 3600, "site": "essai", **extra}
    if accord is None:
        s.pop("accord")
    A.ecrire_json(A.SESSION, s, 0o640)
    A.ecrire_json(A.DEMANDES, {"liste": []}, 0o640)


N = [0]


def demande(action="retour_version"):
    N[0] += 1
    ident = "d-" + ("abcdefghijklmnop"[N[0] % 16] * 8 + "q" * 7 + "abcdefghijklmnop"[N[0] // 16 % 16])
    A.traiter_demandes([{"id": ident, "action": action, "p": {}, "technicien": "t-01"}])
    return ident


def statut(ident):
    return next((x.get("statut") for x in A.lire_demandes()["liste"] if x["id"] == ident), None)


def journal(quoi, ident):
    try:
        return [json.loads(l) for l in open(A.JOURNAL, encoding="utf-8") if l.strip()
                and json.loads(l)["quoi"] == quoi and json.loads(l)["d"].get("id") == ident]
    except OSError:
        return []


def executions(ident):
    return [e for e in EXECUTIONS if e[0] == ident]


nouvelle_session()

# 1. refus explicite
d = demande()
verifier("demande importante → attente d'accord", statut(d) == "attente_accord", statut(d))
A.decision_client(d, "refuser", "console")
verifier("refus explicite « refuser » → refusee_client, rien exécuté, journal accepte=false",
         statut(d) == "refusee_client" and not executions(d) and journal("decision_client", d)[-1]["d"]["accepte"] is False
         and not journal("accord_client", d), (statut(d), executions(d)))

# 2. valeurs inconnues ou vides = refus
for v in ("oui", "OUI", "ACCEPTER", "Accepter", "accepter ", " accepter", "accepte", "accept", "accorder", "refus",
          "", None, True, 1, ["accepter"], {"accepter": True}):
    d = demande()
    A.decision_client(d, v, "interface")
    verifier(f"décision {v!r} → refus (rien exécuté)", statut(d) == "refusee_client" and not executions(d)
             and not journal("accord_client", d), (statut(d), executions(d)))

# 3. opérations d'interface inconnues / vides : refusées, la demande reste en attente, rien exécuté
d = demande()
for op in ("accepter", "ACCORDER", "accorder ", "", None, "oui"):
    try:
        A.action_interface({"op": op, "id": d})
        r = "passée"
    except A.Refus as e:
        r = e.code
    verifier(f"interface op={op!r} → refusée", r == "parametre" and statut(d) == "attente_accord" and not executions(d), r)
for ident in ("", None, "d-" + "Z" * 16, d + " "):
    try:
        A.action_interface({"op": "accorder", "id": ident})
        r = "passée"
    except A.Refus as e:
        r = e.code
    verifier(f"interface accorder id={ident!r} → refusée", r == "parametre" and not executions(d), r)
try:
    A.decision_client(d, "accepter", "pirate")
    r = "passée"
except A.Refus as e:
    r = e.code
verifier("origine inconnue → refusée, rien exécuté", r == "parametre" and statut(d) == "attente_accord" and not executions(d), r)

# 4. double décision contradictoire
d = demande()
A.action_interface({"op": "refuser", "id": d})
try:
    A.action_interface({"op": "accorder", "id": d})
    r = "passée"
except A.Refus as e:
    r = e.code
verifier("refuser PUIS accorder → la seconde est refusée (absente), rien exécuté",
         r == "absente" and statut(d) == "refusee_client" and not executions(d), (r, statut(d), executions(d)))
d = demande()
A.action_interface({"op": "accorder", "id": d})
try:
    A.action_interface({"op": "refuser", "id": d})
    r = "passée"
except A.Refus as e:
    r = e.code
verifier("accorder PUIS refuser → une seule exécution, accord tracé AVANT, seconde décision refusée",
         r == "absente" and len(executions(d)) == 1 and executions(d)[0][1] is True and journal("accord_client", d)
         and journal("accord_client", d)[0]["d"]["origine"] == "interface", (r, executions(d)))
d = demande()
A.action_interface({"op": "accorder", "id": d})
try:
    A.action_interface({"op": "accorder", "id": d})
    r = "passée"
except A.Refus as e:
    r = e.code
verifier("double accord → une seule exécution (anti-rejeu)", r == "absente" and len(executions(d)) == 1, (r, executions(d)))

# 5. valeur « accord » de la session inconnue ou absente : l'accord du client reste exigé
for acc in ("AUTO", "auto ", "", "toujours", None, "jamais"):
    nouvelle_session(acc)
    d = demande()
    verifier(f"session accord={acc!r} : retour de version → attente d'accord (jamais exécuté d'office)",
             statut(d) == "attente_accord" and not executions(d), (statut(d), executions(d)))
nouvelle_session("auto")
x = "d-" + "r" * 16
A.traiter_demandes([{"id": x, "action": "autotests", "p": {}, "technicien": "t-01"}])
verifier("session accord='auto' (choisi par le client) : action ordinaire exécutée sans clic (comportement voulu)",
         len(executions(x)) == 1, executions(x))
for act in ("retour_version", "reappliquer_configuration"):   # audit B7 : clic exigé MÊME en « auto »
    d = demande(act)
    verifier(f"session accord='auto' : {act} → attente du clic du client (audit B7), rien exécuté",
             statut(d) == "attente_accord" and not executions(d), (statut(d), executions(d)))

# 6. journal chaîné intègre
v = A.verifier_journal()
verifier("journal chaîné intègre", v.get("ok") is True, v)

# 7. IA autonome : decider(…, accepter) n'accepte qu'un booléen True
sys.path.insert(0, os.path.join(ICI, "..", "agent"))
try:
    import ianpf_ia as IA
    src = open(IA.__file__, encoding="utf-8").read()
    verifier("ianpf_ia.decider : acceptation seulement si accepter is True", "accepter is True" in src)
except Exception as e:   # module dépendant de Linux : contrôle statique
    src = open(os.path.join(ICI, "..", "agent", "ianpf_ia.py"), encoding="utf-8").read()
    verifier("ianpf_ia.decider : acceptation seulement si accepter is True (contrôle statique)", "accepter is True" in src, e)
ui = open(os.path.join(ICI, "..", "ui", "ianpf_ui.py"), encoding="utf-8").read()
verifier("interface /ia/decision : « accepter » EXACT seulement", '"accepter": f.get("decision") == "accepter"' in ui)
co = open(os.path.join(ICI, "..", "agent", "ianpf_courrier_defi.py"), encoding="utf-8").read()
verifier("défi courriel : choix en liste fermée (liberer, accepter, refuser), tout autre refusé",
         '"choix": lambda v: v in ("liberer", "accepter", "refuser")' in co)

print(f"\nRésultat : {OK} réussis, {KO} ratés")
sys.exit(0 if KO == 0 else 1)
