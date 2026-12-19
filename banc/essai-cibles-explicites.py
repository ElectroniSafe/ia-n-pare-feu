#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) : CIBLES EXPLICITES (ZONE-CIBLES-RÉSEAU point 2, décision de la session
# principale du 10/12/2026). Toute action qui vise une adresse ou une machine prend sa cible EXPLICITEMENT : de
# l'événement CITÉ (IA, proposition acceptée, alerte de l'interface), revérifié par le service root ; jamais de cible
# par défaut ni de « dernière connue ». Sinon refus motivé, au journal, aucun effet. Un essai par action :
#   isoler (IA -> root), bannir (IA -> root), bloquer un domaine (IA -> root, nom exact sous la racine citée),
#   accepter une proposition de l'IA (isoler, bloquer une adresse), couper le port d'un switch (alerte
#   switch.refus_serveur), et, depuis l'interface sans alerte : isoler, libérer, débannir, annuler l'exception,
#   zone objets (cible OBLIGATOIRE, aucune valeur par défaut). Assistance : aucune action sur une machine (contrôle).
# Sans root, sans réseau : effets système remplacés par des témoins. Licence : GPL-3.0-or-later
import json, os, re, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-cibles-")
CONF = os.path.join(TMP, "ianpf.conf")
open(CONF, "w").write('MODE="banc"\nLANGUE="fr"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\nPASSERELLE="10.99.0.254"\n'
                      'POSTES_ADMIN=""\nSERVEURS_CRITIQUES=""\nLISTE_BLANCHE=""\n')
os.environ.update(IANPF_CONF=CONF, IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"),
                  IANPF_AUTODEFENSE=os.path.join(TMP, "autodefense"), IANPF_IA_JSON=os.path.join(TMP, "ia.json"))
os.environ.pop("IANPF_IA_EFFETS", None)
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C  # noqa: E402
C.EVTS, C.VERROU, C.ETAT = (os.path.join(TMP, n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
import ianpf_ia as IA  # noqa: E402
for k, n in (("PROPS", "ia-propositions.json"), ("ETAT", "ia-etat.json"), ("SEL", "ia-sel"),
             ("JOURNAL_AUTO", "ia-autodefense.jsonl")):
    setattr(IA, k, os.path.join(TMP, n))
import ianpf_action as A  # noqa: E402

OK = [0, 0]
EFFETS = []


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail and not cond else "", flush=True)


# effets -> témoins
C.isoler = lambda ip, *a, **k: EFFETS.append(("isoler", ip)) or True
C.bannir = lambda ip, *a, **k: EFFETS.append(("bannir", ip)) or True
C.bloquer_domaine = lambda nom, *a, **k: EFFETS.append(("domaine", nom)) or True
C.liberer = lambda ip, **k: EFFETS.append(("liberer", ip)) or True
A._auteur_permis = lambda auteur: True
JOURNAL = []
A.journal = lambda *a: JOURNAL.append(" ".join(str(x) for x in a))
A.lancer_unite = lambda *a, **k: EFFETS.append(("unite",) + tuple(a[1])) or True


def evt(typ, machine, cle, gravite="critique", age=0, **params):
    e = {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": time.time() - age, "gravite": gravite, "type": typ,
         "machine": machine, "cle": cle, "params": params, "auteur": "box"}
    with open(C.EVTS, "a", encoding="utf-8") as f:
        f.write(json.dumps(e, ensure_ascii=False) + "\n")
    return e


def refus(f, *a):
    """Code du Refus levé (ou "" si l'appel est passé)."""
    try:
        f(*a)
        return ""
    except A.Refus as e:
        return e.code


def effet(op, **p):
    EFFETS.clear(); JOURNAL.clear()
    return refus(A.effet_ia, op, {"raison": "essai", "auteur": "ia-auto", **p})


# ------------------------------------------------------------------ IA -> root : isoler
e = evt("rancon", "10.99.0.21", "msg.rancon_partage")
autre = evt("rancon", "10.99.0.22", "msg.rancon_partage")
vieux = evt("rancon", "10.99.0.23", "msg.rancon_partage", age=IA.FENETRE_PREUVE_S + 60)
dns = evt("dns", "10.99.0.21", "msg.dns_bloque", gravite="important", nom="c2.exemple-essai.example")
r0 = effet("isoler", ip="10.99.0.21")
r1 = effet("isoler", ip="10.99.0.21", preuve=IA.ref_evenement(autre))
r2 = effet("isoler", ip="10.99.0.23", preuve=IA.ref_evenement(vieux))
r3 = effet("isoler", ip="10.99.0.21", preuve="e0123456789ab")
verifier("isoler (IA, revérifié par root) : sans preuve / preuve d'une AUTRE machine / trop ancienne / inventée -> refus, aucun effet",
         [r0, r1, r2, r3] == ["cible_non_prouvee"] * 4 and not EFFETS and JOURNAL, (r0, r1, r2, r3, EFFETS))
r = effet("isoler", ip="10.99.0.21", preuve=IA.ref_evenement(e))
verifier("isoler (IA) : bon signalement cité -> isolement de CETTE adresse seulement", r == "" and EFFETS == [("isoler", "10.99.0.21")], (r, EFFETS))

# ------------------------------------------------------------------ IA -> root : bannir
ext = evt("alerte", "203.0.113.9", "msg.alerte_suricata")
r0 = effet("bannir", ip="203.0.113.9")
r1 = effet("bannir", ip="203.0.113.10", preuve=IA.ref_evenement(ext))
r2 = effet("bannir", ip="203.0.113.9", preuve=IA.ref_evenement(e))   # signalement d'un autre type (rançon interne)
verifier("bannir (IA) : sans preuve / autre adresse / autre type -> refus, aucun effet",
         [r0, r1, r2] == ["cible_non_prouvee"] * 3 and not EFFETS, (r0, r1, r2, EFFETS))
r = effet("bannir", ip="203.0.113.9", preuve=IA.ref_evenement(ext), duree=3600)
verifier("bannir (IA) : bonne preuve -> cette adresse seulement", r == "" and EFFETS == [("bannir", "203.0.113.9")], (r, EFFETS))

# ------------------------------------------------------------------ IA -> root : bloquer un domaine
r0 = effet("bloquer_domaine", nom="exemple-essai.example")
r1 = effet("bloquer_domaine", nom="autre-essai.example", racine="autre-essai.example", preuve=IA.ref_evenement(dns))
r2 = effet("bloquer_domaine", nom="exemple-essai.example", racine="exemple-essai.example", preuve=IA.ref_evenement(e))
r3 = effet("bloquer_domaine", nom="autre-essai.example", racine="exemple-essai.example", preuve=IA.ref_evenement(dns))
verifier("bloquer un domaine (IA) : sans preuve / autre domaine / preuve d'un autre type / nom HORS de la racine citée -> refus",
         [r0, r1, r2, r3] == ["cible_non_prouvee"] * 4 and not EFFETS, (r0, r1, r2, r3, EFFETS))
r = effet("bloquer_domaine", nom="c2.exemple-essai.example", racine="exemple-essai.example", preuve=IA.ref_evenement(dns))
verifier("bloquer un domaine (IA) : nom exact sous la racine citée -> bloqué", r == "" and EFFETS == [("domaine", "c2.exemple-essai.example")], (r, EFFETS))

# ------------------------------------------------------------------ proposition de l'IA acceptée par l'administrateur
IA.decider = lambda ident, accepter, auteur="": EFFETS.append(("decider", ident)) or True
C.protegees_ia = lambda: {}


def proposition(typ, cible, alerte):
    ident = os.urandom(6).hex()
    IA.ecrire(IA.PROPS, [{"id": ident, "statut": "attente", "type": typ, "cible": cible, "alerte": alerte}])
    EFFETS.clear()
    return refus(A.a_ia_decision, {"id": ident, "accepter": True})


r0 = proposition("isoler", "10.99.0.21", "")
r1 = proposition("isoler", "10.99.0.22", C.ref_alerte(e))
r2 = proposition("isoler", "10.99.0.21", "a0123456789abcdef")
verifier("accepter une proposition « isoler » : sans alerte / alerte d'une autre machine / inventée -> refus, rien décidé",
         [r0, r1, r2] == ["cible_non_prouvee"] * 3 and not EFFETS, (r0, r1, r2, EFFETS))
r = proposition("isoler", "10.99.0.21", C.ref_alerte(e))
verifier("accepter une proposition « isoler » : alerte d'origine visant cette machine -> décidée", r == "" and EFFETS and EFFETS[0][0] == "decider", (r, EFFETS))
r0 = proposition("bloquer_ip", "203.0.113.10", C.ref_alerte(ext))
r = proposition("bloquer_ip", "203.0.113.9", C.ref_alerte(ext))
verifier("accepter une proposition « bloquer une adresse » : autre adresse -> refus ; la bonne -> décidée",
         r0 == "cible_non_prouvee" and r == "", (r0, r))
vieille = evt("alerte", "203.0.113.11", "msg.alerte_suricata", age=86400 + 60)
r = proposition("bloquer_ip", "203.0.113.11", C.ref_alerte(vieille))
verifier("accepter une proposition : alerte de plus de 24 h -> refus", r == "cible_non_prouvee", r)

# ------------------------------------------------------------------ couper le port d'un switch (alerte de l'interface)
sw = evt("switch", "10.99.0.30", "switch.refus_serveur", ip="10.99.0.30")
etat = C.charger_etat()
etat.setdefault("isolees", {})["10.99.0.30"] = {"ts": time.time(), "auteur": "administrateur"}
etat["isolees"]["10.99.0.31"] = {"ts": time.time(), "auteur": "administrateur"}
C.sauver_etat(etat)
EFFETS.clear()
r0 = refus(A.a_switch_couper_accord, {"ip": "10.99.0.30"})
r1 = refus(A.a_switch_couper_accord, {"ip": "10.99.0.31", "alerte": C.ref_alerte(sw)})
r2 = refus(A.a_switch_couper_accord, {"ip": "10.99.0.30", "alerte": C.ref_alerte(e)})
verifier("couper le port d'un switch : sans alerte / alerte d'une autre adresse / alerte d'un autre type -> refus, rien coupé",
         [r0, r1, r2] == ["cible_non_prouvee"] * 3 and not EFFETS, (r0, r1, r2, EFFETS))
A.C.evenement = lambda *a, **k: None
r = refus(A.a_switch_couper_accord, {"ip": "10.99.0.30", "alerte": C.ref_alerte(sw)})
verifier("couper le port d'un switch : alerte switch.refus_serveur de CETTE adresse -> coupure lancée pour elle seule",
         r == "" and len(EFFETS) == 1 and "10.99.0.30" in EFFETS[0] and "10.99.0.31" not in EFFETS[0], (r, EFFETS))

# ------------------------------------------------------------------ interface, sans alerte : cible OBLIGATOIRE
for nom, f, p in (("isoler", A.a_isoler, {}), ("libérer", A.a_liberer, {}), ("débannir", A.a_debannir, {}),
                  ("annuler l'exception", A.a_debannir_annuler_exception, {}), ("zone objets", A.a_objets, {"oui": True})):
    EFFETS.clear()
    c = refus(f, p)
    verifier(f"interface « {nom} » sans cible : refus « adresse », aucune cible par défaut", c == "adresse" and not EFFETS, (c, EFFETS))

# ------------------------------------------------------------------ assistance : aucune action sur une machine
src = open(os.path.join(RACINE, "agent", "ianpf_assistance.py"), encoding="utf-8").read()
verifier("assistance à distance : aucune action sur une machine (isoler, bannir, débannir, couper, quarantaine)",
         not re.search(r"\bC\.(isoler|bannir|debannir|liberer|bloquer_domaine)\(|switch_couper|\"isoler\"", src))

# ------------------------------------------------------------------ code : aucune « dernière source connue »
for fic in ("ianpf_ia.py", "ianpf_action.py", "ianpf_mcp.py"):
    t = open(os.path.join(RACINE, "agent", fic), encoding="utf-8").read()
    verifier(f"{fic} : aucune cible « dernière connue » (derniere_source, last_source…)",
             not re.search(r"derni[eè]re?_(source|machine|cible)|last_(source|target)", t))

print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(1 if OK[1] else 0)
