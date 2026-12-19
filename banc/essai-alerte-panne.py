#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE : une panne de la protection n'est JAMAIS silencieuse (passage 8, 09/12/2026 :
# ianpf-pare-feu refusé par nftables et ianpf-agent en boucle, plus de 300 redémarrages, sans rien de visible).
#   python3 banc/essai-alerte-panne.py      (Linux / WSL / Windows ; aucun réseau : systemctl, courriel, ntfy et
#                                            portail simulés ; tout vit dans un dossier temporaire)
# Cas vérifiés :
#   1. jeu de règles refusé (anciennes règles gardées) : alerte CRITIQUE au journal, courriel/ntfy, portail ; au plus
#      une fois par heure ; repère « refusees » pour l'interface ; bandeau rouge « Protection en panne » ;
#   2. un service du produit redémarre en boucle (3 fois en 1 h) ou reste « failed » : même chaîne d'alerte, par
#      service, au plus une fois par heure ; « en boucle : … » pour l'interface ; service stable : rien ;
#   3. interface : pp.regles_refusees / pp.services affichés, couleur globale ROUGE (si l'interface s'importe ici,
#      sinon contrôle du code) ;
#   4. bin/ianpf-pare-feu écrit le repère « refusé » AVANT l'alerte et « ok » après un chargement réussi ;
#   5. textes français présents (les 23 autres langues : demande D-PAGES-PANNE à l'agent des pages).
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import json, os, re, shutil, sys, tempfile

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-alerte-panne-")
LIB = os.path.join(TMP, "lib")
os.makedirs(LIB)
os.environ.update(IANPF_CONF=os.path.join(TMP, "ianpf.conf"), IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"),
                  IANPF_VAR=LIB, IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_HORLOGE_FIABLE="1")
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\n'
                                          'ALERTE_COURRIEL="admin@exemple.test"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
C.EVTS, C.VERROU, C.ETAT = (os.path.join(LIB, n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
ENVOIS = []
C._prevenir_direct = lambda sujet, texte: ENVOIS.append(sujet)
C._envoyer_alerte = lambda sujet, texte, resume=False, gravite="important": ENVOIS.append(sujet)
C.prevenir = lambda sujet, texte, attendre=False, gravite=None: ENVOIS.append(sujet)
import ianpf_resilience as R

OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail and not cond else "", flush=True)


def evts(cle):
    try:
        return [e for e in (json.loads(l) for l in open(C.EVTS, encoding="utf-8") if l.strip()) if e.get("cle") == cle]
    except OSError:
        return []


# ------------------------------------------------------------------ 1. jeu de règles refusé
etat, t = {}, 1_800_000_000.0
json.dump({"ok": False, "ts": t}, open(os.path.join(LIB, "pare-feu-chargement.json"), "w"))
r1 = R.controle_regles(etat, t, nft=lambda *a: True, systemctl=lambda *a: "activating")
r2 = R.controle_regles(etat, t + 60, nft=lambda *a: True, systemctl=lambda *a: "activating")
e = evts("msg.pf_regles_anciennes")
verifier("règles refusées : repère « refusees » pour l'interface", r1 == r2 == "refusees", (r1, r2))
verifier("règles refusées : UNE alerte critique au journal (pas une par minute)", len(e) == 1 and e[0].get("gravite") == "critique", e)
verifier("règles refusées : courriel / ntfy envoyé", any("REFUSÉES" in s for s in ENVOIS), ENVOIS)
R.controle_regles(etat, t + 3700, nft=lambda *a: True, systemctl=lambda *a: "activating")
verifier("règles toujours refusées 1 h plus tard : alerte répétée", len(evts("msg.pf_regles_anciennes")) == 2)
json.dump({"ok": True, "ts": t}, open(os.path.join(LIB, "pare-feu-chargement.json"), "w"))
verifier("chargement réussi ensuite : « ok »", R.controle_regles(etat, t + 3800, nft=lambda *a: True,
                                                                  systemctl=lambda *a: "active") == "ok")

# ------------------------------------------------------------------ 2. services en boucle
class FauxSystemctl:
    def __init__(self):
        self.n = {"ianpf-pare-feu.service": 0, "ianpf-unbound.service": 0, "ianpf-ui.service": 0,
                  "ianpf-agent.service": 0, "ianpf-banc.service": 0}
        self.etats = {u: "active" for u in self.n}

    def __call__(self, *a):
        if a[0] == "list-unit-files":
            return "\n".join(f"{u} enabled enabled" for u in self.n) + "\nianpf-x@.service enabled enabled"
        if a[0] == "show":
            u = a[-1]
            return str(self.n.get(u, 0)) if a[2] == "NRestarts" else self.etats.get(u, "inactive")
        return ""


s = FauxSystemctl()
etat = {}
ENVOIS.clear()
verifier("services stables : « ok »", R.controle_services(etat, t, systemctl=s) == "ok")
for i in range(1, 4):                       # ianpf-pare-feu : 3 redémarrages en 3 minutes (passage 8 : 300)
    s.n["ianpf-pare-feu.service"] = i
    s.etats["ianpf-pare-feu.service"] = "activating"
    res = R.controle_services(etat, t + 60 * i, systemctl=s)
verifier("ianpf-pare-feu en boucle : signalé", res == "en boucle : ianpf-pare-feu", res)
e = evts("msg.service_en_boucle")
verifier("service en boucle : alerte critique, service nommé",
         len(e) == 1 and e[0].get("gravite") == "critique" and "ianpf-pare-feu" in json.dumps(e, ensure_ascii=False), e)
verifier("service en boucle : courriel / ntfy envoyé", any("boucle" in x for x in ENVOIS), ENVOIS)
for i in range(4, 10):
    s.n["ianpf-pare-feu.service"] = i
    R.controle_services(etat, t + 60 * i, systemctl=s)
verifier("toujours en boucle 6 min plus tard : pas de nouvelle alerte (1 par heure)", len(evts("msg.service_en_boucle")) == 1)
s.etats["ianpf-unbound.service"] = "failed"
res = R.controle_services(etat, t + 700, systemctl=s)
verifier("service « failed » : signalé aussi", "ianpf-unbound" in res and len(evts("msg.service_en_boucle")) == 2, res)
s2 = FauxSystemctl()
s2.n["ianpf-banc.service"] = 50; s2.n["ianpf-agent.service"] = 50
verifier("unités du banc et agent (contrôle propre) ignorées", R.controle_services({}, t, systemctl=s2) == "ok")

# ------------------------------------------------------------------ portail : les alertes critiques partent
import ianpf_portail as P
APPELS = []
P.appeler = lambda url, chemin, corps=None, jeton="", **k: APPELS.append((chemin, corps))
P.alertes({"url": "https://portail.invalid", "site": "essai", "jeton": "x"}, {"alertes_depuis": 0})
verifier("portail : alertes critiques transmises (type pare-feu)",
         sum(1 for c, b in APPELS if c == "/api/v1/alerte" and b.get("type") == "pare-feu") >= 1, APPELS[:3])

# ------------------------------------------------------------------ 3. interface
src_ui = open(os.path.join(RACINE, "ui", "ianpf_ui.py"), encoding="utf-8").read()
try:
    sys.path.insert(0, os.path.join(RACINE, "ui"))
    import ianpf_ui as U
    U.A.lire_texte = lambda nom: None
    U.VAR_IANPF = LIB
    U._CACHE.clear()
    json.dump({"dernier": {"regles": "refusees", "services": "en boucle : ianpf-pare-feu, ianpf-unbound"}},
              open(os.path.join(LIB, "resilience-garde.json"), "w"))
    p = dict(U.pannes_protection())
    verifier("interface : bandeau « règles refusées » et « service en boucle »",
             "pp.regles_refusees" in p and "pp.services" in p and "ianpf-unbound" in p["pp.services"]["services"], p)
    U.services_etat = lambda: []
    sy = U.synthese(evts=[], etat={"isolees": {}})
    verifier("interface : couleur globale ROUGE", sy["couleur"] == "rouge", sy["couleur"])
    # P31-ENTETE (16/12, vu au film de production) : alertes d'ÉTAT du démarrage du pont (listes des menaces pas encore
    # téléchargées, NTP pas encore joint) : plus d'« Attention » 24 h une fois l'état POSITIVEMENT rétabli ; état absent
    # ou toujours en panne : l'alerte colore toujours
    import time as _t
    ev = [{"ts": _t.time() - 60, "gravite": "critique", "type": "dns", "cle": "msg.dns_menaces_inactif"},
          {"ts": _t.time() - 50, "gravite": "critique", "type": "pare-feu", "cle": "msg.horloge_non_synchronisee"}]
    for n in ("resilience-garde.json", "dns-menaces.json"):
        if os.path.exists(os.path.join(LIB, n)):
            os.remove(os.path.join(LIB, n))
    U._CACHE.clear()
    verifier("en-tête : alertes d'état SANS état connu = toujours orange", U.synthese(evts=ev, etat={"isolees": {}})["couleur"] == "orange")
    json.dump({"etat": "inactif"}, open(os.path.join(LIB, "dns-menaces.json"), "w"))
    json.dump({"dernier": {"horloge": "ok"}}, open(os.path.join(LIB, "resilience-garde.json"), "w"))
    U._CACHE.clear()
    sy = U.synthese(evts=ev, etat={"isolees": {}})
    verifier("en-tête : filtrage DNS toujours inactif = pas de vert (rouge, panne en cours)", sy["couleur"] != "vert", sy["couleur"])
    json.dump({"etat": "ok", "domaines": 124822}, open(os.path.join(LIB, "dns-menaces.json"), "w"))
    U._CACHE.clear()
    sy = U.synthese(evts=ev, etat={"isolees": {}})
    verifier("en-tête : listes chargées et horloge synchronisée = vert, alertes gardées au journal",
             sy["couleur"] == "vert" and len(sy["jour"]) == 2, (sy["couleur"], len(sy["jour"])))
    ev2 = ev + [{"ts": _t.time() - 40, "gravite": "important", "type": "inventaire", "cle": "inv.msg.nouveau"}]
    verifier("en-tête : une autre alerte importante colore toujours (orange)",
             U.synthese(evts=ev2, etat={"isolees": {}})["couleur"] == "orange")
except ImportError as x:
    verifier("interface (contrôle du code, " + type(x).__name__ + ") : bandeau et couleur rouge",
             '"pp.regles_refusees"' in src_ui and '"pp.services"' in src_ui and "or pannes_protection()" in src_ui)

# ------------------------------------------------------------------ 4. bin/ianpf-pare-feu : repère écrit
pf = open(os.path.join(RACINE, "bin", "ianpf-pare-feu"), encoding="utf-8").read()
i_ref, i_al = pf.find("  chargement refuse"), pf.find('alerter msg.pf_regles_refusees')
verifier("ianpf-pare-feu : repère « refusé » écrit AVANT l'alerte", 0 < i_ref < i_al, (i_ref, i_al))
verifier("ianpf-pare-feu : repère « ok » après un chargement réussi", re.search(r"\nfi\nchargement ok\n", pf) is not None)

# ------------------------------------------------------------------ 4 bis. mise à jour : retour automatique (A/B)
maj = open(os.path.join(RACINE, "bin", "ianpf-maj"), encoding="utf-8").read()
cu = maj[maj.find("controle_unique() {"):maj.find("\nsante() {")]
verifier("ianpf-maj : règles refusées = santé en échec (retour automatique)", "pare-feu-chargement.json" in cu
         and '"ok": false' in cu, cu[:80])
# QUATRE POINTS (10/12/2026) : plus strict qu'« en boucle » : UN plantage pendant la mise à jour suffit (comptage
# détaillé prouvé par banc/essai-maj-retour-duree.sh, cas P1-P6)
sa = maj[maj.find("\nsante() {"):maj.find("\n}", maj.find("\nsante() {"))]
verifier("ianpf-maj : service qui plante pendant la mise à jour (une fois suffit) = retour automatique",
         'if [ "$PLANT" -ge 1 ]; then RAISON_SANTE="service qui a planté' in sa and "return 1" in sa, sa[:120])
pm = open(os.path.join(ICI, "preuve-maj.sh"), encoding="utf-8").read()
verifier("preuve au banc : P10e (règles refusées -> retour) et P8 (agent cassé -> retour)", "r P10e " in pm and "r P8 " in pm)

# ------------------------------------------------------------------ 5. textes
fr = json.load(open(os.path.join(RACINE, "ui", "langues", "fr.json"), encoding="utf-8"))
manque = [k for k in ("pp.regles_refusees", "pp.services", "msg.pf_regles_anciennes", "msg.service_en_boucle") if k not in fr]
verifier("textes français présents", not manque, manque)

shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(0 if OK[1] == 0 else 1)
