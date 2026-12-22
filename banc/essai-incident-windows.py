#!/usr/bin/env python3
# GPL-3.0-or-later. Récepteur et surveillant IA-N en mémoire, sans réseau ni élévation.
# python -B -I banc/essai-incident-windows.py
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "agent"))
import ianpf_postes as P

IP, POSTE, JETON = "10.99.0.15", "p1234567890", "t" * 42
INCIDENT = dict(id=14, type="renommages_masse", lieu="documents", processus="", arret="non_tente", heure=1234)
APPAT = dict(id=15, type="appat_modifie", lieu="documents", processus="x.exe", arret="fait", heure=1235)
CORPS = dict(v=1, poste=POSTE, agent="0.4.3", seq=1, etat="compromis",
             incidents=[INCIDENT], pare_feu={"regles": "serveur"})


class Incident(unittest.TestCase):
    def doubler(self, module, nom, **kwargs):
        contexte = patch.object(module, nom, **kwargs)
        self.addCleanup(contexte.stop)
        return contexte.start()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for cle in ("POSTES", "SURV", "REGLAGES", "DECISIONS", "COMPTEURS", "RECUS", "A_JOURNALISER"):
            self.doubler(P, cle, new=str(Path(tmp.name) / cle))
        for nom, chemin in (("CACHE_SURV", P.SURV), ("CACHE_DECISIONS", P.DECISIONS)):
            self.doubler(P, nom, new=P.Cache(chemin, {}))
        self.doubler(P, "conf", return_value={"BOX_IP": "10.99.0.1"})
        self.doubler(P.C, "lire_conf", return_value={"MODE": "banc"})
        self.doubler(P, "mac_presente", return_value="02:00:00:00:00:15")
        self.doubler(P, "verifier_adresses", return_value=False)
        self.doubler(P, "verifier_isolements", return_value=False)
        self.isolees = {}
        self.doubler(P.C, "charger_etat", side_effect=lambda: {"isolees": self.isolees})
        self.doubler(P.C, "prevenir")
        self.evenement = self.doubler(P.C, "evenement")
        self.isoler = self.doubler(P.C, "isoler", return_value=True)
        self.doubler(P, "ETAT", new=P.Etat())
        P.ETAT.p[POSTE] = dict(nom="PC", ip=IP, jeton_h=hashlib.sha256(JETON.encode()).hexdigest())
        P.ecrire_json(P.REGLAGES, {"isoler_muet": False})

    def battre(self, **kw):
        code, rep = P.traiter("/v1/battement", IP, {**CORPS, **kw}, "Bearer " + JETON)
        self.assertEqual(200, code)
        return rep

    def surveiller(self):
        P.surveillant(une_fois=True)
        P.CACHE_SURV.mt = None

    def regler(self, **kw):
        P.ecrire_json(P.REGLAGES, {"isoler_muet": False, **kw})

    def test_rafale_seule_alerte_sans_isolement(self):
        # 8 renommages légitimes (export daté, rotation) vus comme UNE rafale : alerte seule, par défaut.
        self.assertEqual(0, self.battre()["incident_isole"])
        self.assertEqual("serveur", P.ETAT.p[POSTE]["pare_feu"]["regles"])
        self.surveiller()
        self.isoler.assert_not_called()
        self.assertIn("msg.poste_rafale", [c.args[3] for c in self.evenement.call_args_list])
        self.assertEqual(0, self.battre(seq=2)["incident_isole"])
        # même avec l'isolement sur rafale coché : des rafales seules (renommage en lot long) n'isolent jamais
        self.regler(isoler_rafale=True)
        self.battre(seq=3, incidents=[INCIDENT, dict(INCIDENT, id=16)])
        self.surveiller()
        self.isoler.assert_not_called()

    def test_convergence_isole_puis_expire(self):
        self.regler(isoler_compromis=False, isoler_rafale=True)
        self.battre(incidents=[INCIDENT, APPAT])
        self.surveiller()
        self.assertEqual("motif.poste_rafale", self.isoler.call_args.args[1])
        self.assertEqual("faible", self.isoler.call_args.kwargs["force"])
        self.isolees[IP] = {"jusqu": P.maintenant() + 3600}
        self.assertEqual(15, self.battre(seq=2)["incident_isole"])
        # isolement limité arrivé à échéance : libéré comme par le bouton, plus de règle SMB sur le poste
        self.isolees[IP] = {"jusqu": P.maintenant() - 1}
        self.surveiller()
        rep = self.battre(seq=3)
        self.assertEqual((0, 15), (rep["incident_isole"], rep["acquitte"]))
        self.surveiller()
        self.isoler.assert_called_once()

    def test_signaux_hors_fenetre(self):
        self.regler(isoler_compromis=False, isoler_rafale=True, rafale_convergence_min=1)
        self.battre(incidents=[dict(APPAT, id=1)])
        P.ETAT.p[POSTE]["incidents"][0]["recu"] -= 120
        self.battre(seq=2, incidents=[dict(APPAT, id=1), dict(INCIDENT, id=2)])
        self.surveiller()
        self.isoler.assert_not_called()

    def test_appat_isole_fort_puis_liberation(self):
        self.battre(incidents=[APPAT])
        self.surveiller()
        self.assertEqual(("motif.poste_compromis", "forte"), (self.isoler.call_args.args[1], self.isoler.call_args.kwargs["force"]))
        self.isolees[IP] = {"jusqu": 0}
        self.assertEqual(15, self.battre(seq=2)["incident_isole"])
        self.isolees.clear()   # « Libérer »
        self.surveiller()
        self.assertEqual((0, 15), (lambda r: (r["incident_isole"], r["acquitte"]))(self.battre(seq=3)))

    def test_recocher_sans_vieux_incidents(self):
        self.regler(isoler_compromis=False)
        self.battre(incidents=[APPAT])
        self.surveiller()
        self.isoler.assert_not_called()
        P.action({"op": "reglages", "reglages": {"isoler_compromis": True, "isoler_rafale": True}})
        r = P.reglages()
        self.assertTrue(r["isoler_compromis_depuis"] > 0 and r["isoler_rafale_depuis"] > 0)
        P.ETAT.p[POSTE]["incidents"][0]["recu"] -= 10
        self.battre(seq=2, incidents=[APPAT, INCIDENT])   # INCIDENT (id 14) déjà plus ancien que le dernier connu
        self.surveiller()
        self.isoler.assert_not_called()

    def test_acquitter(self):
        self.battre()
        self.surveiller()
        P.ecrire_json(P.POSTES, P.ETAT.p)
        with self.assertRaises(P.Refus):
            P.action({"op": "poste", "poste": POSTE, "quoi": "acquitter", "incident": 99})
        P.action({"op": "poste", "poste": POSTE, "quoi": "acquitter", "incident": 14})
        P.CACHE_DECISIONS.mt = None
        self.assertEqual(14, self.battre(seq=2)["acquitte"])
        self.surveiller()
        self.assertEqual(14, P.lire_json(P.SURV, {})["acquitte"][POSTE])

    def test_bornes_reglages(self):
        for k, v in (("rafale_seuil", 3), ("rafale_seuil", 65), ("rafale_fenetre_s", 1), ("rafale_signaux", 1),
                     ("rafale_convergence_min", 0), ("rafale_seuil", True), ("isoler_rafale", 1)):
            with self.assertRaises(P.Refus, msg=k):
                P.action({"op": "reglages", "reglages": {k: v}})
        P.action({"op": "reglages", "reglages": {"rafale_seuil": 12, "rafale_fenetre_s": 10}})
        self.assertEqual({"seuil": 12, "fenetre_s": 10}, self.battre()["rafale"])
        P.ecrire_json(P.REGLAGES, {"rafale_seuil": 500, "rafale_fenetre_s": "x"})
        self.assertEqual({"seuil": 8, "fenetre_s": 5}, self.battre(seq=2)["rafale"])

    def test_purge(self):
        self.battre(incidents=[dict(INCIDENT, id=1), dict(INCIDENT, id=2)])
        P.ETAT.p[POSTE]["incidents"][0]["recu"] -= (P.INCIDENTS_JOURS + 1) * 86400
        self.assertTrue(P.purger_incidents(P.ETAT.p[POSTE], P.maintenant()))
        self.assertEqual([2], [i["id"] for i in P.ETAT.p[POSTE]["incidents"]])
        self.battre(seq=2, incidents=[dict(INCIDENT, id=1), dict(INCIDENT, id=2)])   # jamais repris après purge
        self.assertEqual([2], [i["id"] for i in P.ETAT.p[POSTE]["incidents"]])

    def test_alerte_seule(self):
        P.ecrire_json(P.REGLAGES, {"isoler_muet": False, "isoler_compromis": False})
        self.battre(incidents=[APPAT])
        P.surveillant(une_fois=True)
        self.isoler.assert_not_called()
        self.assertEqual(0, self.battre(seq=2)["incident_isole"])

    def test_decision_refusee(self):
        self.isoler.return_value = False
        self.battre(incidents=[APPAT])
        P.surveillant(une_fois=True)
        self.assertEqual(0, self.battre(seq=2)["incident_isole"])

    def test_ancienne_adresse_ou_silence(self):
        for motif, ip in (("muet", IP), ("compromis", "10.99.0.33")):
            P.ecrire_json(P.SURV, {"isoles": {POSTE: {"motif": motif, "ip": ip, "incident": 14}}})
            P.CACHE_SURV.mt = None
            self.assertEqual(0, P.reponse_reglages(POSTE, P.ETAT.p[POSTE])["incident_isole"])

    def test_pas_de_donnees_libres_dans_historique(self):
        corps = dict(CORPS, code="secret", nom="secret", auteur="secret", incidents=[dict(INCIDENT, fichier="secret")])
        P.noter_recu(IP, "/v1/battement", corps, 200)
        P.noter_recu(IP, "/v1/appairer", {"code": "secret", "extra": {"jeton": "secret"}}, 200)
        P.noter_recu(IP, "/v1/arret", {"raison": "secret"}, 401)
        lignes = Path(P.RECUS).read_text(encoding="utf-8")
        self.assertNotIn("secret", lignes)
        messages = [json.loads(l)["corps"] for l in lignes.splitlines()]
        self.assertEqual(INCIDENT, messages[0]["incidents"][0])
        self.assertEqual({}, messages[-1])

    def test_compatibilite(self):
        # aucune exclusion Defender poussée, même aux agents 0.4.0 et 0.4.1 ; empreinte de chemin plus gardée
        h = "b" * 16
        P.ecrire_json(P.DECISIONS, {"postes": {POSTE: {"asr": [h]}}})
        self.assertEqual([], self.battre()["asr_autorises"])
        audit = {"apprentissage": {"asr_audit": [{"regle": "d4f940ab-401b-4efc-aadc-ad5f3c50688a", "exe": "outil.exe", "h": h}]}}
        for n, agent in enumerate(("0.4.0", "0.4.1"), 2):
            self.assertEqual([], self.battre(seq=n, agent=agent, **audit)["asr_autorises"])
        self.assertNotIn(h, json.dumps(P.ETAT.p[POSTE]))

    def test_langues(self):
        fichiers = list((RACINE / "ui" / "langues" / "postes").glob("*.json"))
        self.assertEqual(24, len(fichiers))
        for fichier in fichiers:
            cles = json.loads(fichier.read_text(encoding="utf-8"))
            for k in ("postes.rafale", "postes.type.renommages_masse", "msg.poste_rafale", "motif.poste_rafale",
                      "postes.incident_vu", "postes.isoler_rafale", "postes.rafale_reglages",
                      "postes.pf.serveur", "postes.code.indisponible"):
                self.assertTrue(cles[k].format(quand="12h", lieu="bureau", poste="PC"), fichier.name)


if __name__ == "__main__":
    r = unittest.main(verbosity=2, exit=False).result
    ko = len(r.failures) + len(r.errors)
    print(f"Bilan : {r.testsRun - ko} réussis, {ko} échoués.")
    sys.exit(1 if ko or not r.testsRun else 0)
