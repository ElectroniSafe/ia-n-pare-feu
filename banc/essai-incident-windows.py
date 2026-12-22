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
CORPS = dict(v=1, poste=POSTE, agent="0.4.2", seq=1, etat="compromis",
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
        self.doubler(P.C, "charger_etat", return_value={"isolees": {}})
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

    def test_decision_puis_liberation(self):
        self.assertEqual(0, self.battre()["incident_isole"])
        self.assertEqual("serveur", P.ETAT.p[POSTE]["pare_feu"]["regles"])
        P.surveillant(une_fois=True)
        self.assertEqual("motif.poste_rafale", self.isoler.call_args.args[1])
        self.assertIn("msg.poste_rafale", [c.args[3] for c in self.evenement.call_args_list])
        self.assertEqual(14, self.battre(seq=2)["incident_isole"])
        # L'IP vient de sortir de la quarantaine simulée.
        P.surveillant(une_fois=True)
        P.CACHE_SURV.mt = None
        rep = self.battre(seq=3)
        self.assertEqual((0, 14), (rep["incident_isole"], rep["acquitte"]))
        self.isoler.assert_called_once()

    def test_alerte_seule(self):
        P.ecrire_json(P.REGLAGES, {"isoler_muet": False, "isoler_compromis": False})
        self.battre()
        P.surveillant(une_fois=True)
        self.isoler.assert_not_called()
        self.assertEqual(0, self.battre(seq=2)["incident_isole"])

    def test_decision_refusee(self):
        self.isoler.return_value = False
        self.battre()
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
        h = "b" * 16
        P.ecrire_json(P.DECISIONS, {"postes": {POSTE: {"asr": [h]}}})
        self.assertEqual([], self.battre()["asr_autorises"])
        self.assertEqual([h], self.battre(seq=2, agent="0.4.0")["asr_autorises"])

    def test_langues(self):
        fichiers = list((RACINE / "ui" / "langues" / "postes").glob("*.json"))
        self.assertEqual(24, len(fichiers))
        for fichier in fichiers:
            cles = json.loads(fichier.read_text(encoding="utf-8"))
            for k in ("postes.rafale", "postes.type.renommages_masse", "msg.poste_rafale", "motif.poste_rafale",
                      "postes.pf.serveur", "postes.code.indisponible"):
                self.assertTrue(cles[k].format(quand="12h", lieu="bureau", poste="PC"), fichier.name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
