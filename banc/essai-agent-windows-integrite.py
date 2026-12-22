#!/usr/bin/env python3
# IA-N Pare-feu — test hors ligne de la commande d'installation, sans exécuter le paquet.
# Usage : python3 -I banc/essai-agent-windows-integrite.py. Licence GPL-3.0-or-later.
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "ui" / "modules"))
import postes

ETAT = {"box_ip": "192.168.10.1", "port": 8446, "empreinte": "a" * 64}
EMPREINTES = {"agent": "b" * 64, "installateur": "c" * 64, "editeur": "d" * 64}


class Commande(unittest.TestCase):
    def setUp(self):
        dossier = tempfile.TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        base = Path(dossier.name)
        module = patch.object(postes, "__file__", str(base / "ui" / "modules" / "postes.py"))
        module.start()
        self.addCleanup(module.stop)
        self.manifeste = base / "etc" / "agent-windows-signe.json"
        self.manifeste.parent.mkdir()
        self.manifeste.write_text(json.dumps(EMPREINTES), encoding="ascii")

    def test_commande_unique_sans_secret(self):
        c = postes.commande_agent(ETAT)
        self.assertEqual(len(c.splitlines()), 1)
        for valeur in (*EMPREINTES.values(), *map(str, ETAT.values())):
            self.assertIn(valeur, c)
        self.assertNotRegex(c, r"(?i)ExecutionPolicy|-Code|Invoke-Expression|msiexec")
        self.assertLess(c.index("[IO.File]::Copy"), c.index("Get-FileHash"))
        self.assertLess(c.index("Get-FileHash"), c.index("& $p"))
        self.assertLess(c.index("Get-AuthenticodeSignature"), c.index("& $p"))
        self.assertIn("[IO.File]::Delete($p)", c)
        self.assertIn("GetFolderPath('ProgramFiles')", c)
        g = (RACINE / "ui" / "gabarits" / "postes.html").read_text(encoding="utf-8")
        self.assertIn("{{ commande_agent }}", g)
        self.assertNotRegex(g, r"(?i)ExecutionPolicy|-Code |msiexec")

    def test_absence_ou_incoherence(self):
        self.manifeste.unlink()
        self.assertEqual(postes.commande_agent(ETAT), "")
        for invalide in ["{", "[]", "true", "{}", json.dumps(EMPREINTES) + " " * 1024,
                         json.dumps(dict(EMPREINTES, agent="b" * 63)),
                         json.dumps(dict(EMPREINTES, editeur="'")),
                         json.dumps(dict(EMPREINTES, installateur=None))]:
            self.manifeste.write_text(invalide, encoding="ascii")
            self.assertEqual(postes.commande_agent(ETAT), "")

    def test_priorite_version_installee(self):
        d = self.manifeste.parents[1] / "etc-modeles"
        d.mkdir()
        self.assertEqual(postes.commande_agent(ETAT), "")
        (d / self.manifeste.name).write_text(json.dumps(EMPREINTES), encoding="ascii")
        self.assertTrue(postes.commande_agent(ETAT))

    def test_parametres_invalides(self):
        for cle, valeurs in (("box_ip", ("8.8.8.8", "127.0.0.1", "10.0.0.1';", "172.32.0.1")),
                              ("port", ("8444; exit", 65536, 0)),
                              ("empreinte", ("", "b" * 63, "a" * 64 + "\n"))):
            for valeur in valeurs:
                self.assertEqual(postes.commande_agent({**ETAT, cle: valeur}), "")

    def test_ancien_exe_suivi(self):
        # Détecter un écrasement du binaire historique. Cette somme NE suffit PLUS pour installer.
        exe = RACINE / "postes" / "agent-windows" / "sortie" / "IA-N-Agent.exe"
        h = (RACINE / "etc" / "agent-windows.sha256").read_text(encoding="ascii").strip()
        self.assertEqual(hashlib.sha256(exe.read_bytes()).hexdigest(), h)


if __name__ == "__main__":
    unittest.main(verbosity=2)
