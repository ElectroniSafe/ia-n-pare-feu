#!/usr/bin/env python3
# IA-N Pare-feu — essai hors ligne de l'intégrité du paquet de l'agent Windows, sans exécuter le paquet :
#   - etc/agent-windows-paquet.sha256 (couverte par la signature des versions) = SHA-256 EXACT de chaque fichier du
#     paquet postes/agent-windows/sortie, identique à sortie/paquet.sha256, aucun fichier en trop (ni MSI) ;
#   - les scripts du paquet sont ceux des sources (binaire et scripts = sources de la même version) ;
#   - la commande de la console vérifie le SHA-256 du script AVANT de le lancer, avec powershell.exe -NoProfile
#     -ExecutionPolicy Bypass -File (ce seul processus), sans code d'appairage ni msiexec ni changement de stratégie.
# Usage : python3 -I banc/essai-agent-windows-integrite.py. Licence GPL-3.0-or-later.
import hashlib
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "ui" / "modules"))
import postes

spec = importlib.util.spec_from_file_location("paquet", RACINE / "outils" / "paquet-agent-windows.py")
paquet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paquet)

ETAT = {"box_ip": "192.168.10.1", "port": 8446, "empreinte": "a" * 64}
SORTIE = RACINE / "postes" / "agent-windows" / "sortie"


class Paquet(unittest.TestCase):
    def test_liste_exacte(self):
        liste = (RACINE / "etc" / "agent-windows-paquet.sha256").read_bytes()
        self.assertEqual(liste, paquet.contenu())
        self.assertEqual(liste, (SORTIE / "paquet.sha256").read_bytes())
        fichiers = paquet.lire(RACINE / "etc" / "agent-windows-paquet.sha256")
        for n in ("IA-N-Agent.exe", "installer-agent.ps1", "desinstaller-agent.ps1", "LICENCE.txt", "COPYING.txt", "langues/fr.txt"):
            self.assertIn(n, fichiers)
        self.assertEqual(24, sum(1 for n in fichiers if n.startswith("langues/")))

    def test_scripts_et_langues_sources(self):
        for n in ("installer-agent.ps1", "desinstaller-agent.ps1"):
            self.assertEqual((SORTIE / n).read_bytes().replace(b"\r\n", b"\n"),
                             (RACINE / "postes" / "agent-windows" / "installateur" / n).read_bytes().replace(b"\r\n", b"\n"), n)
        for f in (RACINE / "postes" / "agent-windows" / "langues").glob("*.txt"):
            self.assertEqual((SORTIE / "langues" / f.name).read_bytes().replace(b"\r\n", b"\n"),
                             f.read_bytes().replace(b"\r\n", b"\n"), f.name)
        for n in ("installer-agent.ps1", "desinstaller-agent.ps1"):
            t = (SORTIE / n).read_text(encoding="utf-8-sig")
            self.assertNotRegex(t, r"@[A-Z]+@|Set-ExecutionPolicy|Add-MpPreference|Set-MpPreference")

    def test_fichier_en_trop_ou_modifie(self):
        with tempfile.TemporaryDirectory() as d:
            for f in SORTIE.rglob("*"):
                if f.is_file():
                    cible = Path(d) / f.relative_to(SORTIE)
                    cible.parent.mkdir(parents=True, exist_ok=True)
                    cible.write_bytes(f.read_bytes())
            self.assertEqual(paquet.contenu(d), paquet.contenu())
            (Path(d) / "IA-N-Agent.msi").write_bytes(b"x")
            with self.assertRaises(ValueError):
                paquet.contenu(d)
            (Path(d) / "IA-N-Agent.msi").unlink()
            (Path(d) / "langues" / "fr.txt").write_bytes(b"x")
            self.assertNotEqual(paquet.contenu(d), paquet.contenu())

    def test_lecture_stricte(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "l"
            bon = (RACINE / "etc" / "agent-windows-paquet.sha256").read_bytes()
            for mauvais in (bon.replace(b"\n", b"\r\n"), bon[:-1], bon + b"0" * 64 + b"  outil.exe\n",
                            bon.replace(b"  ", b" ", 1)):
                p.write_bytes(mauvais)
                with self.assertRaises(ValueError):
                    paquet.lire(p)


class Commande(unittest.TestCase):
    def test_commande_unique_sans_secret(self):
        h_liste, h_inst = postes.liste_paquet()
        liste = (RACINE / "etc" / "agent-windows-paquet.sha256").read_bytes()
        self.assertEqual(h_liste, hashlib.sha256(liste).hexdigest())
        self.assertEqual(h_inst, paquet.lire(RACINE / "etc" / "agent-windows-paquet.sha256")["installer-agent.ps1"])
        c = postes.commande_agent(ETAT)
        self.assertEqual(len(c.splitlines()), 1)
        for valeur in (h_liste, h_inst, *map(str, ETAT.values())):
            self.assertIn(valeur, c)
        self.assertNotRegex(c, r"(?i)Set-ExecutionPolicy|-Code|Invoke-Expression|msiexec|Authenticode|-Scope")
        self.assertIn("-NoProfile -ExecutionPolicy Bypass -File $p", c)
        self.assertIn("WindowsPowerShell\\v1.0\\powershell.exe", c)
        self.assertLess(c.index("[IO.File]::Copy"), c.index("Get-FileHash"))
        self.assertLess(c.index("Get-FileHash"), c.index("-File $p"))
        self.assertIn("[IO.File]::Delete($p)", c)
        self.assertIn("GetFolderPath('ProgramFiles')", c)
        g = (RACINE / "ui" / "gabarits" / "postes.html").read_text(encoding="utf-8")
        self.assertIn("{{ commande_agent }}", g)
        self.assertNotRegex(g, r"(?i)ExecutionPolicy|-Code |msiexec")

    def test_absence_ou_incoherence(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            (base / "etc").mkdir()
            with patch.object(postes, "__file__", str(base / "ui" / "modules" / "postes.py")):
                self.assertEqual(postes.commande_agent(ETAT), "")
                bon = (RACINE / "etc" / "agent-windows-paquet.sha256").read_bytes()
                for invalide in (b"", bon.replace(b"\n", b"\r\n"), b"x\n", bon.replace(b"installer-agent.ps1", b"autre.ps1"),
                                 bon + b"\n" * 70000):
                    (base / "etc" / "agent-windows-paquet.sha256").write_bytes(invalide)
                    self.assertEqual(postes.commande_agent(ETAT), "", invalide[:40])
                (base / "etc" / "agent-windows-paquet.sha256").write_bytes(bon)
                self.assertTrue(postes.commande_agent(ETAT))
        for cle, valeur in (("box_ip", "8.8.8.8"), ("port", 80), ("empreinte", "x"), ("box_ip", "192.168.1.2'; calc")):
            self.assertEqual(postes.commande_agent({**ETAT, cle: valeur}), "", cle)


if __name__ == "__main__":
    unittest.main(verbosity=2)
