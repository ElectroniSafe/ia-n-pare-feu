#!/usr/bin/env python3
# IA-N Pare-feu — liste du paquet de l'agent Windows : SHA-256 de CHAQUE fichier du paquet.
# La liste est écrite dans etc/agent-windows-paquet.sha256 (couverte par la signature Ed25519 des versions de la box)
# et, à l'identique, dans postes/agent-windows/sortie/paquet.sha256 (posée à côté des fichiers du paquet).
# La console de la box en tire la commande d'installation : SHA-256 de la liste et du script d'installation.
# installer-agent.ps1 vérifie chaque fichier contre la liste et refuse tout fichier modifié ou en trop.
# Format : une ligne par fichier, « <sha256 en minuscules><deux espaces><chemin relatif avec /> », triée, ASCII, LF.
#   python3 -I outils/paquet-agent-windows.py ecrire     # après construire.cmd (ou par construire.cmd lui-même)
#   python3 -I outils/paquet-agent-windows.py verifier   # construction d'une version : liste exacte, sinon échec
# Licence : GPL-3.0-or-later
import hashlib
import os
import re
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SORTIE = os.path.join(RACINE, "postes", "agent-windows", "sortie")
LISTE_ETC = os.path.join(RACINE, "etc", "agent-windows-paquet.sha256")
NOM_LISTE = "paquet.sha256"
# Noms permis dans le paquet ; tout autre fichier ou dossier est refusé (ici et par installer-agent.ps1).
NOMS = re.compile(r"\A(IA-N-Agent\.exe|installer-agent\.ps1|desinstaller-agent\.ps1|LICENCE\.txt|COPYING\.txt|langues/[a-z]{2}\.txt)\Z")
OBLIGATOIRES = ("IA-N-Agent.exe", "installer-agent.ps1", "desinstaller-agent.ps1", "LICENCE.txt", "COPYING.txt")
LIGNE = re.compile(r"\A([0-9a-f]{64})  (\S+)\Z")


def sha256(chemin):
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        for bloc in iter(lambda: f.read(1 << 16), b""):
            h.update(bloc)
    return h.hexdigest()


def inventaire(dossier=SORTIE):
    """Fichiers du paquet (hors liste elle-même). Lève ValueError sur un lien, un nom ou un dossier inattendu."""
    trouves = []
    for base, dossiers, fichiers in os.walk(dossier, followlinks=False):
        rel = os.path.relpath(base, dossier).replace(os.sep, "/")
        for d in dossiers:
            if rel != "." or d != "langues" or os.path.islink(os.path.join(base, d)):
                raise ValueError(f"dossier inattendu dans le paquet : {d}")
        for f in fichiers:
            chemin = os.path.join(base, f)
            nom = f if rel == "." else rel + "/" + f
            if nom == NOM_LISTE:
                continue
            if os.path.islink(chemin) or not os.path.isfile(chemin) or not NOMS.match(nom):
                raise ValueError(f"fichier inattendu dans le paquet : {nom}")
            trouves.append(nom)
    manquants = [n for n in OBLIGATOIRES if n not in trouves]
    if manquants or not any(n.startswith("langues/") for n in trouves):
        raise ValueError("fichiers manquants dans le paquet : " + ", ".join(manquants or ["langues/"]))
    return sorted(trouves)


def contenu(dossier=SORTIE):
    return "".join(f"{sha256(os.path.join(dossier, *n.split('/')))}  {n}\n" for n in inventaire(dossier)).encode("ascii")


def lire(chemin):
    """Liste lue et revalidée : {chemin: sha256}. Lève ValueError si le format n'est pas exact."""
    with open(chemin, "rb") as f:
        brut = f.read(65537)
    if len(brut) > 65536:
        raise ValueError("liste trop longue")
    texte = brut.decode("ascii")
    if not texte.endswith("\n") or "\r" in texte:
        raise ValueError("liste : fins de ligne attendues en LF")
    r = {}
    for l in texte[:-1].split("\n"):
        m = LIGNE.match(l)
        if not m or not NOMS.match(m.group(2)) or m.group(2) in r:
            raise ValueError(f"liste : ligne refusée : {l[:100]!r}")
        r[m.group(2)] = m.group(1)
    if list(r) != sorted(r) or any(n not in r for n in OBLIGATOIRES):
        raise ValueError("liste : ordre ou fichiers obligatoires")
    return r


def ecrire():
    c = contenu()
    for chemin in (os.path.join(SORTIE, NOM_LISTE), LISTE_ETC):
        with open(chemin, "wb") as f:
            f.write(c)
    print("liste du paquet écrite : %d fichiers, SHA-256 %s" % (c.count(b"\n"), hashlib.sha256(c).hexdigest()))


def verifier():
    c = contenu()
    for chemin in (LISTE_ETC, os.path.join(SORTIE, NOM_LISTE)):
        with open(chemin, "rb") as f:
            lu = f.read()
        if lu != c:
            raise ValueError(f"{os.path.relpath(chemin, RACINE)} ne correspond pas au paquet (relancer construire.cmd)")
        lire(chemin)
    print("liste du paquet exacte : %d fichiers, SHA-256 %s" % (c.count(b"\n"), hashlib.sha256(c).hexdigest()))


if __name__ == "__main__":
    try:
        {"ecrire": ecrire, "verifier": verifier}[sys.argv[1] if len(sys.argv) == 2 else ""]()
    except KeyError:
        print("usage : paquet-agent-windows.py ecrire | verifier", file=sys.stderr)
        sys.exit(2)
    except (OSError, ValueError) as e:
        print("ECHEC : " + str(e), file=sys.stderr)
        sys.exit(1)
