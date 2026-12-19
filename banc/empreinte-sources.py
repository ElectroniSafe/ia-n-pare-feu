#!/usr/bin/env python3
# IA-N Pare-feu — empreinte des SOURCES telles qu'install.sh les pose, pour prouver que la version installée sur le
# banc est bien celle des sources testées (batterie.sh, 10/12/2026 : passage 11 lancé sans INSTALLER_CMD, l'ancienne
# version installée a été vérifiée sans que la batterie le dise).
#   empreinte-sources.py sources <dossier-sources>      arbre de travail : bin agent ui banc regles + etc -> etc-modeles
#                                                         + LICENCE ; copies .bak*, __pycache__ exclues ; fins de ligne
#                                                         Unix pour les fichiers TEXTE (comme install.sh)
#   empreinte-sources.py installee <dossier-version>     version installée (readlink /opt/ianpf), mêmes dossiers
#   ... [--liste]                                        une ligne « empreinte  chemin » par fichier (diagnostic)
# Sortie : « <sha256> <nombre de fichiers> ».
# Licence : GPL-3.0-or-later
import hashlib, os, re, sys

DOSSIERS = ("bin", "agent", "ui", "banc", "regles")


def contenu(chemin, normaliser):
    b = open(chemin, "rb").read()
    if normaliser and b and b"\0" not in b[:65536]:   # même règle que « grep -Il . » puis « sed 's/\r$//' »
        b = re.sub(rb"\r(?=\n)|\r\Z", b"", b)
    return b


def fichiers(racine, mode):
    paires = [(d, d) for d in DOSSIERS] + [("etc" if mode == "sources" else "etc-modeles", "etc-modeles")]
    for src, nom in paires:
        base = os.path.join(racine, src)
        for dp, dn, fn in os.walk(base):
            dn[:] = sorted(x for x in dn if x != "__pycache__")
            for f in sorted(fn):
                if ".bak" in f or f.endswith(".pyc"):
                    continue
                p = os.path.join(dp, f)
                if os.path.isfile(p) and not os.path.islink(p):
                    yield nom + "/" + os.path.relpath(p, base).replace(os.sep, "/"), p
    lic = os.path.join(racine, "LICENCE")
    if os.path.isfile(lic):
        yield "LICENCE", lic


def main():
    a = [x for x in sys.argv[1:] if x != "--liste"]
    if len(a) != 2 or a[0] not in ("sources", "installee"):
        sys.exit("usage : empreinte-sources.py sources|installee <dossier> [--liste]")
    lignes = []
    for rel, p in sorted(fichiers(a[1], a[0])):
        lignes.append("%s  %s" % (hashlib.sha256(contenu(p, a[0] == "sources")).hexdigest(), rel))
    if "--liste" in sys.argv:
        print("\n".join(lignes))
        return
    print(hashlib.sha256("\n".join(lignes).encode()).hexdigest(), len(lignes))


main()
