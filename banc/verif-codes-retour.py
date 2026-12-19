#!/usr/bin/env python3
# IA-N Pare-feu — vérification STATIQUE des codes de retour des scripts du banc (passage 8, 09/12/2026).
#   python3 banc/verif-codes-retour.py [racine]       code 0 = aucun défaut
# Deux défauts cherchés :
#   1. « $? lu trop tard » : dans une même commande, un argument « $(…) » est évalué AVANT un « $? » nu placé après
#      (ex. v "… $(wc -l f) …" $?) : $? vaut alors le code de la substitution (presque toujours 0) -> FAUX OK.
#      Trouvé le 09/12 dans preuve-dns-nom.sh, preuve-signatures.sh, preuve-switch.sh (4 cas).
#   2. « série muette » : un banc/preuve*.sh dont la DERNIÈRE commande ne rend pas ses échecs (« [ "$KO" = 0 ] »,
#      « [ $ko = 0 ] » ou « exit 1 » sur ❌) : la série finissait à 0 avec des essais en échec (preuves.sh : ko=22).
# Licence : GPL-3.0-or-later
import glob, os, re, sys

RACINE = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
defauts = []


RE_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def commandes(lignes):
    """Commandes (lignes jointes sur « \\ ») ; le CORPS des documents « <<FIN … FIN » est sauté (python, nft…)."""
    i = 0
    while i < len(lignes):
        debut, l = i, lignes[i]
        while l.endswith("\\") and i + 1 < len(lignes):
            i += 1
            l = l[:-1] + " " + lignes[i].lstrip()
        i += 1
        yield debut + 1, l
        for m in RE_HEREDOC.finditer(l):
            fin = m.group(2)
            while i < len(lignes) and lignes[i].strip() != fin:
                i += 1
            i += 1


def dollar_q_tardif(l):
    """Renvoie le texte de la commande fautive, ou ""."""
    if l.lstrip().startswith("#"):
        return ""
    for m in re.finditer(r'(?<![\w$])\$\?(?=[\s;)]|$)', l):
        avant = l[:m.start()]
        prof, q, dern, j = 0, None, 0, 0
        while j < len(avant):
            c = avant[j]
            if q == "'":
                if c == "'":
                    q = None
            elif q == '"':
                if c == "\\":
                    j += 2; continue
                if c == '"' and prof == 0:
                    q = None
                elif c == "$" and avant[j + 1:j + 2] == "(":
                    prof += 1; j += 2; continue
                elif c == ")" and prof > 0:
                    prof -= 1
            else:
                if c in "'\"":
                    q = c
                elif c == "\\":
                    j += 2; continue
                elif c == "$" and avant[j + 1:j + 2] == "(":
                    prof += 1; j += 2; continue
                elif c == ")" and prof > 0:
                    prof -= 1
                elif c == "#" and prof == 0 and (j == 0 or avant[j - 1] in " \t"):
                    return ""          # commentaire
                elif prof == 0 and (c == ";" or avant[j:j + 2] in ("&&", "||") or c in "{"):
                    dern = j + 1
            j += 1
        if prof > 0 or q:
            continue                   # $? dans une substitution ou entre guillemets : lu au bon moment
        cmd = avant[dern:].strip()
        mots = cmd.split()
        if not mots or mots[0] in ("[", "[[", "test", "echo", "printf", "return", "exit", "local", "then", "do"):
            continue
        if re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', mots[0]):
            continue                   # rc=$? (affectation)
        if "$(" in cmd or "`" in cmd:
            return cmd
    return ""


scripts = sorted(p for p in glob.glob(os.path.join(RACINE, "banc", "*.sh")) + glob.glob(os.path.join(RACINE, "outils", "*.sh"))
                 if ".bak_" not in p)
for p in scripts:
    lignes = open(p, encoding="utf-8", errors="replace").read().split("\n")
    for n, l in commandes(lignes):
        c = dollar_q_tardif(l)
        if c:
            defauts.append(f"{os.path.relpath(p, RACINE)}:{n}: $? lu APRÈS une substitution « $(…) » : {c[:140]}")

FIN_OK = re.compile(r'^\[\s+"?\$\{?(KO|ko)(:-1)?\}?"?\s+=\s+0\s+\]$|exit 1\s*\|\|\s*exit 0$')
for p in sorted(glob.glob(os.path.join(RACINE, "banc", "preuve*.sh"))):
    if ".bak_" in p:
        continue
    utiles = [l.strip() for l in open(p, encoding="utf-8", errors="replace").read().split("\n")
              if l.strip() and not l.strip().startswith("#")]
    dernier = utiles[-1] if utiles else ""
    if not FIN_OK.search(dernier):
        defauts.append(f"{os.path.relpath(p, RACINE)} : la dernière commande ne rend pas les échecs ({dernier[:80]!r})")

for d in defauts:
    print("ECHEC", d)
print(f"{len(scripts)} scripts lus, {len(defauts)} défaut(s).")
sys.exit(1 if defauts else 0)
