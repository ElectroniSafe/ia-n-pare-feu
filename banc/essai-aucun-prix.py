#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (ABO2, 11/12/2026) : AUCUN montant en euros dans le code libre.
# choix ElectroniSafe (11/12/2026) : les prix du service facultatif vivent UNIQUEMENT sur le portail
# (route « offres », affichés dans la page Abonnement) ; ni le README, ni la notice, ni les docs, ni l'interface, ni les
# fichiers de langue n'en citent. Un montant écrit ici deviendrait faux au premier changement de tarif.
#   python3 -I banc/essai-aucun-prix.py [racine]          (sans root, sans réseau ; code 0 = tout passe)
# Champ : README*, docs/ (tout), ui/, agent/, bin/, etc/, install.sh ; sauvegardes *.bak* / *.tmp* ignorées.
# Exceptions JUSTIFIÉES (ligne précise, jamais un fichier entier : un nouveau montant dans ces fichiers échoue) :
#   - docs/AGENT-POSTES.md : coût d'un certificat de signature de code chez une autorité TIERCE (pas un prix d'IA-N) ;
#   - docs/PLAN-ANTI-DDOS.md : tarifs publics d'hébergeurs TIERS comparés (étude, pas un prix d'IA-N) ;
#   - docs/notice-finale/gabarit/LISEZMOI.md : exemple TYPOGRAPHIQUE d'espace insécable (« 2 € »).
# Hors champ, listé ici pour mémoire : assistance/paiement/service_paiement.py = implémentation de RÉFÉRENCE du PORTAIL
# (TARIFS de l'assistance payante, servis par le portail lui-même, jamais par la box) ; banc/ = données d'essai.
# Licence : GPL-3.0-or-later
import os, re, sys

R = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
MONTANT = re.compile(r"\d[\d  .,]*\s?(?:€|\bEUR\b|\b[Ee]uros?\b)|(?:€|\bEUR\b)\s?\d")
EXCEPTIONS = {   # fichier -> fragments de ligne permis
    "docs/AGENT-POSTES.md": ("**OV** (≈ 200–400 € par an)", "**EV** (≈ 300–600 € par an, clé sur jeton matériel)"),
    "docs/PLAN-ANTI-DDOS.md": ("| **Scaleway** (France)", "| **Gcore** (Luxembourg", "| **Total ajouté** | **≈ 11 $/mois, soit environ 10 € HT** |"),
    "docs/notice-finale/gabarit/LISEZMOI.md": ("nombre et unité insécables (8 Go, 15 minutes, 2 €…)",),
}
# phrases fautives connues (prix du service facultatif) : jamais de retour, avec ou sans le symbole
ANCIENNES = re.compile(r"service (?:facultatif )?à 2\b|2 € HT par mois|€2 excl\. VAT|2 € excl\. VAT|offre à 2\b|\(2 € HT")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:400]) if detail != "" and not cond else "", flush=True)


def fichiers():
    for racine in ("docs", "ui", "agent", "bin", "etc"):
        for d, sous, fs in os.walk(os.path.join(R, racine)):
            sous[:] = [s for s in sous if s != "__pycache__"]
            for f in fs:
                yield os.path.join(d, f)
    for f in os.listdir(R):
        if f.startswith("README") or f == "install.sh":
            yield os.path.join(R, f)


trouves, anciennes, vues, n = [], [], set(), 0
for p in fichiers():
    rel = os.path.relpath(p, R).replace(os.sep, "/")
    if ".bak" in rel or ".tmp" in os.path.basename(rel) or not os.path.isfile(p):
        continue
    try:
        texte = open(p, encoding="utf-8").read()
    except (UnicodeDecodeError, OSError):
        continue   # binaire
    n += 1
    for i, ligne in enumerate(texte.splitlines(), 1):
        if ANCIENNES.search(ligne):
            anciennes.append(f"{rel}:{i}")
        if not MONTANT.search(ligne):
            continue
        permis = [x for x in EXCEPTIONS.get(rel, ()) if x in ligne]
        if permis:
            vues.update((rel, x) for x in permis)
            continue
        trouves.append(f"{rel}:{i}: {ligne.strip()[:120]}")

verifier(f"P1 aucun montant en euros dans README*, docs/, ui/, agent/, bin/, etc/, install.sh ({n} fichiers lus)",
         n > 300 and not trouves, trouves[:12])
verifier("P2 aucune ancienne formule de prix du service facultatif (« service à 2 € », « 2 € HT par mois »…)",
         not anciennes, anciennes[:12])
oublis = [f"{f} : {x}" for f, xs in EXCEPTIONS.items() for x in xs if (f, x) not in vues]
verifier("P3 chaque exception listée existe encore (sinon la retirer de la liste)", not oublis, oublis)
fr = os.path.join(R, "ui", "langues", "abonnement", "fr.json")
verifier("P4 la page Abonnement existe (les tarifs y sont affichés, venus du portail)", os.path.isfile(fr))
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
