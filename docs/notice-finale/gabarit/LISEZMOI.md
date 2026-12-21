# Gabarit de mise en page de la notice : outil retenu et règles

## 1. Outil retenu : Chrome sans tête (déjà installé) + CSS paged media + contrôle automatique

Outils examinés pour la mise en page (8 décembre 2026) :

| Outil | Présent ? | Verdict |
|---|---|---|
| Typst | non | aurait été un bon choix (coupures fines, sommaire paginé natif) ; inutile vu le résultat ci-dessous |
| pandoc | non | — |
| LaTeX (xelatex, lualatex) | non | — |
| WeasyPrint (Python) | non | — |
| wkhtmltopdf, Prince, Vivliostyle, paged.js | non | — |
| **Google Chrome 158** + **Playwright 1.65** (Chromium 1254) | **oui** | **retenu** : marges de page avec numéros (`@page` + `@bottom-right`), pages nommées (en-tête courant par chapitre), `break-inside`, `break-after`, `orphans` / `widows`, liens internes cliquables, PDF balisé |
| python-markdown 3.10, PyMuPDF 1.28, Pillow 12, pypdf 6.14 | **oui** | Markdown → HTML ; lecture du PDF pour le sommaire paginé, les signets et les contrôles ; images des pages |

**Aucune installation n'est nécessaire.** Ce que Chrome ne sait pas faire seul (numéros de page dans le sommaire,
garder un titre avec la suite, éviter les grands blancs) est fait par `construire.py`, qui relit le PDF et
recommence le rendu (2 à 4 passes). Si l'on voulait plus tard un moteur typographique dédié, le seul ajout qui
vaudrait la peine serait **Typst** (un exécutable, licence Apache-2.0) ; pas nécessaire aujourd'hui.

## 2. Fichiers

| Fichier | Rôle |
|---|---|
| `notice.css` | gabarit d'impression (A4, charte de `ui/statique/style.css` thème clair : neutres + vert émeraude `#047857`) |
| `construire.py` | Markdown → HTML → PDF, contrôles, ajustements, signets, images des pages pour la relecture |
| `captures.py` | prise des captures en lot sur l'aperçu local (1024 px, facteur 2, thème clair, recadrage propre) |
| `captures-manifeste.json` | liste des 77 captures de la notice finale (FR + EN) |

```
python docs/notice-finale/gabarit/construire.py <notice.md> [--sortie DOSSIER] [--png]
```
Sortie : `<nom>.pdf`, `<nom>.html`, `rapport.txt` et, avec `--png`, `pages/page-NN.png` (pour la relecture visuelle).

## 3. Conventions du Markdown source

```
---
titre: Notice d'installation et d'utilisation
sous_titre: …
version: Version 0.4.x        date: …        langue: fr | en
pied: IA-N Pare-feu · Notice
schema_couverture: schemas/pont-avant-apres.svg
capture_dpr: 2
---
# Chapitre              → « Chapitre N », nouvelle page, en-tête courant
## Section              → N.M, dans le sommaire
### Sous-section        → non numérotée (choix de charte), style discret
![Légende](captures/fr/06-tableau-de-bord.png)        → figure « Figure N.M — Légende »
![Légende](schemas/s1.svg)                            → schéma vectoriel inséré tel quel
> [!ATTENTION] texte     > [!ASTUCE] texte            → encadrés ambre / vert
Phrase d'annonce terminée par « : » juste avant une figure → liée à la figure (même page)
```

## 4. Règles de coupure et de composition 

- **Titre jamais seul en bas de page** : `construire.py` place chaque titre et le bloc qui le suit dans un conteneur
  insécable (`.garde`) ; une liste longue est coupée après son 1er élément, qui part avec le titre.
- **Capture + légende + texte d'annonce liés** : `figure` et `.lie` en `break-inside: avoid`.
- **Lignes veuves / orphelines** : `orphans: 3; widows: 3` + contrôle dans le PDF.
- **Captures à échelle commune** : 0,62 pt par px CSS (14 px d'interface ≈ 8,7 pt), plafonnées à la largeur du
  texte et à 185 mm de haut. **Contrôle de lisibilité** : défaut si le texte d'interface imprimé passe sous 6 pt.
- **Pas de grands blancs** : un blanc de plus de 22 % de la page hors fin de chapitre est un défaut. Ajustement
  automatique : la capture repoussée à la page suivante est réduite (au plus 35 %, jamais sous 6,5 pt de texte
  d'interface) pour remonter. Une **page de fin de chapitre presque vide** (moins de 20 %) est un défaut.
  Au-delà de ces limites, le rapport le signale et l'auteur corrige (recadrer la capture, raccourcir le texte).
- **Sommaire cliquable avec numéros de page** (relus dans le PDF), **signets du PDF** reconstruits proprement,
  métadonnées.
- **Typographie** : composition en drapeau, sans césure automatique ; apostrophe ’ ; en français, espace fine
  insécable avant « : ; ! ? » et dans « » ; nombre et unité insécables (8 Go, 15 minutes, 2 €…).
- **En-tête courant** « N · Chapitre » sur toutes les pages de contenu (y compris l'ouverture de chapitre :
  Chrome ne peut pas le masquer sur cette seule page sans forcer un saut ; choix assumé), pied « IA-N Pare-feu ·
  Notice » + numéro de page ; couverture sans pied.
- Pas d'ombre portée sur les captures (Chrome la rendrait en image).

