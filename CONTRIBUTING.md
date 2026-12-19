# Contribuer à IA-N Pare-feu

*English version: [CONTRIBUTING.en.md](CONTRIBUTING.en.md)*

IA-N Pare-feu est un logiciel libre (GPL-3.0-or-later). Les contributions sont bienvenues, en particulier
les **corrections de traduction** : l'interface existe en 24 langues, mais seul le **français** est la langue
de référence. Les 23 autres langues ont été **traduites automatiquement puis relues partiellement**. Si vous
parlez une de ces langues, vos corrections nous aident beaucoup.

Failles de sécurité : **ne pas** ouvrir de ticket public, écrire à `security@electronisafe.fr` (voir `SECURITY.md`).

## Corriger une traduction

### Où sont les textes

| Quoi | Fichiers |
|---|---|
| Interface d'administration (textes communs) | `ui/langues/<langue>.json` |
| Interface d'administration (un fichier par module) | `ui/langues/<module>/<langue>.json` (ex. `ui/langues/vpn/de.json`) |
| Guide anti-rançon affiché dans l'interface | `ui/guides/<langue>.html` |
| Agent Windows des postes (messages) | `postes/agent-windows/langues/<langue>.txt` |

`<langue>` est le code à deux lettres : bg, cs, da, de, el, en, es, et, fi, fr, ga, hr, hu, it, lt, lv, mt, nl,
pl, pt, ro, sk, sl, sv. **Le français (`fr`) fait foi** : en cas de doute sur le sens, c'est le texte français
qu'il faut traduire.

### Format

- Fichiers `.json` : un objet `"clé": "texte"`, en UTF-8. Exemple :
  `"connexion.titre": "Connexion au pare-feu"`.
- Fichiers `.txt` de l'agent Windows : une ligne `clé=texte` ; les lignes qui commencent par `#` sont des
  commentaires.
- **Pluriels** : certains textes ont plusieurs formes séparées par `|`, dans l'ordre des règles de pluriel de
  la langue (français : 2 formes, singulier puis pluriel ; tchèque, slovaque, polonais, croate… : 3 formes ;
  slovène : 4 formes). Gardez le même nombre de formes que dans le fichier de votre langue.

### Règles à respecter (sinon la contribution est refusée par les contrôles automatiques)

1. **Ne jamais changer une clé** (la partie avant `:` ou `=`), ni en ajouter, ni en retirer.
2. **Ne jamais changer les `{variables}`** : `{n}`, `{nom}`, `{0}`… doivent rester écrites à l'identique ; vous
   pouvez seulement les déplacer dans la phrase. Chaque texte doit contenir les mêmes variables que le texte
   français de même clé.
3. Ne pas toucher aux balises HTML (`<b>`, `<a href=…>`), aux noms de fichiers, de commandes et de services.
4. Garder un JSON valide (guillemets doublés échappés en `\"`, pas de virgule finale).
5. Le produit s'appelle **IA-N Pare-feu** ; on parle du « **pare-feu** » (jamais de « PC pare-feu » ni de ses
   équivalents) ; « Nx Witness », « CrowdSec », « Suricata »… restent tels quels.
6. Aucune clé, aucun mot de passe, aucun lien de paiement dans ces fichiers.

### Vérifier localement

Il suffit de Python 3 :

```
python3 -I banc/essai-textes-traductions.py
```

Le contrôle vérifie, pour chaque langue, le JSON, les clés, les `{variables}` et les expressions retirées ; il
doit finir par « 0 échec(s) ». Pour voir le résultat dans l'interface sans pare-feu installé :

```
python3 outils/apercu-interface.py
```

puis ouvrir http://127.0.0.1:8765 et choisir la langue en haut de la page (fastapi, uvicorn et jinja2 requis ;
l'aperçu utilise des données de démonstration et ne touche à rien sur votre machine).

### Proposer la correction sur GitHub

1. Créez une copie du dépôt (« Fork ») de https://github.com/ElectroniSafe/ia-n-pare-feu.
2. Modifiez le ou les fichiers de votre langue (petites corrections : directement dans l'éditeur de GitHub).
3. Ouvrez une demande de fusion (« Pull request ») avec le modèle **Traduction**
   (`.github/PULL_REQUEST_TEMPLATE/traduction.md`, ajoutez `?template=traduction.md` à l'adresse de la demande) : langue, fichiers, ce qui
   était faux, et si vous êtes locuteur natif.
4. Vous préférez ne pas modifier de fichier ? Ouvrez un ticket (« Issue ») avec le modèle **Traduction** en
   citant la clé ou une capture d'écran, le texte actuel et votre proposition.

En contribuant, vous acceptez que votre contribution soit publiée sous la licence du projet (GPL-3.0-or-later).

## Autres contributions

Code, documentation, essais : ouvrez d'abord un ticket pour en discuter. Chaque modification doit passer les
essais du dossier `banc/` qui la concernent ; toute nouvelle donnée conservée doit avoir une durée de
conservation et une purge (RGPD).
