# Fournisseur du modèle d'IA de l'assistance payante — Mistral AI (décision de l'éditeur du 09/12/2026)

Rédigé le 09/12/2026 (audit IA-4), mis à jour le même jour après la décision de l'éditeur. **Rien n'a été signé, demandé
ni envoyé par l'outil** : l'éditeur conclut lui-même le contrat et crée lui-même la clé (pas à pas :
`docs/PAS-A-PAS-MISTRAL.md`).

## 1. Fournisseur retenu : Mistral AI (France, API hébergée dans l'UE)

| Élément | Valeur |
|---|---|
| Sous-traitant ultérieur | **Mistral AI** (société française), API `https://api.mistral.ai` |
| Pays / hébergement | France ; traitement de l'API dans l'**Union européenne** |
| Transfert hors UE | **Aucun** pour ce fournisseur : pas de clauses contractuelles types ni d'analyse de transfert à faire (§ 3 sans objet) |
| Réglage du pare-feu | `ASSISTANCE_IA_FOURNISSEUR=mistral` (c'est désormais la **valeur par défaut**) |
| Réglage bastion | `bastion.py serveur … --modele mistral` (fournisseur annoncé = `mistral`) ; clé : `bastion.py cle-mistral` (saisie masquée, chiffrée) |
| Démarrage de l'agent IA | Seulement sur le **OUI explicite** du client au fournisseur annoncé ; sinon technicien humain seul |
| Annonce au client | Fournisseur et pays affichés **avant** le ticket (écran RGPD, D1-bis) ; mention dans les CGV ; information préalable des clients abonnés (art. 28.2) |

Autres options gardées dans le code, non retenues : modèle hébergé sur le bastion (`bastion`), Anthropic (`claude`,
États-Unis : il faudrait alors le § 3 ci-dessous).

## 2. Contrat de sous-traitance ultérieure (art. 28.2 et 28.4 du RGPD) avec Mistral AI

- [ ] **DPA (Data Processing Agreement) de Mistral AI accepté par l'éditeur** au nom d'ElectroniSafe, pour l'organisation
  Mistral dédiée au bastion (pas un compte personnel) : `docs/PAS-A-PAS-MISTRAL.md` étape 2.
- [ ] Il contient les clauses de l'art. 28.3 : traitement sur instruction seulement, confidentialité, mesures de sécurité
  (art. 32), recours à d'autres sous-traitants avec information préalable et droit d'opposition, aide pour les droits des
  personnes, aide pour les violations de données (délai de notification), suppression ou restitution en fin de contrat,
  audits.
- [ ] **Aucun entraînement** sur les données envoyées par l'API, écrit dans le contrat ou dans les conditions commerciales
  applicables.
- [ ] **Durée de conservation** chez le fournisseur (journaux de l'API, contrôle des abus) : chiffre exact, pour la
  reporter au registre. Demander si la conservation zéro est possible.
- [ ] **Liste des sous-traitants** du fournisseur (hébergeur, pays), avec la façon d'être prévenu des changements.
- [ ] Localisation du traitement : vérifier dans le DPA que le calcul et le stockage de l'API restent dans l'UE, et que
  les sous-traitants de Mistral cités sont dans l'UE (sinon : garanties prévues par le DPA de Mistral).
- [ ] Contact du DPO du fournisseur et procédure en cas de violation.

## 3. Transfert hors UE — sans objet avec Mistral AI

Aucun transfert hors UE avec le fournisseur retenu. Ce paragraphe ne servirait que si ElectroniSafe revenait à
Anthropic (`claude`) : clauses contractuelles types (décision 2021/914, module 3), vérification Data Privacy Framework,
analyse de transfert, mention dans les CGV.

## 4. Description du traitement confié (à recopier dans l'annexe du DPA)

- **Personnes concernées** : clients d'ElectroniSafe (administrateurs du pare-feu) ; indirectement, des utilisateurs de
  leur réseau, s'ils sont cités malgré la minimisation.
- **Données** : texte du problème et réponses du client **après minimisation** ; diagnostic technique anonymisé (versions,
  états des services, journaux filtrés, adresses pseudonymisées) s'il est joint ; messages de l'agent.
- **Hors périmètre** : aucune donnée de paiement, aucune donnée du portail, aucun identifiant de site en clair, aucune
  clé, aucun mot de passe.
- **Finalité** : produire les réponses et les propositions d'actions de l'agent d'assistance.
- **Fréquence** : à chaque tour de conversation d'une session payée dont le client a accepté l'IA.
- **Durée** : celle de la session, puis la conservation contractuelle du fournisseur (§ 2).

## 5. Côté ElectroniSafe, en même temps

- [x] Fournisseur choisi : **Mistral AI** ; `ASSISTANCE_IA_FOURNISSEUR=mistral` est la valeur par défaut du code.
- [ ] Lancer le bastion avec `--modele mistral` ; enregistrer la clé par `bastion.py cle-mistral` (saisie masquée).
- [ ] Compléter la clause « Fournisseur retenu » des CGV (`docs/ASSISTANCE-PAYANTE.md` § 6) : Mistral AI, France, UE.
- [ ] Inscrire Mistral AI au **registre d'ElectroniSafe** (sous-traitant ultérieur) ; fiche 2.2 bis de
  `docs/RGPD-MODELE-CLIENT.md` déjà à jour.
- [ ] Mettre à jour l'**AIPD d'ElectroniSafe** pour le service d'assistance (lignes du modèle déjà à jour : fournisseur UE).
- [ ] Prévenir les clients abonnés du sous-traitant ultérieur (art. 28.2 : information préalable, droit d'opposition).
- [ ] Clé API **dédiée** au bastion. **Pas de plafond de dépense mensuel** (décision de l'éditeur) : un compteur mensuel
  (appels, jetons, coût estimé) est tenu sur le bastion (`bastion.py compteur-ia`, `GET /admin/compteur-ia`), et une
  limite technique de 40 appels au modèle par session arrête les boucles (escalade vers un humain).
