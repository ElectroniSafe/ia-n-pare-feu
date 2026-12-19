# Brancher Mistral AI sur l'assistance — pas à pas pour l'éditeur

Trois choses à faire **vous-même** : le contrat, la clé, la saisie de la clé. Rien n'a été créé ni accepté à votre
place. Comptez 15 minutes.

## 1. Créer l'espace ElectroniSafe chez Mistral

1. Ouvrez `https://console.mistral.ai` et connectez-vous avec l'adresse professionnelle d'ElectroniSafe.
2. Créez une **organisation** au nom d'ElectroniSafe (pas un compte personnel), puis un **espace de travail** réservé
   au serveur d'assistance, par exemple « bastion-assistance ».
3. Dans la facturation, saisissez vous-même le moyen de paiement de l'entreprise.

## 2. Conclure le contrat de sous-traitance (DPA)

1. Dans la console, ouvrez la partie juridique ou confidentialité de l'organisation (ou la page des conditions de
   Mistral AI) et trouvez le **Data Processing Agreement** (DPA).
2. Lisez et vérifiez ces 4 points avant d'accepter :
   - les données de l'API ne servent **pas à entraîner** les modèles ;
   - le traitement a lieu dans **l'Union européenne** ;
   - la liste des sous-traitants de Mistral est donnée, avec la façon d'être prévenu des changements ;
   - la durée de conservation des journaux de l'API est indiquée.
3. Acceptez ou signez le DPA au nom d'ElectroniSafe. Gardez une copie PDF dans le dossier de gestion de l'entreprise.
4. Reportez la durée de conservation trouvée au point 2 dans la fiche 2.2 bis de `docs/RGPD-MODELE-CLIENT.md`.

Liste complète des pièces : `docs/DPA-FOURNISSEUR-IA-ASSISTANCE.md`.

## 3. Créer la clé API

1. Dans l'espace de travail « bastion-assistance », ouvrez **API Keys**, puis **Create new key**.
2. Nommez-la « bastion-assistance ».
3. Copiez la clé. Elle ne s'affiche qu'une fois. Ne la collez nulle part ailleurs qu'à l'étape 4 : ni par courriel,
   ni dans un chat, ni dans un fichier.

Aucun plafond de dépense n'est à régler. Le serveur d'assistance tient un compteur mensuel des appels et du coût
estimé, et arrête une conversation qui boucle au bout de 40 appels.

## 4. Saisir la clé sur le serveur d'assistance

Sur le serveur d'assistance, dans un terminal :

```
python3 assistance/bastion/bastion.py cle-mistral --dossier <dossier du bastion>
```

Collez la clé puis appuyez sur Entrée. **Rien ne s'affiche pendant la saisie, c'est normal.** Le message « clé Mistral
enregistrée, chiffrée » confirme l'enregistrement. La clé n'est plus jamais affichée ni écrite dans les journaux.

Relancez ensuite le service du bastion avec l'agent Mistral (option `--modele mistral`).

## 5. Vérifier

- Coût du mois : `python3 assistance/bastion/bastion.py compteur-ia --dossier <dossier du bastion>`.
- Changer de clé : refaites l'étape 4. Retirer la clé : ajoutez `--retirer`.
- Clé perdue ou exposée : supprimez-la dans la console Mistral, créez-en une autre, refaites l'étape 4.
