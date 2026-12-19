# Serveur d'assistance ElectroniSafe (« bastion ») — implémentation de référence

**Référence pour les preuves et la relecture. Rien n'est déployé.** La mise en production (VPS dédié, durcissement)
est décrite dans `docs/ASSISTANCE.md` § 9 et `docs/ASSISTANCE-PAYANTE.md` ; c'est une décision de l'éditeur.
Ce dossier n'est **pas** livré dans le paquet du pare-feu (`outils/construire-version.sh` ne le prend pas) : il est
publié avec les sources, pour que chacun puisse vérifier ce que fait notre serveur.

| Fichier | Rôle |
|---|---|
| `bastion.py` | serveur : écoute clients (TLS 1.3 + certificat client) et écoute techniciens (2FA), journal chaîné, purge 30 jours, outils locaux (`init`, `technicien-ajouter`, `verifier-journal`, `purger`, `emettre-test`) |
| `technicien.py` | outil des techniciens en ligne de commande (aucune donnée client interprétée : ni HTML, ni séquence de terminal) |
| `agent_ia.py` | agent IA des tickets payés (phase 2) : outils fermés, validation, escalade ; fournisseurs `claude`, `mistral`, `scripte` |

Dépendances : Python 3.11+, `cryptography` ; `anthropic` seulement avec `--modele claude`.

## Démarrage d'essai (local)

```bash
python3 bastion.py init --dossier ./d --nom 127.0.0.1 --portail-pub cle-publique-tickets.pem
IANPF_TECH_MDP_NOUVEAU='un mot de passe long' python3 bastion.py technicien-ajouter --dossier ./d --id t-01
python3 bastion.py serveur --dossier ./d --ecoute 127.0.0.1 --port 8443 --admin-ecoute 127.0.0.1 --admin-port 9443
python3 technicien.py --url https://127.0.0.1:9443 --ac ./d/ac-serveur.crt connexion --id t-01
python3 technicien.py --url https://127.0.0.1:9443 --ac ./d/ac-serveur.crt sessions
```

## Dossier de données

`ac-clients.key/.crt` (émet les certificats courts), `ac-serveur.key/.crt` (**à sortir du serveur** en production après
l'émission de `serveur.crt`), `serveur.key/.crt`, `portail-pub.pem` (clé **publique** des tickets : aucun secret du
portail), `techniciens.json` (scrypt + TOTP), `sessions/*.json` (purgées 30 jours après la fin), `journal.jsonl`
(chaîné, 12 mois), `manifestes/<version>.json` (`{"manifeste_sha256": …}` des versions **officielles**, à ajouter à
chaque publication), `escalades.jsonl` (phase 2).

## Ce que le serveur garantit (et ce qu'il ne fait pas)

- un client ne voit que la file de **son** certificat ; aucune route entre clients ; aucune route d'administration sur
  l'écoute clients ; chaîne de requête ignorée ;
- entrées bornées et validées (taille annoncée refusée avant lecture, schéma strict, JSON profond refusé, quota par
  session, connexions par adresse bornées) ;
- le serveur ne peut envoyer que des **demandes** de la liste fermée ; le pare-feu les revalide de toute façon ;
- options d'**essai seulement** : `--horloge-fichier` (horloge simulée), `--essai-sans-integrite` (banc de la phase 1),
  `emettre-test` (certificat de test, éventuellement expiré).
- Il ne remplace pas : pare-feu du VPS, anti-DDoS, sauvegardes, supervision, VPN d'administration.
