# Assistance à distance ElectroniSafe (service payant facultatif) — phase 1

Rédigé le 07/12/2026. **Rien n'est déployé** : aucun serveur, aucun compte, aucune clé d'ElectroniSafe n'existe.
La mise en production (VPS dédié) est une décision de l'éditeur (§ 9). L'assistance **payante par ticket avec agent IA**
(phase 2) est décrite dans `docs/ASSISTANCE-PAYANTE.md` ; elle réutilise tout ce qui suit.

## 1. Ce que voit le client

Page **Assistance** (mode avancé) du pare-feu :

1. il choisit le **niveau** (1 Diagnostic par défaut, 2 Dépannage), la **durée** (1 h, 4 h, 24 h) et son **accord**
   (« me demander avant chaque envoi et chaque action importante », par défaut, ou « automatique pendant cette
   assistance ») ;
2. il voit le **paquet exact** qui partira en premier, son empreinte SHA-256 et le résultat du **contrôle automatique**
   (aucune adresse, aucun nom, aucun secret) ; il coche « J'ai lu » ;
3. il clique **« Autoriser l'assistance ElectroniSafe »** : son **code à 6 chiffres** est exigé (action SENSIBLE) ;
4. pendant la session : liste des demandes d'ElectroniSafe et de leurs résultats, demandes **en attente de son accord**
   (Accepter = code ; Refuser = sans code), bouton **« Arrêter l'assistance maintenant »** (sans code, immédiat) ;
5. à la fin : **rapport de session** (partie locale + partie d'ElectroniSafe), journal chaîné vérifié, tout ce qui est parti.

**Aucune porte dérobée (vérifié et prouvé, essai A1) :** le pare-feu ne contient aucun compte, aucune clé, aucun
certificat d'ElectroniSafe qui donne un accès sans action du client. Le seul fichier posé à l'avance est le certificat
**public** de l'autorité du serveur d'assistance (`/etc/ianpf/assistance/ac-serveur.crt`), qui sert à **reconnaître**
le serveur, jamais à entrer. La clé privée du pare-feu est **créée à chaque autorisation** et **détruite** à la fin.
Sans autorisation : aucun service ne tourne (l'unité ne démarre pas sans `session.json`, le démon s'arrête seul), et
aucun port n'est ouvert. Pas de SSH d'ElectroniSafe, pas de console.

## 2. Architecture

```
 Navigateur du client ──HTTPS──▶ ianpf-ui (sans droits) ──socket action.sock──▶ ianpf-action (root, liste fermée)
                                                                                 │  agent/ianpf_assistance.py
                                                                                 │  (session, clé, paquet, journal)
                                                                                 ▼
                                     relais.sock (root:ianpf-assistance 0660, OPS_RELAIS seulement)
                                                                                 ▲
 ianpf-assistance (utilisateur SANS droits, IPAddressDeny=any + IPAddressAllow=<bastion>) ──── TLS 1.3 + certificat client ──▶
                                   SORTANT seulement                                   bastion d'assistance (VPS dédié)
                                                                                        ├─ écoute clients 443 (mTLS)
                                                                    techniciens ES ──▶  └─ écoute techniciens (VPN admin, 2FA)
```

- **Inscription** (unité passagère root, espace réseau du pare-feu) : le portail signe un **ticket** Ed25519
  (`/api/v1/assistance/ticket` : site, session, empreinte de la demande de certificat, niveau, fin) qui prouve le
  **service payant** ; le bastion vérifie la signature avec la seule **clé publique** du portail et émet un
  **certificat client court** (fin = fin de l'autorisation, usage « clientAuth »). Le ticket passe par le connecteur
  portail : il apparaît dans « Ce qui est envoyé ».
- **Démon** `ianpf_assistance.py demon` (utilisateur `ianpf-assistance`) : envoie les résultats en attente, puis
  **interroge** le bastion (`GET /v1/demandes`, attente longue de 25 s). Chaque demande reçue est passée à root par le
  relais ; root la **revalide** (liste fermée `CATALOGUE`, niveau, schéma strict, anti-rejeu) et l'exécute, la met en
  attente d'accord, ou la refuse. Le démon ne voit ni la clé des pseudonymes ni le portail ; son unité ne peut joindre
  **que** l'adresse du bastion (fichier passager `/run/systemd/system/ianpf-assistance.service.d/50-bastion.conf`).
- **Refus par défaut (accord du client)** : une action importante ne part QUE sur la décision EXACTE « accepter »
  (`decision_client(id, "accepter", origine)`, origine ∈ interface | console | banc). Toute autre valeur — « refuser »,
  « oui », `True`, `1`, vide, `None`, casse ou espaces différents — vaut **refus**. L'accord est écrit au journal
  chaîné (`accord_client`, synchronisé sur disque) **avant** l'exécution ; la décision (`decision_client` :
  accepte, valeur reçue, origine) après. Une demande déjà décidée ne peut plus l'être (la première décision gagne).
  Côté session, seule la valeur exacte `accord = "auto"` (choisie par le client) dispense du clic : une valeur
  absente, vide ou abîmée remet l'attente d'accord. Même principe ailleurs : `ianpf_ia.decider` (propositions de
  l'IA) n'accepte que le booléen `True` ; l'interface `/ia/decision` n'envoie `True` que pour « accepter » exact ;
  le défi courriel refuse tout choix hors (liberer, accepter, refuser) dès l'interface.
- **Fin** : expiration (contrôlée chaque minute par ianpf-action, par le démon, par le bastion et par la date du
  certificat), révocation par le client, ou fin décidée par ElectroniSafe. Le pare-feu refuse aussitôt toute demande,
  arrête le démon, prévient le bastion (`POST /v1/fin` : le certificat est révoqué et le bastion rend **sa** partie du
  rapport), écrit le rapport, puis **détruit** clé, certificat et clé des pseudonymes.

## 3. Transport : HTTPS mTLS en interrogation longue (et pas WireGuard) — justification

| Critère | mTLS HTTPS (choisi) | WireGuard dédié |
|---|---|---|
| Ce que le canal permet | des **messages applicatifs** validés (demandes de la liste fermée) | un **tunnel IP** : il faut ensuite empêcher, par règles, tout accès au réseau du client |
| Accès au réseau interne | **impossible par construction** (aucune route, aucune interface) | possible si une règle manque (AllowedIPs, nftables) |
| Cloisonnement entre clients sur notre serveur | file par **certificat** (aucune route entre clients) | routage à interdire entre pairs |
| Traversée des pare-feu des clients | sortant 443, passe partout | UDP sortant souvent bloqué |
| Ports ouverts chez le client | aucun | aucun (mais une interface réseau en plus) |
| Révocation, durée | certificat court + révocation applicative | clés à retirer des deux côtés |
| Dépendances | Python + OpenSSL déjà présents | module noyau, configuration réseau |

Le besoin est « des demandes, jamais une connexion au réseau » : un canal de **messages** est plus simple et plus sûr
qu'un **tunnel** qu'il faudrait ensuite fermer.

## 4. Niveaux et liste fermée (`CATALOGUE`, identique sur le bastion : double contrôle)

| Action | Niveau | Accord du client (mode « à chaque fois ») | Effet |
|---|---|---|---|
| `diagnostic` | 1 | oui | paquet anonymisé (§ 5) |
| `autotests` | 2 | non | `ianpf-maj sante`, tables nftables présentes |
| `redemarrer_service` `{service}` | 2 | non | `systemctl restart` d'UN service de `SERVICES_REDEMARRABLES` (13 services ; jamais ianpf-action, ianpf-assistance, VPN, DHCP) |
| `retour_version` | 2 | oui | `ianpf-maj retour` (version officielle précédente, unité passagère) |
| `reappliquer_configuration` | 2 | oui | dernière sauvegarde portail de CE pare-feu (option « sauvegarde » de l'abonnement : sans elle, aucune sauvegarde portail n'existe), déchiffrée avec la clé locale ; mêmes contrôles que « Restaurer » (anti-rejeu, archive validée en entier) ; jamais le compte administrateur, les accès VPN, les clés ni le certificat |

Tout le reste est **refusé et journalisé** (« hors liste », événement « important » au tableau de bord) : aucune
commande libre, aucun fichier lu ou écrit à la demande, aucun accès aux machines, aux sauvegardes intouchables, aux
comptes, aux protections. Une demande déjà vue est ignorée (anti-rejeu).

**Niveau 3 « Console » — NON implémenté (futur, décision de l'éditeur).** Conditions minimales si un jour : double accord
(le client par son code à 6 chiffres **et** un administrateur d'ElectroniSafe en 2FA) ; durée courte (30 min au plus,
non prolongeable sans nouvel accord) ; session **enregistrée** intégralement (flux du terminal) et chaînée dans les
deux journaux ; shell restreint dans un conteneur sans accès aux sauvegardes ni aux secrets ; bouton d'arrêt immédiat ;
rapport complet au client. Tant que ce n'est pas construit et prouvé, il n'existe pas.

## 5. Paquet de diagnostic (RGPD : minimisation)

Contenu : version et dernière opération de mise à jour ; noyau, distribution, charge, mémoire et disque en % ;
réglages à vocabulaire fermé (oui/non, mode) ; état de 15 services ; auto-tests ; **nombre** d'événements par type et
gravité sur 24 h ; **journaux filtrés** (12 unités, 30 lignes au plus, priorité « notice » et au-dessus).
Filtre (`filtrer_ligne`) : clés privées retirées ; `mot_de_passe=…`, jetons, licences, cookies → `***` ; courriels,
URL, textes entre guillemets, adresses matérielles, chemins (Unix, Windows, partages), noms pointés (domaines,
fichiers) retirés ; **adresses IP pseudonymisées par HMAC-SHA256** (`ipi-…` internes, `ipe-…` externes) avec une
clé **propre à la session**, gardée sur le pare-feu et détruite à la fin ; noms connus du pare-feu (nom d'hôte,
noms donnés, inventaire, postes) retirés ; jetons longs retirés. Puis **contrôle automatique** (`controle`) de chaque
ligne et du paquet entier : une IP, une adresse matérielle, un courriel, une URL, un chemin, un nom de fichier, une
clé, la licence, le jeton du portail ou un nom connu = ligne retirée ; si le paquet entier échoue, **rien ne part**.

## 6. Traçabilité

- **Journal chaîné** des deux côtés : chaque entrée contient le SHA-256 de la précédente ; une modification, une
  insertion ou une suppression casse la chaîne à cet endroit (`verifier-journal`). La **tête** du journal du
  pare-feu part avec chaque résultat et est notée dans le journal du bastion (**ancrage croisé**) : réécrire tout un
  journal d'un côté se voit en comparant avec l'autre. Honnêteté : une chaîne seule ne protège pas contre la
  réécriture complète par un administrateur root d'un côté ; l'ancrage croisé, oui (il faudrait les deux).
- **Transparence** : `envoyes.jsonl` (50 derniers messages, tels qu'ils sont partis), page Assistance.
- **Rapport de session** : demandes, décisions du client, résultats, partie du bastion (demandes, technicien,
  nombre de résultats reçus, tête de son journal), vérification du journal ; 20 derniers rapports gardés.

## 7. Protection de l'infrastructure d'ElectroniSafe (bastion)

Référence : `assistance/bastion/` (README). Principes :
- serveur **dédié et isolé**, distinct du portail et des serveurs de licence ; **aucun secret du portail** (seulement sa
  clé publique de signature des tickets) ; aucune route vers les clients ;
- **cloisonnement par client** : la session vient du **certificat**, jamais d'un paramètre ; un client ne voit que sa
  file, ne peut répondre qu'à ses demandes ; aucune route d'administration sur l'écoute clients (404) ;
- tout ce qui vient d'un client est **non fiable** : taille annoncée refusée avant lecture (413), corps découpé refusé
  (411), JSON imbriqué borné, schéma strict, quota par session (20 Mo), connexions par adresse et fils bornés,
  poignée de main TLS hors de la boucle d'acceptation, lecture lente coupée ;
- **aucune interprétation HTML côté technicien** : outil en ligne de commande (`technicien.py`) qui neutralise les
  caractères de contrôle ; l'API répond en JSON avec `< > &` échappés, `nosniff`, CSP `sandbox`, pièce jointe ;
- **techniciens en 2FA** (mot de passe scrypt + TOTP, code jamais réutilisable, verrouillage après 5 échecs), jetons
  8 h au plus / 30 min d'inactivité, chaque lecture de résultats journalisée ;
- **conservation** : données reçues des clients purgées **30 jours** après la fin de session ; journal du bastion
  (identifiants techniques, sans contenu client) gardé 12 mois.

## 8. RGPD

**Rôle :** pendant l'assistance, ElectroniSafe agit comme **sous-traitant** (art. 28) du client, responsable du
traitement de ses journaux. Base légale côté client : intérêt légitime (sécurité de son réseau) ou contrat.

**Texte prêt pour les CGU du service (article « Assistance à distance ») :**

> **Assistance à distance.** L'assistance à distance n'est possible qu'à votre initiative, depuis la page « Assistance »
> de votre pare-feu, pour la durée que vous choisissez (1 h, 4 h ou 24 h) ; elle s'arrête seule à l'échéance et vous
> pouvez l'arrêter à tout moment. ElectroniSafe n'a aucun accès permanent et aucun moyen de se connecter sans votre
> autorisation. Pendant l'assistance, ElectroniSafe ne peut que : recevoir un diagnostic anonymisé que vous voyez avant
> l'envoi ; et, si vous avez choisi le niveau « Dépannage », demander une action d'une liste fermée (redémarrer un service
> du logiciel, relancer les auto-tests, revenir à la version officielle précédente, réappliquer la configuration de
> votre sauvegarde chiffrée par le portail, si votre abonnement la comprend), que vous pouvez accepter ou refuser. ElectroniSafe n'accède jamais à votre réseau interne, à vos
> machines, à vos sauvegardes, à vos comptes ni à vos protections. Chaque action est journalisée dans un journal
> infalsifiable des deux côtés et un rapport vous est remis à la fin. Pour cette prestation, ElectroniSafe agit en
> qualité de sous-traitant au sens de l'article 28 du RGPD : les données reçues (diagnostic sans donnée directement
> identifiante, adresses pseudonymisées) servent uniquement à l'assistance, sont hébergées dans l'Union européenne et
> supprimées 30 jours au plus après la fin de la session. L'assistance est réservée aux versions officielles non
> modifiées du logiciel.

**Fiche proposée pour le registre (art. 30) — à valider, le registre n'a PAS été modifié :**

| Rubrique | Contenu |
|---|---|
| Traitement | Assistance à distance des pare-feu IA-N (service payant) |
| Rôle | Sous-traitant (le client est responsable de traitement) |
| Finalité | Diagnostiquer et dépanner le logiciel à la demande du client |
| Personnes concernées | Utilisateurs du réseau du client (indirectement : adresses pseudonymisées) ; techniciens ES |
| Données | Versions, états de services, compteurs, journaux filtrés (sans IP en clair, sans nom de machine, sans fichier, sans secret) ; identifiant de site ; journal des actions ; identifiant de technicien |
| Destinataires | Techniciens d'ElectroniSafe habilités (2FA) |
| Transferts hors UE | Aucun pour le bastion (hébergé dans l'UE). **Assistance payante avec agent IA** (mise à jour 09/12/2026, audit IA-4) : le fournisseur du modèle, **Mistral AI (France, API dans l'UE)** depuis la décision du 09/12/2026, est un sous-traitant ultérieur annoncé à l'écran avant le ticket : aucun transfert hors UE ; l'agent IA ne démarre que si le client a accepté l'IA (sinon technicien humain seul) — voir `docs/ASSISTANCE-PAYANTE.md` § 5 et `docs/DPA-FOURNISSEUR-IA-ASSISTANCE.md` |
| Minimisation du texte libre | Description du problème et réponses du client minimisées sur le pare-feu avant l'envoi (`minimiser_texte` : IP pseudonymisées, noms d'hôte, courriels, noms de personnes, chemins, secrets retirés) |
| Durées | Données reçues : 30 jours après la fin de session ; journal technique : 12 mois ; côté client : rapports (20 derniers) |
| Sécurité | Accès à l'initiative du client, certificats courts, mTLS, liste fermée, journaux chaînés, cloisonnement par client, serveur dédié |

## 9. Mise en production — décisions de l'éditeur (rien n'est fait)

1. **VPS dédié** dans l'UE (distinct du portail et des serveurs de licence), système à jour, seul port 443 public ;
   l'écoute techniciens n'est joignable que par le VPN d'administration d'ElectroniSafe.
2. `bastion.py init` sur ce VPS ; **sortir `ac-serveur.key` du VPS** après l'émission du certificat serveur (coffre
   hors ligne) ; garder `ac-clients.key` sur le VPS (émission des certificats courts) avec sauvegarde chiffrée.
3. Livrer `ac-serveur.crt` dans la version : `etc/assistance-ac-serveur.crt` (copié par `install.sh`), et
   `ASSISTANCE_URL=https://<nom du VPS>` dans `etc/ianpf.conf` ; renouveler le certificat serveur chaque année.
4. Portail : route `/api/v1/assistance/ticket` (ticket Ed25519 seulement si le site a souscrit), clé de signature
   **dédiée** aux tickets ; sa clé publique sur le bastion (`portail-pub.pem`).
5. Comptes techniciens (2FA), service systemd durci, sauvegardes, supervision, protection anti-DDoS (cf.
   `docs/PLAN-ANTI-DDOS.md`), politique de rétention appliquée par la purge horaire.
6. Faire relire et intégrer l'article des CGU et la fiche du registre ; mettre à jour l'AIPD.

## 10. Fichiers

| Fichier | Rôle |
|---|---|
| `agent/ianpf_assistance.py` | côté pare-feu : session, clé, inscription, démon, relais, liste fermée, paquet, journal, rapport |
| `agent/ianpf_action.py` | action `assistance` (SENSIBLE : autoriser, accorder), relais lancé au démarrage, échéance chaque minute |
| `ui/modules/assistance.py`, `ui/gabarits/assistance.html`, `ui/langues/assistance/*.json` | page Assistance, 24 langues |
| `install.sh` | utilisateur `ianpf-assistance`, dossiers, unité `ianpf-assistance.service` (jamais activée au démarrage) |
| `assistance/bastion/` | serveur de référence, outil des techniciens, agent IA (phase 2) |
| `banc/preuve-assistance.sh`, `banc/faux-client-assistance.py` | preuves du banc ; faux client malveillant |
| `banc/faux-portail.py` | + route du ticket signé (banc) |
| `banc/essai-elevation.py` | liste fermée : 48 actions ; « assistance » autoriser / accorder exigent le code |

`bin/ianpf-pare-feu` : **aucune modification** — la connexion est sortante, les réponses passent par la règle
`ct state established,related accept` existante ; aucune ouverture entrante. `outils/construire-version.sh` : aucune
modification nécessaire (`agent/` et `ui/` sont déjà livrés ; `assistance/` — code du serveur d'ElectroniSafe — n'est
volontairement **pas** dans le paquet du pare-feu ; un certificat public `etc/*.crt` passe le contrôle des clés).
`bin/ianpf-desinstaller` : à compléter (retirer l'utilisateur `ianpf-assistance`, l'unité et `/var/lib/ianpf/assistance`).

## 11. Essais

- Local (Windows, sans banc), 42/42 puis 7/7 : filtre et contrôle, journaux chaînés et falsification, tickets
  (forgé, rejoué, 48 h), certificat court, file d'un autre client, interface technicien, 50 Mo, JSON profond, HTML et
  séquences de terminal piégés, certificat expiré, horloge du bastion +2 h, révocation, purge 30 jours, liste fermée
  côté pare-feu (hors liste, niveau, accord, paramètre piégé, rejeu), démon réel de bout en bout jusqu'au rapport.
- Local : `python3 banc/essai-refus-par-defaut.py` (43 essais : refus explicite, 16 valeurs inconnues ou vides,
  opérations et identifiants inconnus, origine inconnue, doubles décisions dans les deux ordres, accord de session
  abîmé, journal intègre, IA et défi courriel).
- Banc : `sudo banc/preuve-assistance.sh` (C6 refus réel tracé « accepte: false » ; C7 refus par défaut sur le
  pare-feu du banc ; C8 l'essai local).
- Incident du 08/12/2026 (C6 « refusé » journalisé comme accepté) : **pas** un défaut du pare-feu — 14 « clients
  simulés » root (`preuve-assistance-payante.sh`, lancés par une fonction en arrière-plan dont seul le sous-shell
  était tué) restaient en boucle et acceptaient toute demande en attente de n'importe quelle session, dans la seconde.
  Corrigé : client lancé directement (son PID est tué), lié à UNE session, s'arrête seul à sa fin ou si le script
  disparaît ; les deux preuves refusent de démarrer si un tel processus existe. Le code a quand même été durci
  (refus par défaut, accord tracé avant exécution, origine journalisée).
