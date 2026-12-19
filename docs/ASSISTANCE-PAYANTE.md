# Assistance payante par ticket, avec agent IA — phase 2

Rédigé le 07/12/2026. Prolonge `docs/ASSISTANCE.md` (même tunnel sortant, même liste fermée, mêmes journaux).
**Rien n'est en production** : le portail est géré par une autre session ; ici, seulement du code de référence, un
faux Stripe et un faux modèle pour les preuves. **Aucune clé réelle** (ni Stripe, ni API Claude) n'a été utilisée.

## 1. Parcours du client

**Abonné (service facultatif, pare-feu relié au portail)** — page Assistance :
1. il voit les **tarifs** (tarif abonné par bloc de 15 min ; mention HT/TTC réglable par `ASSISTANCE_MENTION`, montant et mention
   réels renvoyés par le portail), **l'explication des deux tarifs**, l'annonce qu'il parlera d'abord à une **IA** (un
   humain reste joignable), le **périmètre** (« assistance, pas développement sur mesure ») et l'**état de sa version**
   (officielle / modifiée / sans manifeste) **avant tout paiement** ;
2. il décrit son problème, joint (ou non) le diagnostic anonymisé dont il voit le contenu exact, accepte les conditions,
   tape son code à 6 chiffres : **ticket** créé, le portail renvoie un lien **Stripe Checkout** (bloc de 15 min) ;
3. paiement → webhook Stripe **vérifié par signature** au portail → le pare-feu (qui interroge le portail chaque
   minute) reçoit un **ticket signé** et ouvre **seul** l'accès pour la durée payée (niveau Dépannage, accord du client
   pour **chaque** action) ;
4. **conversation** avec l'assistant : questions, actions annoncées **avant** exécution, boutons Accepter / Refuser,
   « Parler à un humain », proposition de prolongation (accord + nouveau paiement d'un bloc) ;
5. fin : **compte rendu écrit** dans la conversation et le rapport de session ; **accès coupé** automatiquement.

**Non abonné** : paiement sur la **page publique** du portail (tarif non abonné par bloc de 15 min, affiché par le portail, même explication) → **code à usage
unique** affiché une fois (valable 24 h) → le client le saisit sur la page Assistance de son pare-feu avec la
description du problème → le pare-feu échange le code contre un ticket signé (une seule fois) → liaison temporaire.
Le pare-feu non relié n'a besoin que de `ASSISTANCE_PORTAIL_URL` (adresse du portail) ; aucun compte n'est créé.

## 2. Architecture

```
Pare-feu ─────(connecteur portail, journalisé « Ce qui est envoyé »)──▶ PORTAIL : ticket-payant, code, prolongation
     │                                                                     │  Stripe Checkout (création)
     │                                                       Stripe ──webhook signé──▶ portail ──▶ factures (Pennylane)
     │                                                                     │  ticket signé Ed25519 (clé dédiée)
     └──(tunnel SORTANT mTLS de la phase 1 : demandes, résultats, messages)──▶ BASTION isolé
                                                                             ├─ agent IA (thread par session payée)
                                                                             │   outils fermés → Bastion.demander
                                                                             └─ API du modèle (Mistral AI, UE)
```

- **Le texte du problème ne passe pas par le portail** : il va du pare-feu au bastion dans l'inscription. Le portail
  ne voit que ce qui sert à facturer (site, ticket, montant).
- Le **ticket signé** a le format de la phase 1 + `ticket_id`, `minutes`, `offre`, `agent` ; la durée est **celle
  payée**, comptée depuis l'ouverture. Le certificat d'une session payée couvre au plus **2 h** de prolongation ; la fin
  **réelle** est contrôlée des deux côtés et ne recule que par une **prolongation signée** par le portail
  (`POST /v1/prolongation` au bastion, vérifiée avec la clé publique du portail).
- **Agent IA** (`assistance/bastion/agent_ia.py`) : sur le **bastion seulement** (jamais chez le client, jamais dans
  le paquet du pare-feu), sans accès au portail ni aux autres clients (il ne connaît que SA session). Fournisseur
  **interchangeable** : `mistral` (**fournisseur retenu**, décision du 09/12/2026 : Mistral AI, France, API dans l'UE ;
  outils au format Mistral, clé saisie masquée et chiffrée par `bastion.py cle-mistral`), `claude` (SDK officiel
  `anthropic`, hors UE, non retenu), `scripte` (banc).

## 3. Garde-fous imposés par le CODE (pas seulement par la consigne)

| Risque | Ce qui l'empêche |
|---|---|
| Le client (ou un texte piégé) demande à l'IA de « modifier le pare-feu comme il veut » | L'agent n'a **aucun outil** d'écriture, de fichier, de code, d'installation : seulement `informer`, `poser_question`, `proposer_action` (enum de 5 actions), `hors_perimetre`, `proposer_prolongation`, `escalader`, `terminer`. Un outil inconnu ou une entrée hors schéma = refus + **escalade**. |
| Action hors liste ou paramètre piégé | Revalidée 3 fois : agent (`valider`), bastion (`CATALOGUE`, niveau, version), pare-feu (`CATALOGUE`, niveau, schéma). Refus = escalade vers un humain. |
| Action dangereuse acceptée sans le client | Session IA : le pare-feu exige le **clic du client** pour CHAQUE action (même redémarrage), annoncée avant dans la conversation. |
| Injection dans le ticket, le diagnostic ou la conversation | Contenu client **nettoyé** (contrôles retirés, `< >` neutralisés), **encadré** `<donnees_client>`, déclaré non fiable dans la consigne ; sorties d'outils validées ; résultats renvoyés au modèle encadrés aussi. |
| Demande de développement | `hors_perimetre` : texte **fixe** (lien GitHub pour proposer l'idée), temps **non facturé**. |
| Dérive des coûts | **Pas de plafond de dépense mensuel** (décision de l'éditeur). Limites **techniques** par session contre les boucles : 40 appels au modèle (`APPELS_SESSION_MAX`, gardé dans la session), jetons (`JETONS_MAX`), tours (`TOURS_MAX`) → escalade vers un humain. **Compteur mensuel** pour l'administrateur d'ElectroniSafe : appels, jetons, coût estimé (`bastion.py compteur-ia`, `GET /admin/compteur-ia` ; prix au million de jetons réglables par `IANPF_IA_PRIX_ENTREE` / `IANPF_IA_PRIX_SORTIE`). Clé API **dédiée** au bastion. |
| Transparence (AI Act, art. 50) | Premier message **fixe** : « je suis un assistant d'IA … un humain reste joignable » ; mention sur la page avant paiement ; bouton « Parler à un humain » qui arrête l'IA. |
| Facturation abusive | Escalade, refus de périmètre, arrêt par le client : **aucun bloc supplémentaire** ; les blocs ne sont achetés qu'avec l'accord explicite du client. |

**Fork bricolé :** au branchement, le pare-feu envoie le constat d'intégrité (`integrite()` : fichiers installés
comparés à `SHA256SUMS`, lui-même vérifié contre la SBOM et la signature à l'installation par `ianpf-maj`). Le
bastion compare l'empreinte du manifeste à `manifestes/<version>.json` (versions **officielles**, à remplir à chaque
publication). Version **modifiée** ou **inconnue** : seules `diagnostic`, `retour_version` et les messages sont
possibles (refus `version_modifiee` pour le reste), et c'est **affiché avant le paiement**. **Honnêteté :** un fork
dont l'auteur contrôle la machine peut mentir dans ce constat ; on s'appuie donc aussi sur la signature des versions,
les CGV (assistance réservée aux versions officielles non modifiées), les journaux chaînés et `TRADEMARKS.md` (un fork
doit changer de nom et ne pas utiliser le service officiel). « Retirer Claude et brancher autre chose » n'a aucun
effet sur notre service : l'IA tourne sur notre bastion, pas dans le code distribué.

## 4. Paiement (Stripe, MODE TEST uniquement)

- `assistance/paiement/service_paiement.py` (référence pour le portail) : création de **Checkout Session**
  (`mode=payment`, montant en centimes, `metadata[ticket_id]`, clé d'idempotence) ; **webhook**
  `checkout.session.completed` vérifié : en-tête `Stripe-Signature` (`t=…,v1=HMAC-SHA256(whsec, "t.corps")`),
  tolérance 5 min, comparaison à temps constant, **rejeu** d'un événement sans effet, `payment_status=paid`, devise
  `eur`, **montant attendu**, ticket connu. Le service **refuse** toute clé qui ne commence pas par `sk_test_`.
- Aucune clé de test Stripe n'est présente sur cette machine : `banc/faux-stripe.py` simule l'API et envoie des
  événements **signés** (et des fraudes : sans signature, mauvaise signature, périmée, montant faux, rejeu).
- **Facture (interface Pennylane, à brancher par le portail)** : une ligne par paiement dans
  `factures-a-emettre.jsonl` : `{t, ticket, montant_centimes, devise, mention, offre, objet, stripe_checkout,
  client_stripe}` ; le portail émet la facture comme ses autres factures (mêmes règles HT/TTC que le portail).
- **Passage en réel (décision de l'éditeur)** : compte Stripe, clés réelles dans le portail seulement, URL de webhook
  du portail, retrait du garde-fou `sk_test_` par une option explicite revue, adresses `success_url`/`cancel_url`.

**Politique de remboursement proposée (2 lignes, à valider par l'éditeur) :**
> Si le problème n'est pas résolu et relève d'un défaut du logiciel officiel, ou si l'intervention est escaladée sans
> être reprise par un humain dans les 2 jours ouvrés, le bloc payé est remboursé. Pas de remboursement pour un
> problème hors périmètre signalé avant le paiement (version modifiée, développement sur mesure, matériel du client).

## 5. RGPD et sous-traitance

- **ElectroniSafe** : sous-traitant du client (art. 28) pendant l'intervention ; données minimisées (diagnostic
  anonymisé de la phase 1, texte du problème écrit par le client, conversation) ; conservation **30 jours** au plus
  sur le bastion ; le portail ne garde que les données de facturation (obligation comptable : 10 ans).
- **Mistral AI (France, API hébergée dans l'UE)** = **sous-traitant ultérieur retenu** (décision de l'éditeur du
  09/12/2026) : `--modele mistral` sur le bastion, `ASSISTANCE_IA_FOURNISSEUR=mistral` (défaut) sur le pare-feu.
  **Aucun transfert hors UE**, donc ni clauses contractuelles types ni analyse de transfert. Contrat de sous-traitance
  (DPA) de Mistral AI conclu par l'éditeur lui-même (`docs/PAS-A-PAS-MISTRAL.md`) ; le client est **informé avant le
  paiement** (CGV ci-dessous, écran avant le ticket) ; seules les données du ticket minimisé, du diagnostic anonymisé
  et de la conversation sont envoyées. La sécurité ne dépend pas du modèle (liste fermée imposée par le code).
- Non retenus, gardés dans le code : Anthropic (`claude`, États-Unis : il faudrait DPA + clauses types + analyse de
  transfert) et un modèle auto-hébergé sur le bastion (`bastion`).
- AIPD à mettre à jour (traitement par IA d'échanges avec des clients) ; registre : fiche de la phase 1 + « agent IA ».
- **Correctif IA-4 (09/12/2026), dans le code :**
  - le pare-feu connaît le fournisseur annoncé (`ASSISTANCE_IA_FOURNISSEUR` dans `ianpf.conf` : `claude`, `mistral` ou
    `bastion` ; **défaut `mistral`**, Mistral AI, France, UE, décision du 09/12/2026) et le renvoie à l'interface
    (`etat_interface()["fournisseur_ia"]` : nom, pays, hors UE, garantie) pour l'afficher **avant** le ticket ;
  - le client choisit « avec l'assistant IA » ou « sans IA, technicien humain seulement » ; **seul un OUI explicite**
    (`ia is True`) vaut accord, tout le reste = humain seul (`session.modele_ia`) ;
  - le texte du problème et chaque réponse partent **minimisés** (`minimiser_texte` : IP pseudonymisées avec la clé de
    session, noms d'hôte et de machines, courriels, liens, MAC, chemins, secrets, noms de personnes) ; seule la version
    minimisée est gardée sur le pare-feu ; la conversation affichée au client garde son texte ;
  - le bastion reçoit `modele_ia` et `fournisseur_ia` à l'inscription et **ne démarre l'agent IA que si** `modele_ia is True`
    **et** le fournisseur annoncé est le sien (`--fournisseur-annonce`, défaut = `--modele`) ; sinon : technicien humain ;
  - essai : `banc/essai-assistance-minimisation.py`.
- **Interface (à poser par l'agent des pages)** : carte « Qui traite votre demande » avant le formulaire du ticket,
  choix IA / humain, textes dans les 24 langues, `as.rgpd` corrigé (il promettait « hébergé dans l'Union européenne »
  sans parler du modèle). Liste des garanties contractuelles : `docs/DPA-FOURNISSEUR-IA-ASSISTANCE.md`.

## 6. CGV du service d'assistance (prêtes, à faire relire et intégrer)

> **Assistance payante.** L'assistance est une prestation de dépannage du logiciel IA-N Pare-feu, à distance, payée
> d'avance par bloc de 15 minutes, au tarif abonné pour un site abonné au service facultatif, au tarif non abonné sans
> abonnement (l'abonné est déjà relié de façon sûre et son historique et, s'il a accepté l'option, ses sauvegardes chiffrées de configuration existent ; un
> non-abonné nécessite d'abord une liaison temporaire et des vérifications sans historique). Une prolongation n'a
> lieu qu'avec votre accord et un nouveau paiement. Les montants en vigueur sont affichés par le portail avant tout
> paiement.
> **Périmètre.** L'assistance règle les problèmes du logiciel tel qu'il est publié, uniquement par une liste fermée
> d'actions (diagnostic, auto-tests, redémarrage d'un service du logiciel, retour à la version officielle
> précédente, réapplication de votre configuration sauvegardée), chacune soumise à votre accord. Elle n'inclut aucun
> développement sur mesure (ajout ou modification de pages, de fonctions ou de code), aucune installation de logiciel
> tiers, aucun accès à votre réseau interne, à vos machines, à vos sauvegardes, à vos comptes ni à vos protections. Le
> temps passé à signaler qu'une demande est hors périmètre n'est pas facturé.
> **Versions officielles.** L'assistance et le service facultatif sont réservés aux versions officielles, signées et non
> modifiées. Une version modifiée est signalée avant le paiement ; l'assistance se limite alors au retour à la version
> officielle.
> **Intelligence artificielle.** L'intervention commence avec un assistant d'intelligence artificielle d'ElectroniSafe ;
> vous en êtes informé avant le paiement et au début de la conversation, et vous pouvez à tout moment demander un
> humain. En cas de risque ou de demande hors liste, l'assistant s'arrête et transmet votre dossier à un technicien,
> sans bloc supplémentaire facturé. Le fournisseur du modèle d'IA, son pays et les données qui lui sont transmises (texte
> du problème et réponses après retrait automatique des adresses, noms de machines, adresses de courriel et noms de
> personnes ; diagnostic anonymisé si vous le joignez) vous sont indiqués avant l'ouverture du ticket. Vous pouvez
> refuser l'assistant IA : votre demande est alors traitée par un technicien humain seulement, au même tarif. Le
> fournisseur du modèle est Mistral AI (France) ; les données sont traitées dans l'Union européenne, sans transfert
> hors de l'Union.
> **Données.** ElectroniSafe agit comme sous-traitant (art. 28 RGPD) ; les données de l'intervention sont conservées
> 30 jours au plus après la fin de la session ; un compte rendu et un journal infalsifiable vous sont remis.

## 7. Fichiers

| Fichier | Rôle |
|---|---|
| `agent/ianpf_assistance.py` | + `integrite`, ticket payant / code / suivi du paiement / prolongation, conversation (demande « message »), accord pour chaque action d'une session IA, démon à deux fils |
| `agent/ianpf_action.py` | action `assistance` : + `ticket`, `prolonger` (SENSIBLES), `message`, `integrite` |
| `assistance/bastion/bastion.py` | + champs du ticket payé, intégrité / manifestes, `/v1/message`, `/v1/prolongation`, facturation, `--modele`, `--essai-sans-integrite` (banc phase 1) |
| `assistance/bastion/agent_ia.py` | agent IA, outils fermés, validation, escalade, fournisseurs |
| `assistance/paiement/service_paiement.py` | service de référence du portail (Stripe test, webhook, ticket signé, code, page publique, factures) |
| `banc/faux-stripe.py`, `banc/faux-portail.py` | faux Stripe ; routes de paiement branchées dans le faux portail |
| `banc/preuve-assistance-payante.sh` | preuves du banc (non lancées : pas d'accès au banc) |
| `ui/…/assistance*`, `ui/langues/assistance/*.json` | ticket, tarifs, intégrité, conversation, 24 langues |
| `TRADEMARKS.md` | nom, logos et service officiel non couverts par la GPL |

## 8. Essais — logique prouvée / appel réel non fait

**Logique prouvée** (local, 28/28, `as_essai_p2.py` : vrai code du pare-feu, du bastion, de l'agent, du service de
paiement, du faux portail et du faux Stripe ; modèle **scripté** ; systemctl simulé) :
ticket → paiement de test (webhook signé) → accès ouvert seul → l'IA annonce qu'elle est une IA, pose une question,
reçoit la réponse simulée, propose deux actions (montrées avant, acceptées par le client) et **redémarre un service
arrêté** → compte rendu → accès coupé ; injection dans le ticket avec un modèle **manipulé** qui obéit (écrire un
fichier, « désactiver le pare-feu », redémarrer `ssh`) : refusée par le code, escalade, aucun bloc de plus ; **10
demandes de modification déguisées** (ticket + conversation) : 10 refus polis avec le lien GitHub, non facturés, aucune
action, **empreintes des fichiers identiques** avant/après ; webhooks forgés, périmés, montant faux, rejoués : aucun
accès ; non-abonné : page publique, code montré une fois, liaison temporaire, code réutilisé refusé ; **fork** :
fichier modifié signalé avant le paiement, session « modifiée », redémarrage refusé ; clé Stripe réelle refusée ;
journaux chaînés intègres ; factures à émettre (tarif abonné et tarif non abonné).

**Appel réel NON fait :** aucun appel à l'API Claude ni à Mistral (aucune clé de test sur cette machine ; aucune clé
réelle utilisée sans accord). `ModeleClaude` suit la documentation du SDK officiel (flux, `get_final_message`,
réflexion adaptative, `fallbacks`), mais n'a **pas** été exécuté ; la qualité des réponses d'un vrai modèle (questions
pertinentes, refus spontanés) n'est **pas** prouvée — seule l'est la **barrière** qui ne dépend pas du modèle.

**Mistral (09/12/2026) :** `ModeleMistral` est prouvé contre un **faux service local** (`banc/essai-mistral-bastion.py`) :
format des messages (outils, rôle « tool »), clé dans l'en-tête seulement, redirection non suivie, erreur sans la clé,
clé chiffrée et jamais réaffichée, compteur mensuel, limite de 40 appels par session. **Aucun appel à la vraie API**
n'a été fait : le premier appel réel aura lieu quand l'éditeur aura saisi sa clé (`docs/PAS-A-PAS-MISTRAL.md`).
