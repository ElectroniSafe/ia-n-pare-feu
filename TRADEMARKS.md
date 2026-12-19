# Noms, logos et service officiel d'IA-N Pare-feu

Le **code** d'IA-N Pare-feu est libre : licence **GPL-3.0-or-later** (fichier `LICENCE`). Vous pouvez l'étudier,
le modifier, le redistribuer et en faire un dérivé (« fork »), dans les conditions de cette licence.

Ce qui **n'est pas** couvert par la licence du code :

- le nom **« IA-N »**, le nom **« IA-N Pare-feu »** et le nom **« ElectroniSafe »** ;
- les **logos** et éléments graphiques d'identité (dont `ui/statique/logo.svg`) ;
- le **service officiel** : portail ElectroniSafe, sauvegarde chiffrée, alertes, mises à jour signées par la clé
  d'ElectroniSafe, serveur d'assistance (« bastion »), assistance à distance gratuite ou payante, agent IA d'assistance.

## Ce qu'un dérivé modifié doit faire

1. **Changer de nom et de logo.** Un logiciel modifié ne peut pas s'appeler « IA-N », « IA-N Pare-feu » ni utiliser
   les logos, et ne peut pas se présenter comme la version officielle ou comme approuvé par ElectroniSafe.
2. **Ne pas utiliser le service officiel.** Le portail et le serveur d'assistance sont réservés aux versions
   **officielles, signées et non modifiées**. Un dérivé doit retirer ou remplacer l'adresse du portail
   (`PORTAIL_URL`), celle du serveur d'assistance (`ASSISTANCE_URL`) et le certificat public
   `/etc/ianpf/assistance/ac-serveur.crt`, et mettre en place ses propres services s'il en veut.
3. **Dire la vérité sur l'origine.** Mentionner « dérivé d'IA-N Pare-feu (ElectroniSafe), modifié par … » est
   permis et souhaité : c'est une information, pas une usurpation.

Usage permis sans demande : citer le nom pour décrire le logiciel d'origine, sa compatibilité ou un article à son
sujet, sans laisser croire à un partenariat.

## Comment le service officiel reconnaît une version officielle

- Chaque version officielle est **signée** (Ed25519) et livrée avec sa **SBOM** et son manifeste **`SHA256SUMS`**
  (`outils/construire-version.sh`), vérifiés à l'installation par `bin/ianpf-maj`.
- Au branchement d'une assistance, le pare-feu calcule les empreintes des fichiers installés et les compare au
  manifeste ; le serveur d'assistance compare l'empreinte du manifeste à celles des versions publiées. Une version
  modifiée est marquée **« modifiée »** : l'assistance ne propose alors que le **retour à la version officielle**, et
  c'est affiché **avant** tout paiement.

**Honnêteté :** cette vérification est un constat, pas une preuve absolue. Une personne qui contrôle entièrement sa
machine peut faire mentir le logiciel qui s'y exécute. ElectroniSafe s'appuie donc sur la **signature** des versions,
les **empreintes**, ses **conditions générales** (« assistance réservée aux versions officielles non modifiées ») et
les **journaux chaînés** de chaque session, sans prétendre à une détection infaillible.

Questions sur l'usage des noms et logos : par le formulaire de contact du site d'ElectroniSafe.
