# Correctifs de sécurité automatiques (depuis la version 0.4.3)

*English below.*

## Ce que fait le pare-feu

Depuis la 0.4.3, le pare-feu installe seul les **correctifs de sécurité**. Il n'y a ni abonnement, ni compte, ni portail.

- **Toutes les 6 heures**, il télécharge deux petits fichiers publiés avec la dernière version :
  - `SECURITE`, deux lignes de texte qui donnent la dernière **version de sécurité** ;
  - `SECURITE.sig`, la signature Ed25519 de ce fichier.
- **Il vérifie la signature** avec la clé des versions installée sur la box (`/etc/ianpf/cle-versions.pem`, ou la clé de secours). Un fichier non signé, mal signé ou modifié est ignoré et une alerte est envoyée.
- **Si la version en service est plus ancienne** que la version de sécurité, il installe **cette version précise** de la même façon qu'une mise à jour faite à la main :
  - archive signée vérifiée (signature, inventaire des fichiers, sommes) ;
  - bascule A/B ;
  - contrôle de santé de chaque protection ;
  - **retour automatique** à la version précédente si un contrôle échoue.
- **Les versions de nouveautés** (sans correctif de sécurité) ne sont **jamais** installées d'office. Elles restent à installer à la main depuis la page **Mises à jour**.

Chaque installation, refus ou retour automatique laisse trois traces :
- un **évènement** dans le journal ;
- une **alerte** sur les canaux d'alerte réglés dans **Réglages** ;
- une **ligne au tableau de bord**.

## L'alerte « vérification impossible »

Le pare-feu prévient quand il **ne peut plus vérifier** les correctifs depuis plus de **3 jours** (réglable de 1 à 30 jours : `MAJ_SECURITE_ALERTE_J`). Il donne la cause :
- aucune source joignable (réseau) ;
- fichier introuvable ;
- signature invalide.

Il prévient de nouveau quand la vérification redevient possible. L'alerte est envoyée au plus une fois par jour.

## Régler, reporter, désactiver

Page **Mises à jour**, carte **« Correctifs de sécurité automatiques »** :

| Réglage | Effet |
|---|---|
| **Installer automatiquement** (par défaut) | Le correctif s'installe seul et vous êtes prévenu. |
| **Prévenir seulement** | Le pare-feu vérifie et vous prévient. Vous installez depuis la page Mises à jour. |
| **Désactivé** | Plus aucune vérification : la box ne contacte plus aucune source pour cela. |

- **Reporter l'installation** de 24 heures, 3 jours ou 7 jours : le correctif attend, puis s'installe à la fin du report. Un report se lève avec **« Annuler le report »**.
- Changer le réglage ou reporter demande le **code à 6 chiffres** de l'administrateur, comme tout réglage sensible. Annuler un report ne le demande pas : on revient à la protection par défaut.
- En ligne de commande : `MAJ_SECURITE=auto|avertir|non` dans `/etc/ianpf/ianpf.conf`, ou `sudo python3 -I /opt/ianpf/agent/ianpf_maj_securite.py reporter 24|72|168|0`. `etat` affiche le dernier contrôle.

## Ce qui sort de la box

Aucune donnée n'est envoyée. Le pare-feu **télécharge** deux fichiers, par HTTPS seulement, dans cet ordre :
1. votre miroir (`MAJ_URL`), s'il est réglé ;
2. les miroirs listés dans `MAJ_MIROIRS` ;
3. sauf si `MAJ_SOURCES_PUBLIQUES=non` : GitHub (`github.com/ElectroniSafe/ia-n-pare-feu/releases`), puis Codeberg.

Comme pour tout téléchargement, **le site qui sert les fichiers voit l'adresse IP publique de la box** et l'heure de la demande. Ne rien voir sortir vers GitHub est possible de deux façons :
- héberger un miroir et régler `MAJ_SOURCES_PUBLIQUES=non` ;
- désactiver le canal.

## Passer de 0.4.0, 0.4.1 ou 0.4.2 à 0.4.3 (une seule fois, à la main)

Les versions 0.4.0 à 0.4.2 n'ont pas ce canal : la mise à jour vers 0.4.3 se fait **une fois** à la main. Le canal est actif ensuite, sans autre geste.

**Par l'interface :**
1. Téléchargez `ianpf-0.4.3.tar.gz` et `ianpf-0.4.3.tar.gz.sig` depuis https://github.com/ElectroniSafe/ia-n-pare-feu/releases/tag/v0.4.3.
2. Dans le pare-feu, page **Mises à jour** > **Envoyer un fichier de mise à jour** : choisissez l'archive et sa signature, puis **Envoyer**.
3. Cliquez **Installer la version 0.4.3** et saisissez votre code à 6 chiffres. Le pare-feu vérifie la signature, bascule, contrôle chaque protection et revient seul en arrière si un contrôle échoue.

**Par SSH sur la box :**
```
sudo /opt/ianpf/bin/ianpf-maj telecharger 0.4.3
sudo /opt/ianpf/bin/ianpf-maj installer /var/lib/ianpf/maj/depot/ianpf-0.4.3.tar.gz /var/lib/ianpf/maj/depot/ianpf-0.4.3.tar.gz.sig
```

Après la bascule, la page **Mises à jour** montre la carte **« Correctifs de sécurité automatiques »**. La première vérification a lieu dans l'heure qui suit.

**Sur une petite box (2 processeurs), faites ce passage quand la box est au repos.** Évitez la première heure après
l'installation, pendant le premier chargement des listes.

- **Pourquoi.** La version en place (0.4.0 à 0.4.2) contrôle la nouvelle version pendant 90 s. Sur une box chargée,
  Suricata peut mettre plus longtemps à recharger ses règles. La box revient alors seule à l'ancienne version et reste
  protégée.
- **Si cela arrive.** Recommencez 30 min plus tard.
- **Mesuré en machine virtuelle à 2 processeurs :**
  - 4 retours arrière sur 8 essais (dont 2 avec 3 Go de mémoire, sous le minimum), tous quand la box était chargée ;
  - succès en 94 à 116 s, les 4 fois où la box était au repos.

À partir de 0.4.3, le contrôle attend un service qui démarre encore, jusqu'à 5 minutes. Pour Suricata, cela dure
jusqu'à ce qu'il lise vraiment le trafic, règles chargées. Un service en panne ou qui plante provoque toujours un retour
immédiat.

## Règlement européen sur la cyberrésilience (CRA)

Le règlement (UE) 2024/2847 (CRA) demande notamment aux fabricants de produits comportant des éléments numériques de corriger les vulnérabilités par des mises à jour de sécurité. Lorsque c'est techniquement possible, ces mises à jour doivent être automatiques par défaut, avec un moyen simple de les refuser ou de les reporter (annexe I, partie I, point 2 c).

Ses principales obligations s'appliquent à partir du **11 décembre 2027**. Pour un logiciel libre, son application dépend notamment du contexte commercial dans lequel il est mis à disposition.

Ce canal reprend ce principe : actif par défaut, désactivable, reportable. **Nous ne revendiquons aucune conformité au CRA.**

## Preuves

- `banc/essai-maj-securite.py`, essai hors ligne joué à chaque construction et à chaque batterie (faux miroir HTTPS local, clés jetables). Il contrôle :
  - l'installation lancée ;
  - le refus d'une autre clé, d'un fichier modifié ou d'un fichier mal formé ;
  - l'absence d'action pour une version plus ancienne ;
  - les modes « prévenir » et « désactivé » (aucune requête) ;
  - le report et son annulation ;
  - l'alerte « vérification impossible » puis « rétablie » ;
  - une seule tentative par jour après un retour automatique.
- `docs/PREUVES-MISES-A-JOUR-SECURITE.md` : essais de bout en bout sur une machine neuve, sans geste manuel pendant les essais.

---

# Automatic security fixes (since version 0.4.3)

## What the firewall does

Since 0.4.3, the firewall installs **security fixes** by itself. There is no subscription, no account and no portal.

- **Every 6 hours**, it downloads two small files published with the latest version:
  - `SECURITE`, two lines of text that give the latest **security version**;
  - `SECURITE.sig`, the Ed25519 signature of that file.
- **It checks the signature** with the release key installed on the box (`/etc/ianpf/cle-versions.pem`, or the backup key). An unsigned, wrongly signed or altered file is ignored and an alert is sent.
- **If the running version is older** than the security version, it installs **that exact version** the same way as a manual update:
  - signed archive verified (signature, file inventory, checksums);
  - A/B switch;
  - health check of every protection;
  - **automatic rollback** to the previous version if a check fails.
- **Feature releases** (no security fix) are **never** installed automatically. You still install them by hand from the **Updates** page.

Every installation, rejection or rollback leaves three traces:
- an **event** in the log;
- an **alert** on the alert channels set under **Settings**;
- a **line on the dashboard**.

## The "check impossible" alert

The firewall warns you when it **can no longer check** for fixes for more than **3 days** (adjustable from 1 to 30 days: `MAJ_SECURITE_ALERTE_J`). It gives the cause:
- no source reachable (network);
- file not found;
- invalid signature.

It warns you again when checking works once more. The alert is sent at most once a day.

## Setting, postponing, turning off

**Updates** page, **"Automatic security fixes"** card:

| Setting | Effect |
|---|---|
| **Install automatically** (default) | The fix installs by itself and you are notified. |
| **Notify only** | The firewall checks and notifies you. You install from the Updates page. |
| **Off** | No more checks: the box no longer contacts any source for this. |

- **Postpone installation** by 24 hours, 3 days or 7 days: the fix waits, then installs when the postponement ends. **"Cancel postponement"** lifts it.
- Changing the setting or postponing asks for the administrator's **6-digit code**, like any sensitive setting. Cancelling a postponement does not: it returns to the default protection.
- Command line: `MAJ_SECURITE=auto|avertir|non` in `/etc/ianpf/ianpf.conf`, or `sudo python3 -I /opt/ianpf/agent/ianpf_maj_securite.py reporter 24|72|168|0`. `etat` shows the last check.

## What leaves the box

No data is sent. The firewall **downloads** two files, over HTTPS only, in this order:
1. your mirror (`MAJ_URL`), if set;
2. the mirrors listed in `MAJ_MIROIRS`;
3. unless `MAJ_SOURCES_PUBLIQUES=non`: GitHub (`github.com/ElectroniSafe/ia-n-pare-feu/releases`), then Codeberg.

As with any download, **the site serving the files sees the box's public IP address** and the time of the request. You can keep anything from going to GitHub in two ways:
- host a mirror and set `MAJ_SOURCES_PUBLIQUES=non`;
- turn the channel off.

## Moving from 0.4.0, 0.4.1 or 0.4.2 to 0.4.3 (once, by hand)

Versions 0.4.0 to 0.4.2 do not have this channel, so the update to 0.4.3 is done **once** by hand. After that the channel runs with no further action.

**From the interface:**
1. Download `ianpf-0.4.3.tar.gz` and `ianpf-0.4.3.tar.gz.sig` from https://github.com/ElectroniSafe/ia-n-pare-feu/releases/tag/v0.4.3.
2. In the firewall, **Updates** page > **Send an update file**: choose the archive and its signature, then **Send**.
3. Click **Install version 0.4.3** and enter your 6-digit code. The firewall checks the signature, switches, checks every protection and rolls back by itself if a check fails.

**Over SSH on the box:**
```
sudo /opt/ianpf/bin/ianpf-maj telecharger 0.4.3
sudo /opt/ianpf/bin/ianpf-maj installer /var/lib/ianpf/maj/depot/ianpf-0.4.3.tar.gz /var/lib/ianpf/maj/depot/ianpf-0.4.3.tar.gz.sig
```

After the switch, the **Updates** page shows the **"Automatic security fixes"** card. The first check happens within the hour.

**On a small box (2 CPUs), do this upgrade when the box is idle.** Avoid the first hour after installation, while the
lists load for the first time.

- **Why.** The running version (0.4.0 to 0.4.2) checks the new one for 90 s. On a busy box, Suricata may take longer to
  reload its rules. The box then rolls back by itself to the old version and stays protected.
- **If that happens.** Try again 30 minutes later.
- **Measured on a 2-CPU virtual machine:**
  - 4 rollbacks out of 8 attempts (2 of them with 3 GB of memory, below the minimum), all while the box was busy;
  - success in 94 to 116 s, all 4 times the box was idle.

From 0.4.3 on, the check waits for a service that is still starting, for up to 5 minutes. For Suricata, this lasts
until it actually reads the traffic, with its rules loaded. A failed or crashing service still triggers an immediate
rollback.

## EU Cyber Resilience Act (CRA)

Regulation (EU) 2024/2847 (CRA) requires, among other things, manufacturers of products with digital elements to fix vulnerabilities through security updates. Where technically feasible, those updates must be automatic by default, with an easy way to opt out or postpone them (Annex I, Part I, point 2(c)).

Its main obligations apply from **11 December 2027**. For free and open-source software, whether it applies depends in particular on the commercial context in which the software is made available.

This channel follows that principle: on by default, can be turned off, can be postponed. **We do not claim CRA compliance.**

## Proofs

- `banc/essai-maj-securite.py`, an offline test run at every build and every bench battery (local HTTPS mirror, throwaway keys). It checks:
  - the installation is started;
  - another key, an altered file or a malformed file are rejected;
  - nothing happens for an older version;
  - the "notify only" and "off" modes (no request);
  - postponing and cancelling;
  - the "check impossible" alert, then "restored";
  - a single attempt per day after a rollback.
- `docs/PREUVES-MISES-A-JOUR-SECURITE.md`: end-to-end tests on a fresh machine, with no manual action during the tests.
