# IA-N Pare-feu — Notice d'installation et d'utilisation

**Version du logiciel : 0.4.3.** Notice pour le gérant d'une petite entreprise ou l'installateur qui pose sa première box. Aucune connaissance en réseau n'est demandée : suivez les étapes dans l'ordre.

> **À savoir avant de commencer.** IA-N Pare-feu est un logiciel libre et gratuit (licence GPL-3.0). C'est un **prototype prouvé sur un banc d'essai** : il n'est pas encore en service chez un client. La box **limite les dégâts** d'une attaque. Elle ne remplace ni une sauvegarde débranchée, ni Microsoft Defender bien réglé sur chaque PC.

> **Repère « fonction récente ».** Certaines fonctions sont écrites et essayées hors de la box, mais n'ont pas encore passé le banc d'essai complet. Elles sont signalées par la mention *Fonction récente*. Essayez-les d'abord en dehors des heures de travail.

Les captures de cette notice viennent de l'aperçu de l'interface, avec des **données de démonstration** (noms de machines et adresses inventés).

## Sommaire

1. [Ce qu'il faut acheter](#1-ce-quil-faut-acheter)
2. [Schéma de branchement](#2-schéma-de-branchement)
3. [Installer Ubuntu, puis la box](#3-installer-ubuntu-puis-la-box)
4. [Premier démarrage](#4-premier-démarrage)
5. [Pont transparent ou routeur, zones et ports](#5-pont-transparent-ou-routeur-zones-et-ports)
6. [Adresses IP et DHCP](#6-adresses-ip-et-dhcp)
7. [VPN et travail à distance](#7-vpn-et-travail-à-distance)
8. [Agent pour les PC Windows](#8-agent-pour-les-pc-windows)
9. [Sauvegardes et restauration](#9-sauvegardes-et-restauration)
10. [Une machine est isolée, que faire](#10-une-machine-est-isolée-que-faire)
11. [Mises à jour](#11-mises-à-jour)
12. [Filtrage web, pays, bande passante, boîtes mail](#12-filtrage-web-pays-bande-passante-boîtes-mail)
13. [Désinstallation](#13-désinstallation)
14. [Dépannage](#14-dépannage)
15. [Limites](#15-limites)
16. [Glossaire](#16-glossaire)

---

## 1. Ce qu'il faut acheter

### Le petit ordinateur qui devient la box

Achetez un **mini-PC dédié**. Il ne servira qu'à la box.

| Élément | Minimum | Conseillé |
|---|---|---|
| Ports réseau (prises Ethernet) | **2** (Internet + réseau local) | **4** (Internet, PC, caméras, serveurs) |
| Processeur | Intel N100 / N150 ou équivalent | Intel N100 / N150 ou plus récent |
| Mémoire | **8 Go** | 8 à 16 Go |
| Stockage du système | SSD de 64 Go | SSD de 128 Go ou plus |
| Carte graphique | aucune | aucune |
| Écran et clavier | seulement pour l'installation | — |

- Sur le banc d'essai, la box utilise **2,9 Go de mémoire** avec toutes les protections actives. 8 Go suffisent.
- Exemples de modèles : les mini-PC vendus comme « mini-PC pour pare-feu » ou « routeur logiciel », avec 4 ports Ethernet 2,5 Gbit/s et un processeur Intel N100 ou N150. Aucune marque n'est imposée.
- Choisissez des cartes réseau **Intel** quand c'est possible : elles sont bien reconnues par Ubuntu.

> **Débit mesuré.** Sur notre serveur de test, un serveur de génération ancienne (Dell R610 de 2010, 2 × Xeon L5639 à 2,13 GHz, sans AVX), avec les cœurs choisis automatiquement par le pare-feu : **TCP 1,24 Gb/s, HTTP 1,12 Gb/s, HTTPS 2,30 Gb/s** (le HTTPS est inspecté pendant sa poignée de main, puis contourné). Aucun chiffre n'est donné pour les processeurs Intel N97, N100 ou N150 : nous ne les avons pas mesurés. Pour une connexion de 1 Gbit/s ou plus, choisissez un processeur récent.

### Le disque de sauvegarde

Pour les **sauvegardes intouchables**, prévoyez un **disque dédié** (SSD ou disque dur), interne ou en USB. Prenez au moins deux fois la place des données à sauvegarder.

> **Attention.** Ce disque sera **effacé** lors de sa préparation. N'y laissez rien.

### Facultatif : un switch administrable

Un **switch administrable** (« managed switch ») permet de couper le trafic direct entre PC (mode « postes isolés »). Sans lui, deux PC branchés sur le même switch se parlent sans passer par la box. Voir [section 8](#8-agent-pour-les-pc-windows) et le document `docs/POSTES-ISOLES-SWITCH.md`.

### À prévoir aussi

- Des câbles Ethernet (un par port utilisé).
- Une **clé USB** de 8 Go pour installer Ubuntu.
- Un **téléphone** avec une application de double authentification : FreeOTP, Aegis, Google Authenticator ou Microsoft Authenticator.
- Un moment calme pour le branchement : **environ 1 minute** de coupure d'Internet.

---

## 2. Schéma de branchement

### Mode conseillé : pont transparent

La box se place **entre la box Internet et le réseau** de l'entreprise. Elle agit comme un **câble intelligent** : tout passe, sauf ce qui est dangereux. Aucune adresse ne change. Aucun réglage n'est à faire sur les PC.

```
  AVANT                                   APRÈS

  [ Box Internet ]                        [ Box Internet ]
         |                                       |
         |                               port 1  |  INTERNET
         |                               +-------+--------------+
         |                               |   IA-N Pare-feu      |
         |                               +--+-------+-------+---+
         |                          port 2  |  port 3|  port 4|
         |                             PC   | CAMÉRAS| SERVEURS
  [ Switch des PC ]                [ Switch des PC ] [Caméras] [NAS, serveur]
   |    |    |                       |    |    |
  PC   PC   PC                      PC   PC   PC
```

- **Port 1** : la box Internet.
- **Port 2** : le switch des PC.
- **Port 3** (facultatif) : les caméras. Elles sont privées d'Internet et séparées des PC.
- **Port 4** (facultatif) : les serveurs, le NAS, l'enregistreur vidéo.
- Sans câble sur les ports 3 et 4, tout fonctionne sur le port 2, simplement sans séparation.

> **Attention aux boucles.** Ne reliez **jamais** entre eux deux switchs branchés sur deux ports différents de la box. Le réseau serait saturé.

### Autre mode : routeur

En mode **routeur**, la box remplace le routeur : chaque port porte un réseau séparé, avec ses propres adresses. C'est plus complet, mais plus délicat à poser. Voir la [section 5](#5-pont-transparent-ou-routeur-zones-et-ports).

```
  [ Box Internet ] --- port 1 (accès Internet)
                          |
                    IA-N Pare-feu (routeur)
                    |          |          |
              port 2: PC   port 3: Caméras   port 4: Serveurs
              192.168.2.x  10.10.0.x         (un réseau par port)
```

---

## 3. Installer Ubuntu, puis la box

### 3.1 Installer Ubuntu Server

La box tourne sur **Ubuntu 26.04 LTS** (version essayée). **N'utilisez pas Debian 13 avec la 0.4.3** : l'installateur l'accepte, mais le moteur d'inspection n'y démarre pas et la box n'inspecte rien. Correction prévue en 0.4.4. Ubuntu 24.04 est accepté par l'installateur, sans essai complet.

1. Sur un autre ordinateur, téléchargez **Ubuntu Server 26.04 LTS** sur le site officiel `ubuntu.com`.
2. Copiez l'image sur la clé USB avec un outil comme balenaEtcher ou Rufus.
3. Branchez la clé, un écran et un clavier sur le mini-PC. Démarrez sur la clé.
4. Suivez l'installation :
    - langue et clavier : les vôtres ;
    - réseau : laissez la configuration automatique sur le **port 1**, relié pour l'instant à la box Internet ;
    - disque : installez sur le **SSD système**, pas sur le disque de sauvegarde ;
    - compte : choisissez un nom et un mot de passe solide ;
    - cochez **« Installer le serveur OpenSSH »** pour pouvoir administrer à distance.
5. Redémarrez, retirez la clé, connectez-vous avec votre compte.

### 3.2 Installer IA-N Pare-feu (une commande)

Récupérez les sources du logiciel, puis lancez l'installation :

```
V=0.4.3; F=FB434D1330D2090F4DFC6A4F6098CD9F21B1A258; git clone https://github.com/ElectroniSafe/ia-n-pare-feu.git && cd ia-n-pare-feu && gpg --import etc/cle-etiquettes-editeur.asc && git verify-tag --raw "v$V" 2>&1 | grep -qE "^\[GNUPG:\] VALIDSIG .* $F$" && git checkout --detach "v$V" && sudo ./install.sh --production
```

> **Sans accès à GitHub depuis la machine ?** Copiez le dossier cloné et vérifié, **avec son dossier `.git`**, sur la machine (clé USB), puis lancez `sudo ./install.sh --production` dans ce dossier.

- La commande importe la clé de l'éditeur livrée dans le dépôt et refuse de continuer si l'étiquette n'est pas signée **par la clé d'empreinte** `FB434D1330D2090F4DFC6A4F6098CD9F21B1A258` (comparez-la avec celle publiée sur parefeu.electronisafe.cloud) ; `git checkout --detach` installe EXACTEMENT ce code ; `install.sh --production` le recontrôle et refuse sinon. Comparez l'empreinte de la clé affichée en fin d'installation à celle publiée par ElectroniSafe (site, notice papier).
- Les paquets viennent d'Ubuntu et des **dépôts signés des éditeurs** de Suricata, CrowdSec et Rspamd. Les listes de menaces et les règles sont ensuite téléchargées chaque jour.
- En mode `--production`, **rien ne change sur le réseau** : le pont n'est pas encore activé.
- Les cartes réseau sont **détectées seules** : la carte qui mène à la box Internet est proposée côté Internet, une autre carte branchée côté PC ; la carte qui porte votre session d'administration (SSH) n'est jamais mise dans le pont. L'installation affiche la répartition choisie (« Cartes : Internet=… PC=… »).
- À la fin, l'installation affiche le **code de mise en service** et l'**empreinte du certificat**. Ils s'affichent aussi sur l'écran de la box. Notez-les.

> **Si l'installation refuse de démarrer** avec le message « clé publique des versions » : la clé de signature manque dans les sources. Sans elle, la box ne pourrait jamais recevoir de correctif. Pour un **simple essai** seulement : `sudo IANPF_SANS_CLE=oui ./install.sh --production`.

Si la répartition des cartes ne correspond pas à vos câbles, corrigez-la **avant** le branchement, dans le fichier `/etc/ianpf/ianpf.conf` (lignes `PORT_WAN`, `PORT_LAN`, `PORT_CAM`, `PORT_SRV`).

Pour essayer sans rien risquer, `sudo ./install.sh` (sans option) monte un **banc d'essai** entièrement virtuel, sans toucher aux cartes réseau.

### 3.3 Le jour du branchement

1. Lancez : `sudo /opt/ianpf/bin/ianpf-activer-pont`
    Le script garde l'ancienne configuration, prépare le pont et attend la box Internet.
2. Faites le geste : le câble qui va **de la box Internet au switch**, débranchez-le du switch et branchez-le dans le **port 1**. Reliez le **port 2** au switch des PC.
3. En cas de réussite, le script affiche **« Pont actif »**, l'adresse de la box et l'empreinte du certificat.
4. Plus tard, si vous le souhaitez : caméras au **port 3**, serveurs et NAS au **port 4**.

> **Retour automatique.** Si la box Internet n'est pas retrouvée, le script **revient seul à l'ancienne configuration au bout de 2 minutes** et affiche « ÉCHEC… retour automatique ».
>
> **Retour arrière à la main, en 10 secondes** : remettez le câble de la box Internet directement dans le switch.

---

## 4. Premier démarrage

### 4.1 Ouvrir l'interface

1. Depuis un PC du réseau local, ouvrez `https://<adresse de la box>:8443` dans le navigateur. L'adresse est affichée par `ianpf-activer-pont` et sur l'écran de la box.
2. Le navigateur prévient que le certificat est inconnu. C'est normal : il est propre à votre box.
3. **Comparez l'empreinte** du certificat affichée par le navigateur avec celle affichée par la box. Si elles sont identiques, continuez.

> **Attention.** L'administration n'est **jamais** ouverte depuis Internet. Ouvrez-la depuis le bureau, ou depuis le VPN avec un compte autorisé.

### 4.2 L'assistant de mise en service (4 étapes)

**Étape 1 : langue et code.** Choisissez la langue (24 langues disponibles). Saisissez le **code de mise en service** à usage unique (12 caractères). Il est effacé, de la box et de son écran, après la mise en service.

![Étape 1 : langue et code de mise en service](captures/fr/01-mise-en-service-code.png)

**Étape 2 : mot de passe.** Choisissez le mot de passe administrateur : **12 caractères minimum**. Il n'existe aucun mot de passe par défaut.

![Étape 2 : mot de passe administrateur](captures/fr/02-mise-en-service-mot-de-passe.png)

**Étape 3 : double authentification (obligatoire).** Ouvrez l'application de votre téléphone, scannez le QR code, puis saisissez le code à 6 chiffres affiché.

- Application conseillée : **FreeOTP** ou **Aegis** (libres). Google Authenticator et Microsoft Authenticator fonctionnent aussi.
- Si vous ne pouvez pas scanner, saisissez à la main la clé affichée sous le QR code.
- Gardez une trace de cette clé dans un coffre-fort de mots de passe : en cas de perte du téléphone, elle permet de recréer le code.

![Étape 3 : double authentification](captures/fr/03-mise-en-service-double-authentification.png)

**Étape 4 : vos protections.** Les choix recommandés sont cochés :

- **Machine qui se comporte comme un rançongiciel** : « L'isoler aussitôt et me prévenir » (recommandé) ou « Me prévenir seulement ».
- **Caméras** : « Privées d'Internet et séparées des PC » (recommandé).
- **Statistiques anonymes** : case **non cochée par défaut** ; rien n'est envoyé si vous ne la cochez pas. Cochée : un message par jour, 8 champs sans donnée personnelle (liste affichée sous la case). L'adresse IP du pare-feu est vue au moment de l'envoi mais jamais enregistrée.

![Étape 4 : vos protections](captures/fr/04-mise-en-service-protections.png)

### 4.3 Se connecter ensuite

Saisissez l'identifiant, le mot de passe et le code à 6 chiffres du téléphone.

![Connexion](captures/fr/05-connexion.png)

- Après **5 mots de passe faux** depuis un même PC, ce PC attend 15 minutes.
- Après **10 mauvais codes à 6 chiffres**, le compte est verrouillé 15 minutes.

### 4.4 Lire le tableau de bord

![Tableau de bord](captures/fr/06-tableau-de-bord.png)

| Couleur | Ce que ça veut dire | Que faire |
|---|---|---|
| **Vert** | Tout va bien. | Rien. |
| **Orange** | La box a vu des choses inhabituelles, sans rien couper. | Lire « Que s'est-il passé ? ». |
| **Rouge** | La box a bloqué ou isolé quelque chose dans les dernières 24 h. | Lire « Que s'est-il passé ? » et suivre les actions recommandées. |

La page **« Que s'est-il passé ? »** résume en phrases simples les 24 dernières heures ou les 7 derniers jours.

![Que s'est-il passé ?](captures/fr/07-que-s-est-il-passe.png)

L'interface a deux affichages : **Mode simple** (l'essentiel) et **Mode avancé** (tous les réglages). Le bouton est en haut à droite.

La page **Réseau › Appareils** liste les appareils du réseau, signale un nouvel appareil et vérifie à la demande les mots de passe d'usine des caméras.

![Appareils](captures/fr/27-appareils.png)

La page **Système › Ce qui est envoyé** montre tout ce qui sort de la box : statistiques anonymes, portail (abonnement compris, voir § 11), assistant IA. Le bouton « Couper l'envoi » arrête les statistiques. Pour changer d'avis : case de **Réglages** ou de cette page (code exigé).

![Ce qui est envoyé](captures/fr/26-ce-qui-est-envoye.png)

---

## 5. Pont transparent ou routeur, zones et ports

### 5.1 Lequel choisir ?

| | Pont transparent (par défaut) | Routeur (*Fonction récente*) |
|---|---|---|
| Adresses des machines | inchangées | nouvelles adresses, un réseau par port |
| Box Internet | garde son rôle | sert seulement d'accès à Internet |
| Réglage | aucun | fichier de configuration à écrire |
| Pour qui | la plupart des PME | réseau à refaire, plusieurs zones, VLAN, double accès Internet |

**Conseil : commencez toujours en pont transparent.** Vous pourrez passer en routeur plus tard.

### 5.2 Zones et ports en mode pont

Page **Réseau › Adresses IP**, bloc **« Zones et ports »** (Mode avancé).

- Chaque port physique mène à une zone : Côté Internet, PC, Caméras, Serveurs.
- Pour renommer une zone, cliquez **Renommer**.
- Pour changer quel port va dans quelle zone : bloc « Quel port pour quelle zone », cochez « J'ai vérifié les câbles de chaque port », puis validez. En cas d'échec, l'ancienne affectation est remise.
- Le port Internet ne se change pas ici.
- **Ce que le pont laisse entrer depuis Internet.**
  - En IPv6 : aucune connexion nouvelle vers le réseau local (PC, serveurs, caméras). Seules passent les réponses aux connexions ouvertes de l'intérieur et les messages IPv6 nécessaires au réseau. Pour rendre un serveur joignable en IPv6, ouvrez-le dans les règles.
  - En IPv4 : la box opérateur filtre déjà (NAT). Seuls les ports que vous y avez redirigés arrivent ; les caméras restent fermées.
- Un poste qui annonce en IPv6 l'adresse matérielle d'une autre machine est refusé par le pont : il ne peut pas faire accuser cette machine à sa place.

### 5.3 Passer en mode routeur (*Fonction récente*)

Le mode routeur se règle aujourd'hui par un fichier, pas encore par une page de l'interface. Faites-le avec une personne à l'aise avec la ligne de commande.

Exemple de fichier `/root/reseau.json` :

```json
{
  "version": 1,
  "mode": "routeur",
  "wan": [{"id": "wan1", "port": "eno1", "type": "dhcp"}],
  "zones": [
    {"id": "pc", "nom": "PC", "port": "eno2", "vlan": null, "adresse": "192.168.2.1/24",
     "dhcp": {"actif": true, "debut": "192.168.2.100", "fin": "192.168.2.199", "bail_h": 24},
     "internet": true, "type": "lan"},
    {"id": "cam", "nom": "Caméras", "port": "eno3", "vlan": null, "adresse": "10.10.0.1/24",
     "dhcp": {"actif": true, "debut": "10.10.0.100", "fin": "10.10.0.199", "bail_h": 24},
     "internet": false, "type": "cameras"}
  ],
  "matrice": {"pc>cam": ["cameras"]}
}
```

1. Écrivez le fichier de votre réseau sur ce modèle, par exemple `/root/reseau.json`.
2. Vérifiez-le : `sudo /opt/ianpf/bin/ianpf-reseau valider /root/reseau.json`
3. Appliquez-le : `sudo /opt/ianpf/bin/ianpf-reseau appliquer --nouveau /root/reseau.json --confirmation`
4. Si tout répond, confirmez **dans les 90 secondes** : `sudo /opt/ianpf/bin/ianpf-reseau confirmer`

> **Retour automatique.** Sans confirmation, ou si la box perd sa passerelle ou son interface, elle **revient seule** à l'ancienne configuration au bout de 90 secondes.

Le détail des champs (accès PPPoE, double accès Internet, VLAN) est dans `docs/SCHEMA-RESEAU.md`.

---

## 6. Adresses IP et DHCP

Page **Réseau › Adresses IP** (*Fonction récente*).

![Adresses IP](captures/fr/10-adresses-ip.png)

### 6.1 Voir et nommer les machines

Le bloc **« Machines vues »** liste toutes les machines du réseau : nom, fabricant, adresse IP, zone, dernière vue.

1. Ouvrez le menu de la ligne d'une machine.
2. **Renommer** : donnez un nom lisible, par exemple `PC-COMPTA-02`. Préférez le rôle de la machine au nom d'une personne.
3. La machine devient joignable par son nom, par exemple `pc-compta-02.lan`. La box elle-même répond à `pare-feu.lan`.

### 6.2 Réserver une adresse fixe

1. Dans le menu de la ligne, saisissez l'adresse voulue dans **Adresse fixe**, puis **Réserver**.
2. La réservation apparaît dans le bloc **« Réservations »**.

> **À savoir.** Tant que la box Internet distribue les adresses (réglage par défaut), une réservation n'est qu'un **conseil** : reportez-la dans la box Internet, ou passez le DHCP sur la box de sécurité.

### 6.3 Passer le DHCP sur la box de sécurité, sans coupure

Par défaut, la **box Internet** distribue les adresses. Rien à faire. Pour que la box de sécurité prenne le relais, suivez les 3 étapes du bloc **« Serveur DHCP »** :

1. **Vérifier** : cliquez « Chercher les serveurs DHCP ». Normalement, seule la box Internet répond.
2. **Activer sur la box de sécurité** : gardez la même plage que la box Internet. Cochez « Reprendre les adresses déjà données » : chaque machine garde la sienne. Tant que la box Internet répond, la box de sécurité attend : il n'y a jamais deux serveurs à la fois.
3. **Couper le DHCP de la box Internet** dans son interface (Freebox, Livebox, Bbox, SFR Box : l'emplacement est indiqué sur la page, selon le modèle). Puis cherchez à nouveau les serveurs : seule la box de sécurité doit répondre.

> **Attention.** Notez la plage de la box Internet **avant** de la couper. Certaines box ont besoin de leur propre DHCP pour le décodeur TV : si la télévision ne marche plus, réactivez le DHCP de la box Internet, puis coupez celui de la box de sécurité.

### 6.4 Import et export

Le bloc **« Import / export »** échange les réservations et les noms en fichier CSV (séparateur point-virgule). Tout est vérifié avant d'appliquer : à la moindre erreur, rien n'est changé.

### 6.5 Alertes d'adresses

La box signale en clair : un **conflit d'adresse** (deux machines avec la même adresse), un **serveur DHCP pirate**, ou **deux serveurs DHCP** en même temps.

---

## 7. VPN et travail à distance

Page **Réseau › VPN** (Mode avancé). Le VPN utilise **WireGuard**. *Fonction récente* : comptes nominatifs, portail des utilisateurs, site à site et IPsec.

### 7.1 Préparer la box Internet

Sur la box Internet, **redirigez le port UDP 51820** vers l'adresse de la box de sécurité. Dans **VPN › Réglages**, indiquez l'**adresse publique** de la box (nom DNS ou adresse IP).

![Réglages du VPN](captures/fr/17-vpn-reglages.png)

### 7.2 Créer un groupe et ses droits

Un groupe porte des droits communs. Exemple : « Comptabilité » a le droit d'ouvrir les partages de fichiers des serveurs.

1. Ouvrez l'onglet **Groupes et objets**.
2. **Créer un groupe** : identifiant court (`compta`) et nom (« Comptabilité »).
3. **Ajouter un droit** : choisissez la destination (une zone, une machine ou un réseau) et les services (Partages de fichiers, Bureau à distance, Web…). Aucune case cochée = tous les services.

![Groupes et objets](captures/fr/15-vpn-groupes.png)

### 7.3 Créer un utilisateur

1. Onglet **Utilisateurs**, bloc **Créer un utilisateur**.
2. Saisissez l'identifiant (`marie.dupont`), le nom affiché, et cochez ses groupes.
3. Options :
    - « Tout le trafic Internet de ses appareils passe par la box » : DNS filtré et inspection, même hors du bureau ;
    - « Peut ouvrir l'administration de la box depuis le VPN » : à réserver aux administrateurs.
4. Cliquez **Créer**.

![Liste des utilisateurs](captures/fr/11-vpn-utilisateurs.png)

La box affiche un **mot de passe à usage unique**, valable 7 jours et montré une seule fois. Remettez-le à la personne **en main propre** ou par un autre canal que le courriel.

![Mot de passe à usage unique](captures/fr/13-vpn-mot-de-passe-initial.png)

### 7.4 Régler ses droits

Ouvrez la fiche du compte. Le bloc **« Où il a le droit d'aller »** montre ses droits propres et ceux de ses groupes. Ajoutez ou retirez un droit à cet endroit.

![Fiche d'un utilisateur VPN](captures/fr/12-vpn-fiche-utilisateur.png)

Sur la même fiche :

- **Désactiver** coupe tous ses appareils, en un clic.
- **Téléphone perdu : réinitialiser le code à 6 chiffres**.
- **Nouveau mot de passe à usage unique**.

### 7.5 Ajouter un appareil (deux façons)

**Façon 1 : l'utilisateur le fait lui-même, sur le portail** (conseillé).

1. Depuis le bureau ou le VPN, il ouvre `https://<adresse de la box>:8445`. Le portail n'est **jamais** ouvert depuis Internet : le premier appareil s'ajoute donc au bureau.
2. Il se connecte avec son identifiant et le mot de passe à usage unique.
3. Il enregistre son **code à 6 chiffres** dans son application de téléphone, puis choisit son propre mot de passe.
4. Il ajoute son appareil et suit le **Guide d'installation** du portail.

**Façon 2 : l'administrateur le crée.** Sur la fiche du compte, bloc **« Ajouter un appareil à ce compte »**, saisissez un nom, puis **Ajouter**. La box affiche le **QR code** et le fichier de configuration.

![Configuration d'un appareil : QR code et fichier](captures/fr/14-vpn-configuration-qr.png)

> **Attention.** La clé secrète de l'appareil n'est affichée **qu'une seule fois** et n'est gardée nulle part sur la box. Importez la configuration tout de suite.
>
> **Option la plus sûre** : créer la clé sur l'appareil lui-même, puis coller seulement sa **clé publique** dans le champ prévu. La box ne voit jamais la clé secrète.

### 7.6 Installer le client WireGuard

Installez WireGuard uniquement depuis `wireguard.com` ou le magasin d'applications officiel.

| Système | Installation | Importer la configuration |
|---|---|---|
| **Windows** | `wireguard.com/install` | « Importer un tunnel depuis un fichier », choisir le fichier, puis « Activer ». |
| **Mac** | App Store | « Importer un ou des tunnels depuis un fichier », accepter la configuration VPN, puis « Activer ». |
| **Android** | Google Play ou F-Droid | « + », « Scanner depuis un code QR », scanner, nommer le tunnel, l'activer. |
| **iPhone / iPad** | App Store | « Ajouter un tunnel », « Créer depuis un code QR », scanner, accepter, activer. |

**Appareil perdu ou volé** : supprimez-le depuis le portail (ou **Révoquer** sur la fiche du compte). Son accès est coupé aussitôt.

### 7.7 Relier deux sites (*Fonction récente*)

Onglet **Site à site** : relie deux box IA-N Pare-feu par un tunnel chiffré.

1. Sur la box A : **Créer l'invitation** (nom du site, adresse publique). Copiez le jeton.
2. Sur la box B : collez le jeton, **Vérifier le jeton**.
3. Les deux administrateurs **lisent l'empreinte à voix haute** (par téléphone) et cochent qu'ils l'ont comparée.
4. Renvoyez la réponse à la box A pour finaliser.

![Site à site](captures/fr/16-vpn-sites.png)

Les clés secrètes ne quittent jamais leur box. Pour relier un équipement d'une autre marque (Sophos, Fortinet, Freebox Pro), utilisez l'onglet **IPsec** (désactivé par défaut).

---

## 8. Agent pour les PC Windows

Page **Réseau › Postes Windows** (Mode avancé). *Fonction récente* : l'agent n'a pas encore été essayé sur un vrai parc Windows.

L'agent **ne remplace pas l'antivirus**. Il règle Microsoft Defender, ferme les portes qu'un rançongiciel utilise pour sauter de PC en PC, pose des fichiers pièges et envoie un signe de vie à la box.

> ⚠️ **Agent Windows : seuls Documents et Bureau sont surveillés (0.4.0 à 0.4.3).** L'agent surveille les dossiers Documents et Bureau de chaque utilisateur (OneDrive compris) et la racine des clés USB. Un rançongiciel qui chiffre un autre dossier du PC, par exemple Téléchargements ou `C:\Compta`, n'est ni signalé ni arrêté par l'agent : 505 documents perdus sur 505 dans Téléchargements, au laboratoire, le 25/12/2026, avec une version de développement qui surveille les mêmes dossiers. **En attendant :** rangez les documents de travail dans Documents ou sur le Bureau, et gardez une sauvegarde débranchée. Même dans ces dossiers, l'arrêt n'est pas garanti. Correction prévue en 0.4.4.

![Postes Windows](captures/fr/18-postes-windows.png)

### 8.1 Créer un code d'appairage

1. Bloc **« Ajouter des postes »** :
    - **Un poste** : pour un seul PC ;
    - **Déploiement** : pour plusieurs PC (jusqu'à 500), valable au plus 72 heures.
2. Cliquez **Créer un code**. Le code n'est affiché **qu'une fois** : notez-le.

![Code d'appairage et commandes d'installation](captures/fr/19-postes-code.png)

La page affiche aussi l'**empreinte du certificat** de la box et les commandes prêtes à copier.

### 8.2 Installer l'agent à la main (un PC)

Le paquet de l'agent est le dossier `postes/agent-windows/sortie` des sources de **la même version** que la box : `IA-N-Agent.exe`, `installer-agent.ps1`, `desinstaller-agent.ps1`, `langues`, `LICENCE.txt`, `COPYING.txt` et `paquet.sha256` (la liste des empreintes SHA-256 de chaque fichier).

1. Copiez ce dossier sur le PC, **sans rien y ajouter** : un fichier en trop ou modifié fait refuser l'installation.
2. Ouvrez **PowerShell en administrateur** dans ce dossier.
3. Collez la commande affichée par la box, puis saisissez le code à l'invite (il n'apparaît jamais sur la ligne de commande). La commande vérifie l'empreinte du script, puis le lance par `powershell.exe -NoProfile -ExecutionPolicy Bypass -File …` pour ce seul lancement : **la stratégie d'exécution de Windows n'est pas modifiée**. Le script vérifie ensuite chaque fichier contre la liste livrée avec la box.
4. Le PC apparaît dans la box, à l'état « Sain ».

> **« Éditeur non reconnu » / SmartScreen.** Le paquet n'est pas signé par un certificat de signature de code payant. Après un téléchargement, Windows peut afficher « éditeur non reconnu », un avertissement SmartScreen, ou refuser l'ouverture par double-clic : c'est normal, Windows ne connaît pas l'éditeur. N'ouvrez rien par double-clic ; utilisez la commande de la box. L'intégrité ne repose pas sur un certificat mais sur la liste `paquet.sha256`, signée avec la version de la box. Pour vérifier à la main : `Get-FileHash .\paquet.sha256` doit donner la valeur `-Sha256Liste` de la commande, et `Get-FileHash .\IA-N-Agent.exe` la ligne `IA-N-Agent.exe` de `paquet.sha256`.

### 8.3 Installer par stratégie de groupe (GPO)

1. Créez un code **Déploiement** : nombre de postes au moins égal au parc, durée 72 h au plus.
2. Copiez les fichiers de l'agent sur un partage en **lecture seule**.
3. Faites lancer la commande d'installation de la box en SYSTEM depuis ce partage, avec le code fourni par `-Code` sous forme de `SecureString` (coffre de votre outil de déploiement).
4. Après le déploiement, cliquez **Annuler** sur le code dans la box : un code qui traîne sur un partage ne doit plus servir.

Il n'y a plus de paquet MSI : il passait le code d'appairage en clair sur la ligne de commande. Un PC dont l'agent avait été installé par le MSI d'une version précédente est refusé par la nouvelle commande (« Agent installé par le MSI d'une version précédente ») : désinstallez d'abord l'ancien agent (**Paramètres > Applications**, « IA-N Agent », ou `msiexec /x` par votre outil de déploiement), puis installez avec la commande de la box et un nouveau code.

### 8.4 Installer par Intune

1. Créez une **application Win32** avec `IntuneWinAppUtil.exe` (dossier `sortie` complet, sans rien ajouter).
2. Installation : la commande de la box (vérification de l'empreinte du script, puis `powershell.exe -NoProfile -ExecutionPolicy Bypass -File …`), avec le code en `SecureString`.
3. Désinstallation : `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ProgramFiles%\IA-N\Agent\desinstaller-agent.ps1" -PosteRetireDeLaBox`
4. Détection : le service `IANAgent` existe.
5. Mêmes règles de code « Déploiement » que pour la GPO.

### 8.5 Le mode apprentissage (7 jours)

Pendant les **7 premiers jours** (réglable de 0 à 60), **rien n'est bloqué**. L'agent observe :

- les connexions d'un PC vers un autre (partage de fichiers, Bureau à distance…) ;
- les logiciels de prise en main à distance utilisés ;
- ce que Defender aurait bloqué.

La box propose d'**autoriser** les connexions entre PC ; ce que Defender aurait bloqué est affiché pour information (les exceptions Defender se règlent dans votre politique Defender, la box n'en pose aucune). Vous pouvez aussi **Terminer l'apprentissage** ou le **Prolonger de 7 jours**.

Des **renommages de fichiers en série** (un même suffixe ajouté à plusieurs documents) sont signalés dans la box, **sans isoler le PC** par défaut ni afficher de message sur le poste. Cliquez **Incident vu** une fois vérifié. Vous pouvez choisir d'isoler aussi dans ce cas, seulement si un fichier piège est touché dans la même fenêtre : l'isolement dure alors **4 heures au plus** (ou jusqu'à **Libérer**).

Après l'apprentissage, chaque connexion refusée est **expliquée** dans la box, avec un bouton **Autoriser**.

### 8.6 La prise en main à distance n'est jamais bloquée

TeamViewer, AnyDesk, RustDesk, Splashtop, ScreenConnect, LogMeIn, Chrome Remote Desktop, Assistance rapide, NinjaOne, Datto RMM, Kaseya, Atera, N-able, ManageEngine, RealVNC, TightVNC, UltraVNC, Supremo et DWService sont dans la **liste blanche**.

- Ni l'agent ni la box ne les bloquent.
- La box prévient seulement quand l'un d'eux apparaît pour la première fois, est lancé hors des heures habituelles, ou n'est pas coché dans la liste.

> **Attention.** Un PC **isolé** par la box perd tout le réseau, prise en main comprise : c'est le but de l'isolement. Pour dépanner, libérez-le (voir [section 10](#10-une-machine-est-isolée-que-faire)).

### 8.7 Désinstaller l'agent

D'abord **Retirer ce poste** dans la box, puis sur le PC, en administrateur : `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ProgramFiles%\IA-N\Agent\desinstaller-agent.ps1" -PosteRetireDeLaBox` (ajoutez `-Purger` pour effacer aussi les données de l'agent).

> **Attention.** Si vous désinstallez l'agent sans retirer le poste dans la box, la box voit l'agent s'arrêter alors que le PC est branché, et **isole le PC**. C'est voulu : un rançongiciel qui couperait l'agent serait traité de la même façon.

---

## 9. Sauvegardes et restauration

Page **Protection › Sauvegardes**.

![Sauvegardes intouchables](captures/fr/20-sauvegardes.png)

### 9.1 Préparer le disque (une fois)

1. Repérez le disque dédié : `ls -l /dev/disk/by-id/`
2. Inscrivez-le dans `/etc/ianpf/ianpf.conf` : `SAUVEGARDE_DISQUE=/dev/disk/by-id/…`
3. Préparez-le : `sudo /opt/ianpf/bin/ianpf-sauvegardes init --formater`

> **Attention.** `--formater` **efface tout le disque** indiqué. Vérifiez deux fois son nom.

### 9.2 Faire sauvegarder les PC

1. Sur la page, choisissez le **mot de passe du partage** (12 caractères minimum).
2. Dans le logiciel de sauvegarde des PC, indiquez le partage `\\<adresse de la box>\sauvegardes` et l'utilisateur affiché sur la page.
3. Toutes les **15 minutes**, la box fige une copie **en lecture seule**, hors de portée du réseau. Un rançongiciel peut chiffrer le partage ; il ne peut ni modifier ni effacer ces copies.

Conservation par défaut : tout pendant 24 h, puis une copie par heure jusqu'à 7 jours, puis une par jour jusqu'à 30 jours.

### 9.3 Restaurer

- **Un fichier ou un dossier** : dans Windows, clic droit sur le fichier du partage, **Propriétés**, onglet **« Versions précédentes »**, choisissez l'heure, puis **Restaurer** ou **Copier**.
- **Tout le partage** : sur la page, choisissez l'heure, **Restaurer…**, cochez la confirmation. La box garde d'abord l'état actuel : rien n'est perdu.

### 9.4 Purge suspendue

Si beaucoup de fichiers changent d'un coup (ou lentement, plus de 10 % en 24 h), la box **arrête d'effacer les vieilles copies**. Vérifiez le partage depuis un PC sain, restaurez si besoin, puis cliquez **« J'ai vérifié, reprendre la purge »**.

> **À savoir.** Ces sauvegardes ne remplacent pas une **copie débranchée** (disque gardé hors du bureau), à faire régulièrement.

### 9.5 Configuration de la box

La sauvegarde chiffrée de la configuration par le portail fait partie de l'**abonnement facultatif** (tarifs affichés dans la page Abonnement ; voir [§ 11](#11-mises-à-jour)). Elle est chiffrée sur la box (AES-GCM) avec une clé tirée du **code de récupération** montré une fois à la liaison : le portail garde le fichier mais **ne peut pas le lire**. Boutons **Sauvegarder** et **Restaurer** de la page Abonnement ; ils sont masqués et refusés si la licence ne comprend pas la sauvegarde. Le portail garde **7 sauvegardes au plus**, les efface après **30 jours** et à la déliaison. Elle ne contient ni le compte administrateur, ni les accès VPN : recréez-les après une restauration.

---

## 10. Une machine est isolée, que faire

La box isole une machine quand elle se comporte comme un rançongiciel. Une machine isolée ne peut plus parler qu'à la box. Le tableau de bord passe au **rouge** et affiche la rubrique **« Machines isolées »** avec le motif.

Suivez ces étapes **dans l'ordre** :

1. **Débranchez la machine du réseau** (câble et Wi-Fi), sans l'éteindre brutalement si possible.
2. **Notez l'heure et le motif** affichés (page « Que s'est-il passé ? »).
3. **Faites vérifier ou réinstaller** la machine par la personne qui s'occupe de votre informatique.
4. Si des fichiers ont été chiffrés, **restaurez-les** depuis les sauvegardes ([section 9](#9-sauvegardes-et-restauration)).
5. Dans le **Tableau de bord**, rubrique « Machines isolées », cliquez **Libérer**.
6. Rebranchez la machine.

En ligne de commande : `sudo /opt/ianpf/bin/ianpf-liberer <adresse>` (ou `--toutes`).

> **En cas de vrai rançongiciel.** Ne payez pas. Portez plainte. Si des données personnelles sont touchées, prévenez la CNIL **sous 72 heures**.

**Isolement à tort ?** Libérez la machine, puis, dans **Réglages** (Mode avancé), ajoutez son adresse à **« Adresses jamais isolées »**.

![Réglages en mode avancé](captures/fr/09-reglages-avance.png)

**Ne plus isoler automatiquement** : **Réglages**, choisissez « Me prévenir seulement ».

![Réglages essentiels](captures/fr/08-reglages-simple.png)

> **À savoir.** Un isolement déclenché par un indice seul dure **4 heures**, puis se lève seul. La passerelle et la box elle-même ne sont jamais isolées.

---

## 11. Mises à jour

Page **Système › Mises à jour** (Mode avancé).

![Mises à jour](captures/fr/21-mises-a-jour.png)

1. Téléchargez l'archive `ianpf-X.Y.Z.tar.gz` **et** son fichier `.sig` depuis la page officielle des versions.
2. Sur la page, bloc **« Envoyer un fichier de mise à jour »**, choisissez les deux fichiers, puis **Envoyer**.
3. Dans le bloc **« Fichiers prêts à installer »**, cliquez **« Installer la version X.Y.Z »**.
4. Un problème après coup ? Le bouton **« Revenir à la version précédente »** remet l'ancienne version. Attention : ce retour **passe outre la protection anti-retour** (seul le code à usage unique le protège) ; si la version précédente a une faille connue, ne l'utilisez qu'en dépannage, le temps d'installer une version corrigée.

- Chaque version est **vérifiée avant installation** : signature de l'éditeur, liste des fichiers, sommes de contrôle. Une version modifiée est refusée.
- Comparez l'**empreinte de la clé de signature** affichée avec celle publiée par l'éditeur.
- Après la bascule, la box contrôle ses protections. **En cas de problème, elle revient seule à la version précédente.**
- Les listes de menaces et les règles de détection se mettent à jour **chaque nuit**, seules.
- En ligne de commande : `sudo /opt/ianpf/bin/ianpf-maj telecharger` puis `sudo /opt/ianpf/bin/ianpf-maj installer <archive> <signature>`.

**Correctifs de sécurité automatiques (depuis la 0.4.3, sans abonnement).** Toutes les 6 heures, la box lit un petit fichier signé qui désigne la dernière version de sécurité. Si sa version est plus ancienne, elle installe seule cette version, avec les mêmes contrôles et le même retour automatique. Vous recevez un évènement, une alerte et une ligne au tableau de bord.

- Carte **« Correctifs de sécurité automatiques »** de la page Mises à jour : **Installer automatiquement** (par défaut), **Prévenir seulement** ou **Désactivé**. **Reporter** l'installation de 24 heures, 3 jours ou 7 jours ; **Annuler le report**. Code à 6 chiffres pour changer le réglage ou reporter.
- Si la box **ne peut plus vérifier** depuis 3 jours (réseau, fichier introuvable, signature invalide), elle envoie une alerte.
- Ce qui sort : aucune donnée. Le site qui sert le fichier (GitHub, Codeberg ou votre miroir) voit l'adresse IP de la box.
- **Box en 0.4.0, 0.4.1 ou 0.4.2** : passez à la 0.4.3 **une fois à la main** (étapes 1 à 3 ci-dessus), de préférence quand la box est au repos. Si elle revient seule à l'ancienne version (box chargée), elle reste protégée : recommencez 30 minutes plus tard. Le canal est actif ensuite.
- Détails et preuves : `docs/MISES-A-JOUR-SECURITE.md`.

Les **versions de nouveautés** s'installent **à la main** en version gratuite. L'abonnement facultatif les installe automatiquement.

> **Si les serveurs d'ElectroniSafe sont en panne.** La box protège exactement de la même façon. Les mises à jour viennent de GitHub et de Codeberg, les listes de menaces viennent directement de leurs sources. Seules les options de l'abonnement (mises à jour automatiques des nouveautés, sauvegarde par le portail, alertes du portail, console multi-sites) attendent ; les alertes locales (ntfy) continuent.

### Abonnement facultatif (page Abonnement)

Page **Abonnement** (Mode avancé). L'achat se fait depuis la box ; le compte de l'**espace client** est créé à l'achat (voir plus bas) :

1. **Voir les offres et les prix** : la box les demande au portail d'ElectroniSafe à ce moment-là. Aucun prix n'est écrit dans le logiciel. Si la vente n'est pas ouverte, la page le dit et les boutons restent grisés.
2. **Choisir** une offre (code à 6 chiffres) : un bouton ouvre la **page de paiement sécurisée de Stripe** dans un nouvel onglet de votre navigateur. La box ne l'ouvre jamais elle-même. Le courriel de facturation est demandé par Stripe, pas par la box.
3. **Rien à copier** : pendant 30 minutes, la box demande l'état au portail toutes les 10 secondes. Dès le paiement reçu, elle récupère la licence et se relie seule ; le **code de récupération** s'affiche une fois : notez-le, il est le seul moyen de déchiffrer la sauvegarde par le portail. Paiement plus tardif : bouton **Actualiser**.
4. **Mensuel** : **Arrêter le renouvellement** (le service continue jusqu'à l'échéance), puis **Reprendre** si vous changez d'avis. **1 an, 2 ans** : paiement unique, sans renouvellement ; **Renouveler** apparaît 60 jours avant l'échéance.
5. **J'ai déjà une clé** : saisissez une clé donnée par ElectroniSafe (code à 6 chiffres). Une clé ne sert qu'à un seul pare-feu.

**Options comprises dans l'abonnement.** Une option n'agit que si le portail la propose **et** si vous l'acceptez sur la box.

- **Mises à jour automatiques.**
- **Sauvegarde chiffrée de la configuration** par le portail, illisible pour lui ([§ 9.5](#95-configuration-de-la-box)).
- **Alertes du portail sur le téléphone** : notification dans l'application gratuite ntfy, reliée au serveur ntfy d'ElectroniSafe hébergé dans l'UE (accès créé dans l'espace client : compte en lecture seule sur un sujet secret), et courriel de secours facultatif. Événements critiques seulement, **20 par heure au plus**, gardés **30 jours**. Elles s'ajoutent aux alertes locales **gratuites** (ntfy ; le courriel ne fonctionne pas en 0.4.3), qui restent disponibles avec ou sans abonnement.
- **Console multi-sites** dans l'espace client : état de chaque pare-feu relié, nom du site, dernier rapport.

**Espace client ElectroniSafe** : `https://portail.electronisafe.cloud/pare-feu/espace/`. Le compte est créé à l'achat (courriel d'invitation) ; la **double authentification** (TOTP) y est obligatoire. On y trouve : les licences (échéance, jours restants, clé masquée), la résiliation, la reprise et le renouvellement, **« Libérer pour réinstallation »** (code TOTP exigé, 3 fois par 30 jours au plus), les factures, les sauvegardes (télécharger, effacer), les alertes (inscrire le téléphone, envoyer un essai), la console, et le compte (mot de passe, export des données, suppression).

**Réinstaller la box.** Dans l'espace client, cliquez **Libérer** ; sur la box réinstallée, page Abonnement, **J'ai déjà une clé** : la licence revient avec son échéance. Cliquez ensuite **Restaurer** et saisissez l'**ancien** code de récupération.

La licence reçue est vérifiée. Quand la clé publique de l'éditeur est livrée avec le logiciel (posée en `/etc/ianpf/cle-licences-editeur.pem` par l'installation et par chaque mise à jour), la **signature de l'éditeur est obligatoire** : une licence sans signature, avec une signature fausse ou modifiée en route est refusée avec un message clair, et rien n'est enregistré. Tant que cette clé n'est pas livrée, la licence est vérifiée par le portail au moment de la liaison. La clé n'est gardée que dans `/etc/ianpf/portail.json` (root seul) ; les journaux n'en montrent que `***`.

**Sans abonnement, ou à son expiration, la box protège exactement de la même façon** : seules les options de l'abonnement (mises à jour automatiques, sauvegarde par le portail, alertes du portail, console multi-sites) s'arrêtent, à l'expiration comme à la résiliation. Les alertes locales (ntfy) et les sauvegardes locales continuent. Les mises à jour à la main restent gratuites.

**Échanges avec ElectroniSafe pour l'abonnement.** **Aucune requête** tant que vous n'avez pas cliqué sur un bouton de la page Abonnement : ouvrir la page ne contacte pas le portail. Ensuite, la box envoie seulement : un **identifiant d'installation** tiré au hasard sur la box (sans lien avec rien d'autre, ni avec les statistiques anonymes ; le portail n'en garde que l'empreinte), l'**offre** choisie, la **langue** de la page et, pour « J'ai déjà une clé », la **clé** saisie. Jamais d'adresse IP de vos postes, de nom de machine, de courriel ni de donnée réseau. Une fois la box reliée, l'état est redemandé **une fois par jour**. Chaque envoi est visible, secrets masqués, dans **Système › Ce qui est envoyé**. **Base légale** : exécution du contrat (RGPD art. 6.1.b).

### Sources tierces téléchargées par le pare-feu

**Sources téléchargées.** Pour rester à jour, le pare-feu télécharge chaque jour des listes de menaces et des signatures chez leurs éditeurs (tableau ci-dessous). Il n'envoie rien sur votre réseau ni sur vos utilisateurs. L'éditeur voit seulement l'adresse publique de votre site, comme pour toute visite d'un site web. Exception : l'antivirus du courrier (ClamAV) ajoute un numéro aléatoire propre à l'installation.

Pour toutes les sources : une requête HTTPS, sans cookie, sans identifiant de box ni de client. Le serveur voit l'**adresse IP publique du site** et un User-Agent (nom du logiciel). **Base légale** pour chacune : intérêt légitime, sécurité du réseau (RGPD art. 6.1.f).

| Source | Qui, pays | Quand | Ce qui est envoyé | Couper |
|---|---|---|---|---|
| HaGeZi « TIF mini » (domaines malveillants) | dépôt GitHub (GitHub Inc., États-Unis) ; repli jsDelivr (CDN, Pologne / États-Unis, Cloudflare et Fastly) | chaque nuit (`ianpf-listes.timer`) | IP du site + User-Agent `IA-N Pare-feu-listes/1.0` | `sudo systemctl disable --now ianpf-listes.timer` (coupe aussi les 4 lignes suivantes ; les listes ne sont plus mises à jour) |
| dibdot DoH-IP-blocklists (serveurs DNS chiffrés) | GitHub (États-Unis) ; repli jsDelivr | idem | idem | idem |
| abuse.ch Feodo Tracker (serveurs de commande) | abuse.ch (Suisse, pays reconnu adéquat par l'UE) | idem | idem | idem |
| Spamhaus DROP (réseaux détournés) | The Spamhaus Project (Andorre / Royaume-Uni ; Royaume-Uni reconnu adéquat par l'UE) | idem | idem | idem |
| ET Open (règles Suricata) | Proofpoint Inc. (États-Unis), `rules.emergingthreats.net` | idem, par `suricata-update` | IP du site + User-Agent de suricata-update (versions de Suricata, du système, de Python, architecture) ; aucun identifiant de box | idem ; le jeu de règles embarqué reste actif |
| Signatures ClamAV (antivirus du courrier) | Cisco Talos (États-Unis), `database.clamav.net`, CDN Cloudflare (États-Unis) | plusieurs fois par jour (`clamav-freshclam`) | IP du site + User-Agent de freshclam (version, système, architecture) **+ un identifiant aléatoire propre à l'installation** (voir ci-dessous) | page « Boîtes mail », carte « Mises à jour de l'antivirus » : décocher « Mettre à jour les signatures de l'antivirus (ClamAV) » (code demandé) ; signatures alors figées, alerte au bout de 7 jours |
| DB-IP « IP to Country Lite » (blocage par pays) | DB-IP (France) | chaque mois, seulement si un pays est choisi | IP du site + User-Agent `IA-N Pare-feu-pays/1.0` | ne choisir aucun pays (§ 12) |
| UT1 (catégories web) | Université Toulouse Capitole (France) ; miroir GitHub (États-Unis) | seulement pour les catégories choisies | IP du site + User-Agent `IA-N Pare-feu-categories/1.0` | ne choisir aucune catégorie (§ 12) |
| Hub CrowdSec (scénarios, parseurs) | CrowdSec SAS (France), CDN du hub | chaque jour (`crowdsec-hubupdate.timer`), et une fois à l'installation (script du paquet CrowdSec : index du hub, mise à niveau des seuls éléments retenus, sans données) | IP du site + User-Agent de `cscli` (version de CrowdSec) | `sudo systemctl disable --now crowdsec-hubupdate.timer` ; le partage CrowdSec (CAPI) est une option à part, coupée par défaut |

**Résolveurs DNS amont.** Le DNS filtrant du pare-feu (Unbound) pose les questions DNS de votre réseau, celles qu'il ne bloque pas lui-même, à des résolveurs publics européens. Il le fait par adresse, avec vérification DNSSEC. Ces résolveurs voient les **noms demandés** et l'**adresse publique du site**, jamais l'adresse d'un poste. Ce sont DNS4EU, avec son filtrage « protection » (86.54.11.1, consortium européen, Union européenne), puis DNS.SB (185.222.222.222 et 45.11.45.11, xTom GmbH, Allemagne). Les noms en `.cloud`, dont le portail d'ElectroniSafe, passent par DNS4EU **sans filtrage** (86.54.11.100 et 86.54.11.200), puis par DNS.SB. Raison : le filtrage « protection » de DNS4EU bloquait à tort le portail (constat du 19/12/2026). Ces noms restent filtrés par la liste des menaces du pare-feu. Quad9 n'est plus utilisé : il refuse les requêtes venues de France. **Base légale** : intérêt légitime, sécurité du réseau (RGPD art. 6.1.f).
| Correctifs de sécurité (fichiers `SECURITE`, `SECURITE.sig` et archive désignée) | votre miroir (`MAJ_URL`), sinon GitHub Inc. (États-Unis), puis Codeberg e.V. (Allemagne) | toutes les 6 heures (`ianpf-maj-securite.timer`) | IP du site + User-Agent `IA-N-Pare-feu-securite/1` (archive : `IA-N-Pare-feu-maj/1`) | page Mises à jour, **Désactivé** (§ 11) |
| Paquets du système (Ubuntu, OISF, CrowdSec) | Canonical (Royaume-Uni), Launchpad, packagecloud (États-Unis) | mises à jour automatiques | IP du site + User-Agent d'apt (version d'apt, distribution) | voir `docs/SOURCES-PAQUETS.md` |

**Communauté CrowdSec (CAPI) : coupée par défaut.** Le paquet CrowdSec ne s'inscrit jamais seul : l'installation lui répond « non » à l'avance (réglage debconf `crowdsec/capi`). Si vous cochez « Partager les adresses des attaquants avec la communauté CrowdSec » (page **Réglages**, code demandé), le pare-feu s'inscrit auprès de **CrowdSec SAS (France)**, `api.crowdsec.net`, puis envoie pour chaque attaque bloquée : l'**adresse IP de l'attaquant**, l'**heure**, le **scénario** détecté et l'**identifiant de machine** créé à l'inscription. Rien sur vos machines ni sur vos utilisateurs. En échange, il reçoit la liste de blocage de la communauté. **Base légale** : intérêt légitime, sécurité du réseau et des communications (RGPD art. 6.1.f, considérant 49). **Couper** : décocher la case (code demandé) ; l'inscription reste sur le disque, plus rien ne part. La page « Ce qui est envoyé » le rappelle.

**Console CrowdSec (app.crowdsec.net) : non liée par défaut.** Page **Système > Sécurité** : si vous collez la clé d'enrôlement de **votre** compte CrowdSec et confirmez avec votre code, le pare-feu lance `cscli console enroll`. La Console exige le partage communautaire ci-dessus : s'il est coupé, la page l'explique et demande votre accord par une case non cochée par défaut, avant tout envoi. Une fois lié, le pare-feu envoie à **CrowdSec SAS (France)** son **identifiant de machine** et ses **alertes** (adresse IP de l'attaquant, scénario, heure) pour les montrer dans votre Console, et reçoit les listes de blocage de votre compte (gratuites ou payantes chez CrowdSec ; IA-N Pare-feu ne vend ni ne redistribue aucune liste de CrowdSec). Rien sur vos machines ni sur vos utilisateurs. **Base légale** : intérêt légitime, sécurité du réseau (art. 6.1.f, considérant 49). L'ouverture de la page ne contacte pas CrowdSec ; « Vérifier l'état » interroge seulement l'API locale. **La clé** n'est écrite ni sur disque ni dans un journal ; `cscli` ne l'accepte qu'en argument : elle figure dans sa ligne de commande pendant l'enrôlement (1 à 2 s), invisible pour l'interface (service sans droits, `ProtectProc=invisible`). **Délier** : bouton « Délier » (code demandé, `cscli console disable --all`) ; pour retirer la machine de votre compte, supprimez-la aussi dans la Console.

**ClamAV : un identifiant persistant part aux États-Unis.** Le programme de mise à jour de ClamAV (freshclam) envoie à Cisco, avec l'adresse IP du site, un **numéro aléatoire créé à l'installation** et conservé ensuite (fichier `freshclam.dat`). Ce numéro ne contient ni nom ni donnée de votre réseau, mais il reste le même d'une mise à jour à l'autre : c'est un **pseudonyme persistant** de votre pare-feu, transmis aux États-Unis. Pour l'éviter, coupez les mises à jour de l'antivirus : page « Boîtes mail », carte « Mises à jour de l'antivirus » : décocher « Mettre à jour les signatures de l'antivirus (ClamAV) » (code demandé) (réglage `/etc/ianpf/antivirus-maj`, action `antivirus_maj`). Plus aucun contact avec ClamAV. Conséquence : les signatures de l'antivirus restent figées, et une alerte vous prévient au bout de **7 jours** (« Signatures de l'antivirus anciennes », une fois par jour ; c'est le seuil auquel ClamAV lui-même signale une base de plus de 7 jours).

---

## 12. Filtrage web, pays, bande passante, boîtes mail

Ces quatre fonctions sont **coupées par défaut**. Elles sont toutes *Fonction récente*.

### 12.1 Filtrage web par catégories

Page **Protection › Filtrage web**. La box refuse de trouver l'adresse des sites des catégories choisies (adulte, jeux d'argent, réseaux sociaux…), toujours ou selon des horaires.

1. **Nouvelle politique** : nom, adresses des machines concernées (en mode pont), catégories (« Toujours » ou « Horaires »).
2. **Enregistrer la politique**.
3. Pour vérifier un site : bloc **« Ce site est-il bloqué ? »**.

![Filtrage web](captures/fr/22-filtrage-web.png)

Le journal nominatif (qui a visité quoi) est **désactivé par défaut**. Il demande une base légale et l'information des salariés.

### 12.2 Blocage par pays

Page **Protection › Blocage par pays**. Refuse les connexions venant de pays choisis, ou allant vers eux. Par défaut, rien n'est bloqué.

- Préréglage utile : **« VPN seulement depuis l'UE »**. Attention : un salarié en déplacement hors UE ne pourra plus se connecter.
- Ajoutez les fournisseurs et partenaires à la **liste blanche**.

![Blocage par pays](captures/fr/23-blocage-pays.png)

### 12.3 Priorité de bande passante

Page **Réseau › Bande passante**. Garde la connexion fluide quand elle est chargée : la visio reste nette pendant une sauvegarde.

1. Mesurez les débits réels de votre abonnement, priorité désactivée.
2. Saisissez-les dans **« Débits de l'abonnement »**.
3. Cochez **Activer**, puis **Enregistrer et appliquer**. La priorité se pose et se retire sans couper le réseau.

![Bande passante](captures/fr/24-bande-passante.png)

### 12.4 Nettoyeur de boîtes mail

Page **Protection › Boîtes mail**. La box range les arnaques dans un dossier **« IA-N : arnaques »**, sans jamais rien supprimer. Les 7 premiers jours, elle signale seulement.

1. **Relier une boîte mail**.
2. Méthode la plus simple : **IMAP + mot de passe d'application** (Gmail, Orange, Free, SFR, La Poste…).
3. Pour Outlook / Microsoft 365 : suivez le guide « Microsoft » de la page.

![Nettoyeur de boîtes mail](captures/fr/25-nettoyeur-mail.png)

L'analyse se fait **sur la box** : aucun contenu de message ne part ailleurs.

---

## 13. Désinstallation

1. Si le pont (ou le mode routeur) est actif, **remettez d'abord le câble de la box Internet directement dans le switch**. Sinon, la désinstallation est refusée pour ne pas couper le réseau.
2. Lancez : `sudo IANPF_CABLAGE_REMIS=oui /opt/ianpf/bin/ianpf-desinstaller`
    Les réglages et les données sont gardés.
3. Pour **tout effacer** aussi, ajoutez `--tout`.
4. Si la box distribuait les adresses (DHCP), **réactivez le DHCP de la box Internet**.

La désinstallation remet les configurations d'origine des services utilisés. Si les statistiques anonymes sont actives, un dernier message « désinstallation » est envoyé, sans donnée personnelle.

---

## 14. Dépannage

| Problème | Que faire |
|---|---|
| Plus d'Internet après le branchement | Remettez le câble de la box Internet directement dans le switch (10 secondes). Cherchez la cause ensuite, au calme. |
| Après une courte coupure d'Internet, les sites nouveaux ne s'ouvrent pas (0.4.0 à 0.4.3) | Sur la box : `sudo systemctl restart ianpf-unbound`. Internet revient aussitôt. La commande dure une dizaine de secondes, pendant lesquelles les noms ne sont plus filtrés par la box. Sans cela, l'attente est d'environ 15 minutes. Correction prévue en 0.4.4. |
| `ianpf-activer-pont` affiche « ÉCHEC » | L'ancienne configuration est déjà remise. Vérifiez que le câble de la box Internet est bien au **port 1**, puis relancez. |
| Les cartes ne sont pas dans le bon rôle | Corrigez `PORT_WAN`, `PORT_LAN`, `PORT_CAM`, `PORT_SRV` dans `/etc/ianpf/ianpf.conf`, puis relancez `ianpf-activer-pont`. |
| La page `https://…:8443` ne s'ouvre pas | Ouvrez-la depuis un PC du **réseau local**. Vérifiez l'adresse affichée sur l'écran de la box. |
| Code de mise en service perdu | Il reste affiché sur l'**écran de la box** tant que la mise en service n'est pas faite. |
| Connexion bloquée | Attendez 15 minutes. |
| Téléphone de double authentification perdu | Recréez le code avec la clé notée à l'étape 3 de la mise en service. |
| Feu orange ou rouge | Lisez « Que s'est-il passé ? » et suivez les actions recommandées. |
| « Protection en cours de démarrage » | Normal pendant quelques minutes après la mise en pont ou un redémarrage : la détection d'intrusion charge ses règles. Rien à faire, l'encadré disparaît seul. |
| « Une protection est arrêtée » | Redémarrez la box. Si cela continue, prévenez votre informaticien. Internet continue de fonctionner. |
| Un PC légitime est isolé à tort | Libérez-le, puis ajoutez son adresse aux « Adresses jamais isolées » ([section 10](#10-une-machine-est-isolée-que-faire)). |
| Les PC n'ont plus d'adresse (DHCP sur un serveur interne) | Un serveur DHCP non déclaré est bloqué. Ajoutez son adresse dans `SERVEURS_DHCP` de `/etc/ianpf/ianpf.conf`, puis `sudo systemctl restart ianpf-pare-feu`. |
| Un vieux VPN (PPTP, IPsec ancien) ne se connecte plus | Ajoutez `PROTOCOLES_PERMIS="gre"` (PPTP) ou `"esp"` (IPsec), puis `sudo systemctl restart ianpf-pare-feu`. Prévoyez de remplacer PPTP, qui n'est plus sûr. |
| Un autre sous-réseau interne n'a plus de réseau | Déclarez-le dans `RESEAUX_INTERNES`. |
| Le réveil réseau (Wake-on-LAN) ne marche plus | Ajoutez `ETHERTYPES_PERMIS="0x0842"`. |
| Un appareil n'a plus de réseau après avoir changé de port | Protection anti-usurpation : il repart seul au bout de 10 minutes au plus. |
| Réseau saturé, tout est lent | Vérifiez qu'aucun câble ne relie deux switchs branchés sur deux ports différents de la box (boucle). |
| Le VPN ne se connecte pas | Vérifiez la redirection du port **UDP 51820** sur la box Internet et l'adresse publique dans **VPN › Réglages**. |
| Le portail VPN (port 8445) ne s'ouvre pas | Il n'est joignable que depuis le bureau ou le VPN, jamais depuis Internet. |
| Un PC Windows a été isolé après la désinstallation de l'agent | Libérez-le, puis cliquez **Retirer ce poste** dans la page Postes Windows. |
| Page Sauvegardes : « disque pas prêt » | Renseignez `SAUVEGARDE_DISQUE`, puis lancez `ianpf-sauvegardes init --formater` (efface ce disque). |
| Mise à jour refusée | Vérifiez que l'archive et son `.sig` viennent de l'éditeur. Une version plus ancienne que celle installée est refusée. |
| La télévision ne marche plus après le passage du DHCP | Réactivez le DHCP de la box Internet, puis coupez celui de la box de sécurité. |

**Signaler une faille de sécurité** : `security@electronisafe.fr`.

---

## 15. Limites

Ce que le pare-feu ne fait pas, ou pas encore, dit franchement. Les chiffres viennent d'essais en laboratoire sur la 0.4.3 (23/12/2026, un passage par attaque).

- **Attaques web connues** : l'attaquant est banni, mais sa première requête peut atteindre la machine. Le contenu HTTPS n'est jamais inspecté.
- **Essais de mot de passe et balayages depuis Internet** : signalés, pas bloqués (25 essais SSH sur 25 sont arrivés). Pour l'accès à distance, utilisez le VPN et n'ouvrez pas ces ports.
- **Rançongiciel** : la machine est isolée après les premiers fichiers (25 sur 300 sur un partage). Sur un PC Windows, s'il commence par les sous-dossiers, l'agent le détecte sans l'arrêter (508 fichiers). Gardez une sauvegarde débranchée.
- **Fichiers téléchargés par le web** : la box ne les contrôle pas. Gardez Microsoft Defender actif.
- **Alertes par courriel** : elles ne partent pas en 0.4.3, et la box ne le signale pas. Consultez le tableau de bord.
- **Passerelle mail** : en 0.4.3, l'activer dans l'interface affiche une réussite, mais la messagerie n'est pas configurée. Ne dirigez pas votre courrier vers la box.
- **Inspection saturée ou arrêtée** : Internet continue sans inspection de contenu. Le filtrage reste actif.
- **Limite : usurpation d'adresse entre deux postes d'un même switch.** Deux appareils branchés sur le même switch, derrière le pare-feu, se parlent directement : ce trafic ne passe pas par le pare-feu, qui ne peut donc ni le voir ni l'arrêter. Un appareil malveillant peut ainsi se faire passer pour un autre auprès de ses voisins de switch (usurpation ARP). Remède : sur un switch administrable, activez l'**inspection ARP dynamique** (DAI, *Dynamic ARP Inspection*) et, si le switch le propose, le **DHCP snooping**.
- **Limite : mise à jour de sécurité du DNS filtrant.** Quand une mise à jour de sécurité du paquet unbound est installée, l'ancienne version reste active jusqu'au redémarrage du service. Après une mise à jour de paquets, le pare-feu relance lui-même les services concernés, un par un. Pour le DNS filtrant, ce serait, selon la mesure en cours, une relève sans coupure ou, à défaut, un redémarrage à 3 h du matin.

---

## 16. Glossaire

| Mot | Explication simple |
|---|---|
| **Box Internet** | La box de votre opérateur (Freebox, Livebox, Bbox, SFR Box…). |
| **Box de sécurité** | Le mini-PC avec IA-N Pare-feu. |
| **Pont transparent** | Mode où la box laisse passer le trafic comme un câble, en filtrant ce qui est dangereux, sans changer les adresses. |
| **Routeur** | Mode où la box crée un réseau séparé par port et fait elle-même la liaison avec Internet. |
| **Port** | Une prise Ethernet de la box. |
| **Switch** | Boîtier qui relie plusieurs câbles Ethernet entre eux. |
| **Zone** | Groupe de machines branchées sur un même port : PC, caméras, serveurs. |
| **Adresse IP** | Le numéro d'une machine sur le réseau, par exemple 192.168.1.20. |
| **DHCP** | Service qui donne automatiquement une adresse IP aux machines. |
| **Réservation** | Adresse IP toujours donnée à la même machine. |
| **DNS** | Service qui traduit un nom de site en adresse IP. La box s'en sert pour bloquer les sites dangereux. |
| **VPN** | Tunnel chiffré qui relie un appareil distant au réseau de l'entreprise. |
| **WireGuard** | Le logiciel de VPN utilisé par la box. |
| **QR code** | Carré à scanner avec le téléphone pour importer une configuration. |
| **Double authentification** | Connexion avec le mot de passe **et** un code à 6 chiffres donné par le téléphone. |
| **Empreinte du certificat** | Suite de caractères qui identifie votre box. La comparer évite de parler à une fausse box. |
| **Rançongiciel** | Logiciel malveillant qui chiffre les fichiers et demande une rançon. |
| **Isolement** | Coupure d'une machine du réseau par la box ; seule la box reste joignable. |
| **Fichier appât** | Faux document. Seul un rançongiciel a une raison de le modifier. |
| **Instantané** | Copie figée, en lecture seule, du partage de sauvegarde. |
| **Agent** | Petit programme installé sur un PC Windows, qui dialogue avec la box. |
| **Apprentissage** | Période où l'agent observe sans rien bloquer. |
| **GPO** | Stratégie de groupe Windows : déploie un réglage sur tous les PC d'un domaine. |
| **Intune** | Outil de Microsoft pour gérer les PC à distance. |
| **IMAP** | Méthode standard pour lire une boîte mail. |
| **Mode simple / Mode avancé** | Deux affichages de l'interface : l'essentiel, ou tous les réglages. |
| **Fonction récente** | Fonction écrite et essayée hors de la box, pas encore prouvée sur le banc d'essai complet. |

---

*IA-N Pare-feu — logiciel libre GPL-3.0-or-later, édité par ElectroniSafe SAS — https://electronisafe.cloud*
