# IA-N Pare-feu

**Français** · [English](README.en.md)

> Code source : https://github.com/ElectroniSafe/ia-n-pare-feu — logiciel libre (GPL-3.0), édité par ElectroniSafe SAS — https://electronisafe.cloud

<p align="center">
  <a href="https://github.com/ElectroniSafe/ia-n-pare-feu/releases/latest"><img alt="Version" src="https://img.shields.io/github/v/release/ElectroniSafe/ia-n-pare-feu?label=version&color=0b7a3e"></a>
  <a href="COPYING"><img alt="Licence GPL-3.0" src="https://img.shields.io/badge/licence-GPL--3.0-blue"></a>
  <img alt="Ubuntu 26.04 LTS" src="https://img.shields.io/badge/Ubuntu-26.04%20LTS-E95420?logo=ubuntu&logoColor=white">
  <img alt="Interface en 24 langues" src="https://img.shields.io/badge/interface-24%20langues-6f42c1">
  <img alt="Logiciel conçu en France" src="https://img.shields.io/badge/logiciel-con%C3%A7u%20en%20France-002395">
</p>

<p align="center">
  <a href="https://parefeu.electronisafe.cloud/">Site</a> ·
  <a href="https://youtu.be/J-Vck5hIB_Q">Vidéo de présentation</a> ·
  <a href="https://youtu.be/ZsU9y_kfpi4">Installation pas à pas (vidéo)</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="https://github.com/ElectroniSafe/ia-n-pare-feu/discussions">Discussions</a>
</p>

**IA-N Pare-feu protège le réseau d'une petite entreprise contre les attaques venues d'Internet : il est libre, gratuit (GPL-3.0) et conçu en France par ElectroniSafe.**

> 🌍 **Langues** : l'interface existe en 24 langues. Le **français** est la langue de référence ; les **23 autres langues sont des traductions automatiques, relues seulement en partie**. Les corrections par des locuteurs natifs sont les bienvenues : voir [CONTRIBUTING.md](CONTRIBUTING.md) (« Corriger une traduction »).

### 🛡️ Ce qu'il protège

- **Les rançongiciels** : un PC qui renomme en masse les fichiers d'un partage, à travers le pare-feu, est mis à l'écart du réseau. Les premiers fichiers sont déjà touchés : **25 sur 300** en laboratoire.
- **Les intrusions** : les attaques web connues sont repérées dans le trafic non chiffré, et leur auteur est banni. **La première requête peut atteindre la machine visée.**
- **Les sites dangereux** : les domaines connus pour l'hameçonnage ou les logiciels malveillants sont bloqués pour les appareils placés derrière le pare-feu.
- **Les pays** dont vous ne voulez pas recevoir de connexions.
- **Les PC compromis** : ils sont mis à l'écart sans couper le reste du réseau.
- **Les caméras** : branchées sur un port réseau à part, elles sont privées d'Internet et séparées des PC.
- **Le courrier** : la passerelle mail, facultative, refuse virus, pièces jointes piégées et faux expéditeurs. En 0.4.3, l'activer dans l'interface **ne suffit pas** (voir plus bas).
- **Vos fichiers** : ceux du partage de sauvegarde du pare-feu sont copiés toutes les 15 min, en lecture seule. Il faut un disque dédié.

### Ce qu'il n'arrête pas (0.4.3)

> ⚠️ **Debian 13 : n'utilisez pas la 0.4.3.** Son moteur d'inspection (Suricata) n'y démarre pas : la box n'inspecte rien (constaté au laboratoire le 24/12/2026). Installez-la sur **Ubuntu 26.04**. Correction prévue en 0.4.4.

> ⚠️ **Coupure d'Internet courte : jusqu'à 15 minutes sans nouveaux sites (0.4.0 à 0.4.3).** Mesuré au laboratoire le 25/12/2026 sur la 0.4.3 : après une coupure de 10 secondes, les sites déjà visités s'ouvrent, mais les noms jamais demandés échouent encore pendant près de 15 minutes. **Dépannage :** `sudo systemctl restart ianpf-unbound` sur la box. Internet revient aussitôt ; la commande dure une dizaine de secondes, pendant lesquelles les noms ne sont plus filtrés par la box. Correction prévue en 0.4.4.

> ⚠️ **Agent Windows : seuls Documents et Bureau sont surveillés (0.4.0 à 0.4.3).** L'agent surveille les dossiers Documents et Bureau de chaque utilisateur (OneDrive compris) et la racine des clés USB. Un rançongiciel qui chiffre un autre dossier du PC, par exemple Téléchargements ou `C:\Compta`, n'est ni signalé ni arrêté par l'agent : 505 documents perdus sur 505 dans Téléchargements, au laboratoire, le 25/12/2026, avec une version de développement qui surveille les mêmes dossiers. **En attendant :** rangez les documents de travail dans Documents ou sur le Bureau, et gardez une sauvegarde débranchée. Même dans ces dossiers, l'arrêt n'est pas garanti. Correction prévue en 0.4.4.

Attaques jouées en laboratoire le 23/12/2026 sur la version publiée, réglages d'origine, **un passage par attaque**. L'essai sur un PC Windows est à part, le même jour.

| Attaque | Résultat |
|---|---|
| Log4Shell, en HTTP non chiffré | attaquant banni, mais **la première requête a atteint la machine** |
| 25 essais de mot de passe SSH depuis Internet | signalés, **pas bloqués** : les 25 sont arrivés |
| Balayage de 300 ports depuis Internet | signalé, **pas bloqué** |
| Fichier de test antivirus (EICAR) téléchargé par le web, en HTTP et en HTTPS | **pas arrêté** : l'antivirus ne contrôle que le courrier |
| Rançongiciel simulé, 300 documents sur un partage | PC mis à l'écart après **25 fichiers touchés** |
| Même rançongiciel, mais les documents sont remplacés sous le même nom | **pas détecté** : 300 fichiers touchés sur 300 |
| Rançongiciel simulé sur un PC Windows avec l'agent, sous-dossiers d'abord | détecté, **pas arrêté** : 508 fichiers chiffrés |
| Demandes vers un domaine malveillant connu | bloquées, 4 sur 4 |
| Connexions IPv6 depuis Internet vers un PC | bloquées, 4 sur 4 |
| Fausse alerte : un petit programme sain lit une page web, 6 fois | **PC mis à l'écart à tort**, 5 lectures sur 6 perdues |

**Aussi en 0.4.3 : les alertes par courriel ne partent pas**, et le pare-feu ne le signale pas. Les corrections sont prévues en 0.4.4. Liste complète : [SECURITY.md](SECURITY.md#limites-connues).

### ⚙️ Ce qu'il fait, ce que vous pouvez faire

| | |
|---|---|
| 🌐 **Filtrage web** | par catégories et listes de domaines dangereux |
| 👥 **CrowdSec** | défense collaborative : les attaquants reconnus sont bannis |
| 🔎 **Suricata** | détection d'intrusion ; l'attaquant reconnu est banni ensuite |
| 🔐 **VPN** | WireGuard pour téléphones et portables, avec un QR code |
| 📶 **Bande passante** | priorité aux usages importants (QoS) |
| ✉️ **Courrier** | antivirus et filtre de la messagerie (activation incomplète en 0.4.3) |
| 💻 **Agent Windows** | surveille chaque PC et peut l'isoler |
| 🚦 **Deux modes** | simple (un feu tricolore) ou avancé (tous les réglages) |
| 🤖 **Assistant IA** | local de préférence ; il ne peut **jamais** couper une protection |
| 🌍 **24 langues** | toutes les langues de l'Union européenne |

### 🧩 Deux briques

| | Brique | Où | Comment l'installer |
|---|---|---|---|
| 🛡️ | **Le pare-feu central** (100 % Linux) | une petite box, un mini-PC ou un vieux PC sous Linux, placé entre la box Internet et le réseau de l'entreprise | **une seule commande** ; un assistant de configuration s'ouvre ensuite dans le navigateur |
| 💻 | **L'agent de protection** (facultatif) | chaque poste Windows de l'entreprise | depuis le menu **« Postes Windows »** du pare-feu, qui donne la commande à lancer sur le poste (un installateur `.msi` en double-clic est prévu, pas encore livré) |

```
   Internet
      │
 ┌────┴─────┐
 │ box      │   (votre box Internet, inchangée)
 │ Internet │
 └────┬─────┘
      │
 ┌────┴──────────────┐
 │ 🛡️ IA-N Pare-feu   │   filtre, détecte, bloque, sauvegarde
 └──┬──────┬──────┬──┘
    │      │      │
   PC 💻  PC 💻  caméras, serveurs, imprimantes…
 (agent) (agent)
```

Il se glisse entre la box Internet et le réseau **sans changer aucune adresse** (pont transparent).

### 🎬 En 30 secondes

![IA-N Pare-feu en 30 secondes](docs/video/ianpf-demo-0.4.0.gif)

[Vidéo MP4 (31 s, sous-titres français et anglais)](docs/video/ianpf-demo-0.4.0.mp4). Elle montre le journal réel d'une installation sur le banc d'essai, puis l'interface 0.4.0 installée, avec des données de démonstration.

| Tableau de bord | Que s'est-il passé ? |
|---|---|
| ![Tableau de bord](docs/captures/v3_fr_tableau.png) | ![Que s'est-il passé ?](docs/captures/v3_fr_recit.png) |
| **Postes Windows** | **Assistant de mise en service** |
| ![Postes Windows](docs/captures/v3_fr_postes.png) | ![Assistant](docs/captures/v3_fr_assistant.png) |

Autres captures : [Appareils](docs/captures/v3_fr_appareils.png) · [Sauvegardes](docs/captures/v3_fr_sauvegardes.png) · [Mises à jour](docs/captures/v3_fr_mises-a-jour.png) · [Assistant IA](docs/captures/v3_fr_ia.png)

**Vidéos (en français)** :

| Présentation | Installation pas à pas |
|---|---|
| [![Présentation d'IA-N Pare-feu](https://img.youtube.com/vi/J-Vck5hIB_Q/hqdefault.jpg)](https://youtu.be/J-Vck5hIB_Q) | [![Installation pas à pas](https://img.youtube.com/vi/ZsU9y_kfpi4/hqdefault.jpg)](https://youtu.be/ZsU9y_kfpi4) |

### 💶 Gratuit ou abonnement

| | Gratuit | Abonnement (facultatif) |
|---|:---:|:---:|
| Toutes les protections (pare-feu, intrusions, filtrage web, CrowdSec, VPN, courrier, anti-rançon, sauvegardes, agent Windows, assistant IA) | ✅ | ✅ |
| Correctifs de sécurité signés | ✅ automatiques (désactivables, à reporter) | ✅ automatiques |
| Versions de nouveautés | ✅ à la main (un bouton ou une commande) | ✅ automatiques |
| Licence signée par l'éditeur | — | ✅ |
| Console multi-sites (espace client) | — | ✅ |
| Sauvegarde chiffrée de la configuration par le portail (illisible pour lui) | — | ✅ |
| Alertes locales (ntfy sur le téléphone ; courriel : ne fonctionne pas en 0.4.3) | ✅ | ✅ |
| Alertes du portail sur le téléphone (application ntfy, serveur ElectroniSafe dans l'UE, courriel de secours) | — | ✅ |
| Espace client (licences, factures, réinstallation) | — | ✅ |
| Aide | communauté | communauté |
| Assistance à distance (à l'acte) | bientôt | bientôt |

**Aucune fonction de sécurité ne dépend de l'abonnement.** Il ajoute les mises à jour automatiques des versions de nouveautés, la sauvegarde par le portail, les alertes du portail et la console multi-sites. Les prix sont sur la page **[Tarifs](https://parefeu.electronisafe.cloud/)**.

### ⚡ Installation en une commande

Sur un PC sous Ubuntu 26.04 (testé), avec 2 ports réseau au moins :

```
V=0.4.3; F=FB434D1330D2090F4DFC6A4F6098CD9F21B1A258; git clone https://github.com/ElectroniSafe/ia-n-pare-feu.git && cd ia-n-pare-feu && gpg --import etc/cle-etiquettes-editeur.asc && git verify-tag --raw "v$V" 2>&1 | grep -qE "^\[GNUPG:\] VALIDSIG .* $F$" && git checkout --detach "v$V" && sudo ./install.sh --production
```

La commande importe la clé de l'éditeur livrée dans le dépôt et refuse de continuer si l'étiquette n'est pas signée **par la clé d'empreinte** `FB434D1330D2090F4DFC6A4F6098CD9F21B1A258` (empreinte du signataire réel, pas seulement sa présence dans le trousseau). Comparez cette empreinte avec celle publiée sur [parefeu.electronisafe.cloud](https://parefeu.electronisafe.cloud/). Rien ne change sur le réseau tant que vous n'activez pas le pont. Ouvrez ensuite l'adresse affichée : l'assistant vous guide. Détails plus bas, dans [Installation](#installation).

### 🔬 Sécurité et méthode

> **Statut : prototype prouvé sur banc, pas encore en production.**

- **Banc d'essai** : la version 0.4.3 (canal des correctifs de sécurité, agent Windows repris, affichages corrigés) a joué la **batterie d'essais complète** le 23/12/2026 : 107 séries, **0 échec** (2 337 contrôles). Ces séries vérifient le fonctionnement du logiciel ; elles ne prouvent pas qu'une attaque n'atteint pas sa cible : voir [Ce qu'il n'arrête pas](#ce-quil-narrête-pas-043). Le canal des correctifs a été essayé en 9 scénarios sur une machine virtuelle neuve au minimum documenté (2 processeurs, 4 Go), partie de la 0.4.2 publiée, sans aucune intervention : correctif signé installé seul ; refus d'une archive non signée, signée par une autre clé, plus ancienne ou modifiée d'un octet ; retour arrière automatique quand le contrôle de santé échoue, avec toutes les protections ensuite actives ; report et désactivation respectés ; alerte quand la source est injoignable. Sous charge, 4 installations automatiques sur 4 ont réussi. **Limite mesurée** : pendant une installation, la détection d'intrusion recharge ses règles et le trafic passe **77 à 103 s sans inspection de contenu** sur ce matériel chargé (le filtrage nftables reste actif ; 6 requêtes HTTPS sur 3 601 ont échoué, toutes pendant ces fenêtres). L'agent Windows a été rejoué dans une machine virtuelle Windows Server 2022 : installation modifiée refusée 5 fois sur 5, rançongiciel simulé arrêté 3 fois sur 3 quand il touche les appâts tôt ; quand il les atteint en dernier, il est détecté mais pas arrêté (limite décrite dans docs/PREUVES-POSTES-WINDOWS.md).
- **Banc d'essai (0.4.2)** : la version 0.4.2 (commentaires et documents reformulés, notices régénérées, sans changement de fonctionnement) a joué la **batterie d'essais complète** (105 séries, les 21 et 22/12/2026). 3 séries ont échoué pour des causes propres au banc : les minuteries réactivées par la mise à jour d'essai (arrêtées par la batterie), et un essai qui, sur une box installée, écrivait l'état de la détection hors de son dossier. Cet essai a été corrigé et les 2 séries touchées ont été rejouées une par une, sans échec. La mise à jour signée 0.4.1 → 0.4.2 a réussi au banc (version saine en 64 s) ; une archive signée par une autre clé ou modifiée d'un octet est refusée. Le 22/12/2026, la 0.4.2 publiée s'est installée en une commande sur une machine neuve (Ubuntu 26.04), pont activé, avec le parcours complet de l'assistant dans un vrai navigateur.
- **Banc d'essai (0.4.1)** : la version 0.4.1 a joué la **batterie d'essais complète** (104 séries, les 20 et 21/12/2026). 4 séries ont échoué pour des causes propres au banc (fichiers absents des copies d'essai, compte d'essai périmé) ; le banc a été corrigé et ces 4 séries ont été rejouées une par une, sans échec. La correction du faux « Protection en panne » est couverte par un nouvel essai, et les séries qu'elle touche ont été rejouées sur la version finale, sans échec. Le 21/12/2026, l'installation en une commande a réussi sur une machine neuve (Ubuntu 26.04), avec le parcours complet de l'assistant dans un vrai navigateur.
- **Banc d'essai (0.4.0)** : la version 0.4.0 a réussi sa **batterie d'essais complète** (104 séries, 0 échec, le 18/12/2026), puis une preuve de bout en bout avec le vrai portail d'abonnement (13 contrôles sur 13, le 19/12/2026) ; la batterie a été rejouée en entier les 19 et 20/12/2026, et les 18 séries touchées par les derniers changements ont été rejouées sur la version finale (0 échec). Une installation sur une machine neuve a ensuite révélé un défaut (la première mise en route des sauvegardes échouait) : il est corrigé, couvert par un nouvel essai, et les 9 séries concernées ont été rejouées le 20/12/2026 sans échec. Le banc est un réseau entièrement virtuel et isolé, sur un serveur de test, et aucun paquet n'est sorti vers Internet pendant ces essais.
- **Vrai navigateur** : chaque formulaire de l'interface installée a été essayé dans un vrai navigateur (737 essais sur 737).
- **Revue de sécurité** : une revue complète a été faite avant cette version. Ses corrections et les limites connues sont dans [SECURITY.md](SECURITY.md).
- **Mises à jour** : chaque version est signée par l'éditeur, et le pare-feu refuse toute archive modifiée.
- **Déploiement** : IA-N Pare-feu n'est encore installé chez aucun client.

### 🙋 Testeurs bienvenus

**Vous avez un vieux PC et une petite structure ? Essayez-le et dites-nous ce qui manque ou ce qui casse** (onglet *Issues*). Si le projet vous plaît, une ⭐ **Star** l'aide à se faire connaître, et **Watch** vous prévient des nouvelles versions.

### ⚖️ Et pfSense, OPNsense ?

pfSense CE et OPNsense sont d'excellents pare-feu libres, éprouvés depuis des années et portés par de grandes communautés. IA-N Pare-feu ne cherche pas à les remplacer partout : il vise la petite entreprise qui n'a personne pour administrer un pare-feu. Voici les différences, honnêtement (vérifiez toujours la documentation de chaque projet).

| | IA-N Pare-feu | pfSense CE / OPNsense |
|---|---|---|
| **Système** | s'installe sur Ubuntu 26.04, sur un PC existant | système dédié basé sur FreeBSD, installé à la place de l'existant |
| **Mise en place** | pont transparent par défaut : aucune adresse ne change | routeur par défaut ; un pont est possible, réglé à la main |
| **Pour qui** | une personne non technicienne : feu tricolore, récit « Que s'est-il passé ? », 24 langues | des administrateurs réseau : beaucoup plus de réglages |
| **Intrusions, défense collaborative** | Suricata et CrowdSec intégrés et réglés d'avance | Suricata intégré à OPNsense, en paquet sur pfSense ; CrowdSec en extension |
| **Rançongiciels** | mise à l'écart d'un PC qui renomme en masse les fichiers d'un partage, après les premiers fichiers touchés ; sauvegardes en lecture seule | pas de fonction équivalente intégrée, à notre connaissance |
| **Courrier** | passerelle Rspamd + ClamAV intégrée | extensions selon le produit |
| **Multi-WAN, haute disponibilité, VPN site à site** | non | oui |
| **Maturité** | première version publique (0.4.0), pas encore en production | des années en production, très grande base installée |
| **Licence** | GPL-3.0 | Apache 2.0 (pfSense CE), BSD 2 clauses (OPNsense) |

Si vous avez besoin de plusieurs accès Internet, de deux pare-feu en secours ou d'un réseau d'entreprise complexe, pfSense ou OPNsense sont aujourd'hui de meilleurs choix. Comparatif détaillé avec deux pare-feu commerciaux : [docs/COMPARATIF.md](docs/COMPARATIF.md).

### ❓ FAQ

<a id="faq"></a>

**C'est vraiment gratuit ?** Oui. Tout le logiciel est sous GPL-3.0, mises à jour de sécurité comprises. L'abonnement facultatif n'ajoute que du confort (mises à jour automatiques des versions de nouveautés, sauvegarde par le portail, alertes du portail, console multi-sites). Aucune protection n'est réservée aux abonnés.

**Quel matériel faut-il ?** Un PC sous Ubuntu 26.04 avec au moins 2 ports réseau et 4 Go de mémoire (8 Go avec le nettoyeur de courrier). Aucune carte graphique. Détails : [Matériel](#matériel).

**Puis-je l'essayer sans toucher à mon réseau ?** Oui : `install.sh --production` prépare tout **sans rien changer au réseau** ; le pont ne s'active que par une commande séparée, le jour du branchement.

**Et si le pare-feu tombe en panne ?** Remettez le câble de la box Internet directement dans le commutateur : le réseau refonctionne comme avant, en quelques secondes. À l'activation du pont, le pare-feu revient seul à l'ancienne configuration au bout de 2 minutes s'il ne retrouve pas la box.

**Est-ce que mes données partent quelque part ?** Non, sauf choix explicite. Les statistiques anonymes sont **désactivées par défaut** et la page « Ce qui est envoyé » de l'interface montre tout ce qui sort. Voir [Statistiques anonymes](#statistiques-anonymes--exactement-ce-qui-est-envoyé).

**Le pare-feu déchiffre-t-il le HTTPS ?** Non, c'est un choix volontaire (vie privée, pannes d'applications). Le trafic chiffré est inspecté pendant sa poignée de main ; menaces, pays, DNS et quarantaines restent appliqués à chaque paquet.

**Pourquoi Ubuntu et pas un système dédié ?** Pour s'appuyer sur les paquets d'Ubuntu et ses correctifs, sur un PC que vous avez déjà. Suricata, CrowdSec et Rspamd viennent des dépôts signés de leurs éditeurs ([docs/SOURCES-PAQUETS.md](docs/SOURCES-PAQUETS.md)).

**Qui est derrière ?** ElectroniSafe SAS, une petite société de Savoie qui installe des systèmes de sécurité. Logiciel conçu en France.

**Comment aider ?** Essayez-le, ouvrez une *Issue* pour ce qui casse, posez vos questions dans les *Discussions*, corrigez une traduction ([CONTRIBUTING.md](CONTRIBUTING.md)). Une ⭐ aide le projet à se faire connaître.

---

## En détail

- **Pare-feu** (nftables) en pont transparent à 4 ports : Internet, PC, caméras, serveurs. Les caméras sont privées d'Internet et séparées des PC. En IPv6, aucune connexion nouvelle venue d'Internet n'atteint le réseau local (PC, serveurs, caméras) : seules passent les réponses aux connexions ouvertes de l'intérieur, et ce que l'administrateur ouvre lui-même dans les règles. En IPv4, la box opérateur fait déjà ce travail (NAT) : seuls les ports qu'on y a redirigés arrivent.
- **Détection d'intrusion** (Suricata, règles ET Open + règles maison) et **défense collaborative** (CrowdSec). En 0.4.3, les règles **signalent** sans couper : une attaque grave venue d'Internet fait bannir son auteur (1 h par le pare-feu, 4 h par CrowdSec), pour la box comme pour les machines derrière elle, mais les premières requêtes peuvent passer.
- **Filtrage DNS** des domaines malveillants (Unbound, environ 135 000 domaines de listes publiques). Les questions DNS sont interceptées même si un PC change de résolveur. Le DNS chiffré est freiné : port 853 bloqué, `use-application-dns.net` et une vingtaine de serveurs DoH connus bloqués. Limite : un DoH joint directement par son adresse IP reste possible.
- **Passerelle mail** : virus (ClamAV), pièces jointes exécutables ou déguisées refusées, usurpation SPF / DKIM / DMARC (Rspamd). En 0.4.3, l'activer dans l'interface ne configure pas la messagerie : elle ne reçoit rien.
- **VPN** WireGuard pour téléphones et portables (QR code).
- **Anti-rançon** : une machine est **isolée** sur un indice **fort**, donc après les premiers fichiers touchés :
  - elle renomme en masse des fichiers d'un partage vers une extension inhabituelle ;
  - elle renomme ou chiffre un fichier appât ;
  - elle échange réellement (aller et retour) avec un serveur de commande confirmé.

  Les indices **faibles**, falsifiables (note de rançon, balayage du réseau, demande DNS ou contact vers une adresse de commande, écriture sur un appât), donnent d'abord une alerte ; **deux sortes différentes en 10 min** isolent la machine pour **4 h**.

  L'isolement se libère d'un clic. Il peut aussi être réglé sur « me prévenir seulement ».
  Pour qu'un attaquant ne puisse pas faire couper des machines saines avec de faux paquets : un isolement déclenché par une **signature seule** dure **4 h** (sans limite seulement si le serveur de commande est confirmé par la liste Feodo), il y a **au plus 3 isolements « faibles » en même temps**, et la passerelle comme le pare-feu ne peuvent **jamais** être mis en quarantaine par une réponse ARP mensongère.
- **Sauvegardes intouchables** : partage de sauvegarde sur le pare-feu, instantané en lecture seule toutes les 15 min, hors de portée du réseau ; « Versions précédentes » de Windows ; restauration en un clic ; purge gelée si un chiffrement massif est détecté, y compris un chiffrement **lent** (cumul sur 24 h : plus de 10 % des fichiers, à partir de 200 fichiers ; réglage `SAUVEGARDE_GEL_JOUR_POURCENT`).
- **Inventaire du réseau** : liste des appareils, nouvel appareil signalé, zone « objets » en un clic, vérification à la demande des mots de passe d'usine.
- **Assistant IA au choix** (IA locale recommandée, Mistral, Claude, ChatGPT ou autre), avec garde-fous codés dans le pare-feu : l'IA ne peut ni couper une protection, ni ouvrir un port, ni changer un réglage.
- **Interface simple en 24 langues** de l'UE : feu tricolore, page « Que s'est-il passé ? », page « Ce qui est envoyé ».
- **Mises à jour signées** (Ed25519), bascule A/B avec retour automatique, SBOM CycloneDX. **Correctifs de sécurité automatiques** sans abonnement (actifs par défaut, désactivables, à reporter de 24 h à 7 jours ; alerte si la vérification est impossible depuis 3 jours) : [docs/MISES-A-JOUR-SECURITE.md](docs/MISES-A-JOUR-SECURITE.md). Si la clé principale est perdue ou compromise, elle peut être révoquée et remplacée sur ordre signé par une **clé de secours** gardée hors ligne.

Le détail, face à Sophos XGS et Fortinet FortiGate : [docs/COMPARATIF.md](docs/COMPARATIF.md). **Notice pas à pas** (installation, VPN, agent Windows, sauvegardes, dépannage), avec captures : [docs/notice/NOTICE-fr.md](docs/notice/NOTICE-fr.md) ou en PDF : [docs/notice/NOTICE-fr.pdf](docs/notice/NOTICE-fr.pdf). En anglais : [docs/notice/NOTICE-en.md](docs/notice/NOTICE-en.md).

## Matériel

Aucun modèle de processeur n'est imposé : n'importe quel **PC x86-64** convient. Minimum **mesuré** sur le
banc (détail, méthode et limites : [docs/MATERIEL.md](docs/MATERIEL.md)) :

- **Processeur** : **2 cœurs x86-64 de 2010 ou plus récents**. Suricata (mode IPS, règles ET Open complètes) a
  **un fil d'inspection par cœur** : un cœur de 2010 (Xeon L5639, 2,13 GHz) inspecte en entier **≈ 0,12 Gb/s**, et le
  débit **monte avec les cœurs** (mesuré : 0,25 Gb/s avec 2 cœurs, 0,5 avec 4, 0,9 avec 12, **1,4 Gb/s avec 24 cœurs
  logiques**). Le trafic **chiffré** (HTTPS, SSH) n'est inspecté que pendant sa poignée de main, puis il est
  **contourné** (liste blanche, preuves et limites : [docs/MATERIEL.md § 4.3](docs/MATERIEL.md)) ; menaces, pays, DNS
  et quarantaines restent appliqués à chaque paquet. Au-delà de la capacité d'inspection, ou si Suricata
  s'arrête, le trafic **passe sans inspection de contenu** (le filtrage reste actif) ; un réglage strict le coupe à la place. Mini-PC Core i5 récent : **≈ 1 Gb/s inspecté en
  entier, estimé, non mesuré**. Aucune carte graphique n'est nécessaire.
- **Mémoire** : **4 Go** sans le nettoyeur mail, **8 Go** avec (mesuré : 2,6 Go utilisés par les services, tout
  actif ; 2,9 Go avec 13 catégories web).
- **Ports réseau** : **2 au minimum** (Internet + réseau local) ; **4 ou 8** pour séparer des zones (PC, caméras,
  serveurs, invités). Les cartes sont **détectées seules** à l'installation, dans l'ordre du système : 1re = Internet,
  2e = PC, 3e = caméras, 4e = serveurs. Si l'ordre ne convient pas, le corriger dans `/etc/ianpf/ianpf.conf`
  (`PORT_WAN`, `PORT_LAN`, `PORT_CAM`, `PORT_SRV`) avant d'activer le pont.
- **Exemples de matériel** : mini-PC Core i3/i5 à 2 ports 2,5 G (petit bureau) ; PC de bureau recyclé + carte
  réseau 4 ports (PME) ; serveur 8 ports (zones nombreuses).
- **Profils** : petit bureau (2 ports, 100 à 300 Mb/s) : couvert par la mesure dès 2 cœurs ; PME (4 ports, 1 Gb/s) :
  ≥ 1 Gb/s inspecté en entier **mesuré** avec 24 cœurs logiques de 2010 (1,4 Gb/s ; 0,9 avec 12), **estimé** sur 4 à 6
  cœurs récents ;
  plus gros (8 ports, 2,5 à 10 Gb/s) : à mesurer sur le matériel visé.
- **Système** : Ubuntu 26.04 LTS (testé). **Debian 13 : à ne pas utiliser avec la 0.4.3**, l'installateur l'accepte mais
  l'inspection n'y démarre pas. Ubuntu 24.04 est accepté par l'installateur, sans essai complet.
- **Sauvegardes intouchables** : un **disque dédié** (renseigné dans `SAUVEGARDE_DISQUE`). Sans lui, le module reste en attente.

## Installation

Dépôt public : **https://github.com/ElectroniSafe/ia-n-pare-feu**. Testé sur Ubuntu 26.04 :

```
V=0.4.3   # numéro de la version voulue (jamais lu dans l'arbre cloné)
F=FB434D1330D2090F4DFC6A4F6098CD9F21B1A258; git clone https://github.com/ElectroniSafe/ia-n-pare-feu.git && cd ia-n-pare-feu && gpg --import etc/cle-etiquettes-editeur.asc && git verify-tag --raw "v$V" 2>&1 | grep -qE "^\[GNUPG:\] VALIDSIG .* $F$" && git checkout --detach "v$V" && sudo ./install.sh --production   # prépare le pare-feu sans rien changer au réseau
sudo /opt/ianpf/bin/ianpf-activer-pont   # le jour du branchement (retour automatique en 2 min si échec)
```

- `install.sh` installe des paquets d'Ubuntu et des dépôts signés de Suricata, CrowdSec et Rspamd (aucun binaire redistribué) et prépare les services. En mode `--production`, **le pont n'est pas activé** : rien ne change sur le réseau. L'installation affiche à la fin le **code de mise en service** et l'empreinte du certificat, dans le terminal **et** sur l'écran de la machine du pare-feu.
- **Signature liée au code installé** : les commandes sont enchaînées par `&&` (une signature invalide arrête tout) et `git checkout --detach` place l'arbre EXACTEMENT sur l'étiquette vérifiée. En `--production`, `install.sh` le contrôle lui-même (`outils/verifier-arbre-signe.sh` : HEAD = étiquette `v<VERSION>` signée, aucun fichier modifié ou ajouté) et refuse sinon, sans rien toucher. La clé de l'éditeur doit être dans votre trousseau ; comparez son empreinte à celle publiée **hors du dépôt** (site electronisafe, notice papier). À la fin, l'installation affiche l'empreinte de la clé des versions qu'elle a posée : elle doit être identique à l'empreinte publiée.
- `--production` est **refusé sans la clé publique des versions** (`etc/cle-versions.pem`) : sans elle, le pare-feu ne pourrait jamais recevoir de correctif signé. Pour un simple essai : `sudo IANPF_SANS_CLE=oui IANPF_SANS_VERIFICATION=oui ./install.sh --production`.
- `sudo ./install.sh --banc` monte le **banc d'essai** isolé (réseaux virtuels, aucune carte physique touchée). Sans option, `install.sh` refuse : le mode banc n'est jamais pris par défaut.

## Branchement : le pont transparent

Le pare-feu se comporte comme un **câble intelligent** : tout passe, sauf ce qui est dangereux. Aucune adresse ne change, aucun réglage sur les PC ou les caméras.

```
 Box Internet ──câble── [port 1  PORT_WAN  INTERNET]
                         IA-N Pare-feu (pont br0, garde l'adresse qu'avait la carte Internet)
                        [port 2  PORT_LAN  PC]        ──câble── commutateur des PC
                        [port 3  PORT_CAM  CAMÉRAS]   ──câble── commutateur des caméras (facultatif)
                        [port 4  PORT_SRV  SERVEURS]  ──câble── serveurs, NAS, enregistreurs (facultatif)
```

- Les cartes de chaque port sont lues dans `/etc/ianpf/ianpf.conf`.
- Sans câble sur les ports 3 et 4 (ou sans 3e et 4e carte), tout reste sur le port 2 et fonctionne, simplement sans séparation caméras / PC / serveurs.
- **Ne jamais relier entre eux deux commutateurs branchés sur deux ports différents du pare-feu** : cela ferait une boucle. Le protocole anti-boucle (STP) est coupé sur le pont, et les trames STP venant des ports internes sont jetées, pour qu'un poste ne puisse pas faire bloquer un port du pare-feu.
- Seuls **IPv4, IPv6 et ARP** traversent le pare-feu. Pour un autre type de trame (par exemple `0x0842`, réveil réseau), l'ajouter dans `ETHERTYPES_PERMIS`. Les autres réglages réseau sont dans la [notice](docs/notice/NOTICE-fr.md).
- `ianpf-activer-pont` **revient tout seul à l'ancienne configuration au bout de 2 minutes** s'il ne retrouve pas la box Internet. En cas de réussite, il redémarre tous les services du pare-feu avec la nouvelle adresse et met à jour l'écran de la machine du pare-feu.
- **Retour arrière en 10 secondes** : remettre le câble de la box Internet directement dans le commutateur.

## Premier démarrage

1. Ouvrir `https://<adresse du pare-feu>:8443` depuis un PC du réseau local. L'administration est **fermée côté Internet**.
2. Comparer l'**empreinte du certificat** affichée par le navigateur avec celle affichée par le pare-feu.
3. Saisir le **code de mise en service** à usage unique (12 caractères). Il s'affiche à la fin de l'installation et sur l'écran de la machine du pare-feu, et il est effacé (y compris de l'écran) après la mise en service.
4. Choisir un **mot de passe** (12 caractères minimum).
5. Activer la **double authentification (TOTP)**, obligatoire : scanner le QR code avec FreeOTP, Aegis, Google Authenticator ou Microsoft Authenticator.
6. Choisir les **protections** : isolement automatique, caméras séparées ; statistiques anonymes **seulement si vous cochez la case** (non cochée par défaut).

**Il n'existe aucun mot de passe par défaut.**

## Statistiques anonymes : exactement ce qui est envoyé

**Désactivé par défaut.** Rien n'est envoyé tant que l'administrateur n'a pas coché la case « statistiques anonymes » (code exigé ; le choix est daté dans `STATS_CHOIX`). S'il la coche, le pare-feu envoie **une fois par jour** ces 8 champs, et **rien d'autre** :

```json
{
  "id": "uuid4 tiré au hasard, renouvelé tous les 13 mois",
  "evenement": "installation | actif | maj | desinstallation",
  "jour": "AAAA-MM-JJ",
  "version": "0.4.0",
  "langue": "fr",
  "offre": "gratuit | payant",
  "alertes_traitees": 12,
  "menaces_bloquees": 340
}
```

`alertes_traitees` et `menaces_bloquees` sont des **totaux depuis l'installation** (le serveur ne garde que la différence d'un jour à l'autre). `jour` est la date en temps universel (UTC).

- **Jamais** : adresse IP du réseau, adresse matérielle, nom de machine, nom de domaine, nom de fichier, numéro de licence, identité du client.
- L'identifiant **n'est lié ni à la machine, ni à la personne, ni à l'adresse**. Il sert seulement à compter les installations actives.
- L'adresse IP du pare-feu est vue au moment de l'envoi mais jamais enregistrée.
- Côté serveur (France) : Seuls des totaux par jour sont gardés, plus une empreinte salée de l'identifiant pour compter les installations actives. Tout est effacé au bout de 13 mois.
- **Changer d'avis** à tout moment : décocher (ou cocher) la case dans **Réglages** ou sur la page **Transparence** (« Ce qui est envoyé »), code exigé. Décocher **efface** aussi l'identifiant et le journal des envois gardés sur le pare-feu (un refus écrit à la main dans `ianpf.conf` est nettoyé au passage suivant, et à toute mise à jour) ; un nouvel accord tire un nouvel identifiant, compté par le serveur comme une nouvelle installation.
- Pour voir le message avant envoi : `sudo python3 /opt/ianpf/agent/ianpf_stats.py apercu`.
- Le code est court et lisible : `agent/ianpf_stats.py`.

**Pourquoi une case à cocher.** Rien ne part sans le choix explicite de l'administrateur : même anonymes, les compteurs ne sont envoyés que s'il les accepte, et il peut changer d'avis à tout moment.

## Sécurité

- **Administration** : code de mise en service à usage unique, mot de passe haché (scrypt), double authentification obligatoire, verrouillage d'une adresse après 5 échecs (15 min, puis 30 min, 1 h… jusqu'à 4 h en cas de récidive), compte verrouillé après 10 mots de passe faux ou 5 seconds facteurs faux toutes adresses confondues (dernier recours : 300 échecs en 15 min) **sauf pour l'accès de secours** — console de la box, postes d'administration déclarés (« Ajouter mon poste ») et adresses des connexions réussies des 30 derniers jours —, motif « trop d'essais, X min » affiché, déblocage et compte oublié en console : `sudo /opt/ianpf/bin/ianpf-secours deverrouiller` ou `reinitialiser` (nouveau code de mise en service, toutes les sessions fermées), HTTPS avec certificat propre au pare-feu, port 8443 fermé côté Internet, aucun script dans les pages.
- **Séparation des privilèges** : l'interface tourne **sans droits root**, sous un compte dédié (`ianpf-ui`). Ce qui exige root passe par un petit service (`ianpf-action`) qui n'accepte qu'une **liste fermée** d'actions, chacune vérifiée. Suricata abandonne lui aussi les droits root après son démarrage (compte `ianpf-suricata`).
- **Vie privée** : rien n'est déchiffré ; les questions DNS ne sont pas journalisées (seulement les blocages) ; journaux gardés 30 jours au plus ; alertes par courriel désactivées par défaut. La page « Ce qui est envoyé » de chaque pare-feu montre tout ce qui sort.
- **Audit** : trois relectures offensives indépendantes ont été faites (interface web, assistant IA, réseau et scripts), puis un audit de sécurité contradictoire pour la 0.4.0. Les failles trouvées ont été corrigées dans cette version.

### Signaler une faille

`security@electronisafe.fr`. Voir aussi `/.well-known/security.txt` et la page « Politique de sécurité » de chaque pare-feu.

Première réponse sous 5 jours ouvrés. Divulgation coordonnée ; aucune poursuite contre une recherche de bonne foi. Il n'y a pas de prime.

## CrowdSec : comment le pare-feu s'en sert (et ce que nous ne vendons pas)

« CrowdSec », « CrowdSec Console » et « Hub » (CrowdSec Hub) sont des marques de leur titulaire, CrowdSec SAS (France), citées ici pour décrire une compatibilité. IA-N Pare-feu n'est ni affilié à CrowdSec SAS ni approuvé par elle.

- **API locale (LAPI).** Le moteur CrowdSec tourne sur le pare-feu et lit ses journaux (alertes Suricata, SSH…). Ses décisions (« bannir cette adresse ») sont rangées par son API locale, qui n'écoute que sur le pare-feu (dans l'espace réseau de la box quand il y en a un). L'interface ne lui parle jamais directement : elle passe par le service d'actions root, qui lance `cscli` (lire les décisions, lever un bannissement, lier la Console).
- **Videur nftables** (`crowdsec-firewall-bouncer-nftables`). Il lit les décisions de l'API locale et les pose dans des ensembles nft (IPv4 et IPv6) que le pare-feu consulte : une adresse bannie est jetée, pour le pare-feu comme pour les machines derrière lui. Une garde (`agent/ianpf_listes_protegees.py`) retire toute décision qui viserait une adresse protégée (passerelle, DNS amont, réseau local, portail…) et l'écrit au journal.
- **CAPI (communauté CrowdSec) : coupée par défaut.** Le paquet ne s'inscrit jamais seul (réglage debconf). Si l'administrateur coche « Partager avec la communauté CrowdSec » (Réglages, code demandé), le pare-feu s'inscrit chez CrowdSec SAS, envoie pour chaque attaque l'adresse IP de l'attaquant, le scénario, l'heure et l'identifiant de machine, et reçoit la liste communautaire. Décocher coupe l'envoi et purge les décisions reçues (`bin/ianpf-crowdsec-capi`).
- **Console CrowdSec : liée par VOTRE clé.** Page Système > Sécurité : vous collez la clé d'enrôlement de votre compte app.crowdsec.net, et le pare-feu lance `cscli console enroll`. La Console exige la CAPI : si elle est coupée, la page l'explique et demande votre accord (case non cochée par défaut) et votre code avant tout envoi. Les listes de blocage de votre compte, gratuites ou payantes chez CrowdSec, arrivent ensuite d'elles-mêmes par l'API locale. « Délier » lance `cscli console disable --all`. La clé n'est écrite ni sur disque ni dans un journal, et l'ouverture de la page ne contacte pas CrowdSec (`bin/ianpf-crowdsec-console`).
- **Hub CrowdSec.** Les scénarios et analyseurs viennent du Hub (index téléchargé par le paquet ; détail et coupure : notice § 11).

**Installateurs :** relier les pare-feu de vos clients à VOTRE compte de Console CrowdSec suppose une offre CrowdSec qui autorise l'usage pour le compte de tiers (selon https://app.crowdsec.net/pricing, l'offre gratuite « Community » ne le permet pas). Chaque client peut aussi lier son pare-feu à son propre compte.

**Nous ne vendons ni ne redistribuons les listes de CrowdSec.** La liste communautaire et les listes de votre compte viennent directement de CrowdSec, selon votre compte et vos conditions chez CrowdSec ; un abonnement à leurs listes se règle chez CrowdSec. L'abonnement facultatif d'ElectroniSafe décrit ci-dessous ne contient aucune liste CrowdSec.

## Gratuit, et un abonnement facultatif

Le logiciel complet **et ses mises à jour de sécurité** sont gratuits pour tous, avec les alertes locales (ntfy ; le courriel ne fonctionne pas en 0.4.3) et les sauvegardes locales. Depuis la 0.4.3, les **correctifs de sécurité s'installent seuls**, sans abonnement (désactivables et à reporter : [docs/MISES-A-JOUR-SECURITE.md](docs/MISES-A-JOUR-SECURITE.md)) ; les versions de nouveautés s'installent à la main, avec une commande ou un bouton.

ElectroniSafe vend un **abonnement facultatif** (mensuel, 1 an ou 2 ans), payé par Stripe depuis la page Abonnement du pare-feu (tarifs affichés dans cette page) :
- mises à jour automatiques des versions de nouveautés ;
- sauvegarde chiffrée de la configuration par le portail, qui ne peut pas la lire (AES-GCM, clé tirée du code de récupération montré une fois à la liaison ; datée et authentifiée : une sauvegarde plus ancienne que la dernière envoyée est refusée ; 7 sauvegardes gardées au plus, effacées après 30 jours et à la déliaison ; elle ne contient ni le compte administrateur, ni les clés des versions, ni les accès VPN, à recréer après une restauration) ;
- alertes du portail sur le téléphone : notification dans l'application gratuite ntfy, reliée au serveur ntfy d'ElectroniSafe hébergé dans l'UE (rien à régler sur le pare-feu), et courriel de secours facultatif ; événements critiques seulement, 20 par heure au plus, gardés 30 jours ;
- console multi-sites dans l'espace client : état de chaque pare-feu relié, nom du site, dernier rapport.

Une option n'agit que si le portail la propose **et** si l'administrateur l'accepte sur le pare-feu. À l'expiration ou à la résiliation, seules ces options s'arrêtent : la protection reste identique.

L'**espace client** (`https://portail.electronisafe.cloud/pare-feu/espace/`, compte créé à l'achat, double authentification obligatoire) regroupe les licences, la résiliation et le renouvellement, la libération pour réinstallation, les factures, les sauvegardes, les alertes, la console et le compte (mot de passe, export, suppression).

**L'abonnement n'inclut pas de support** : l'aide passe par la communauté, comme pour la version gratuite ; l'assistance à distance payante sera vendue à part (bientôt). **Aucune fonction de sécurité n'en dépend.** Le connecteur est désactivé par défaut et son code est ici, sous GPL.

## Licence

GPL-3.0-or-later : avis dans `LICENCE`, texte complet dans `COPYING`. Les briques utilisées (Suricata, nftables, Unbound, Rspamd, ClamAV, CrowdSec, Samba…) gardent leurs propres licences. Elles sont installées depuis les dépôts d'Ubuntu ou les dépôts signés de leurs éditeurs, et aucun binaire de ces briques n'est redistribué.

Exception : le jeu de règles de secours `regles/reference-et-open.rules` est un extrait d'Emerging Threats Open (sids 2000000 à 2799999), © 2003-2026 Emerging Threats, redistribué sous licence BSD : texte dans `regles/LICENCE-ET-OPEN.txt`.

### Sources de données et licences

Chaque pare-feu télécharge lui-même ces données à la source ; ni le dépôt (sauf l'extrait ET Open ci-dessus) ni l'abonnement ne les redistribuent.

- Domaines malveillants : HaGeZi DNS Blocklists, Threat Intelligence Feeds (GPL-3.0) — https://github.com/hagezi/dns-blocklists
- Serveurs de commande : Feodo Tracker, abuse.ch — https://feodotracker.abuse.ch/
- Résolveurs DNS chiffrés (option) : DoH-IP-blocklists, Dirk Brenken (GPL-3.0) — https://github.com/dibdot/DoH-IP-blocklists
- Pays (option) : IP Geolocation by DB-IP (CC BY 4.0) — https://db-ip.com
- Catégories web (option) : listes noires UT1, Université Toulouse Capitole, Fabrice Prigent (CC BY-SA 4.0) — https://dsi.ut-capitole.fr/blacklists/ ; modifiées : domaines seuls, normalisés, convertis en zone RPZ
- Règles d'intrusion : Emerging Threats Open (BSD) — https://rules.emergingthreats.net/
- Signatures antivirus : ClamAV (Cisco Talos) — https://www.clamav.net/

IA-N Pare-feu n'est affilié à aucun de ces éditeurs ni approuvé par eux.

---

## English summary

IA-N Pare-feu is a **free and open-source firewall** (GPL-3.0-or-later) designed in France by ElectroniSafe. It sits as a **transparent bridge** between the Internet router and the LAN, so no IP address changes. It provides:
- a zone firewall, intrusion detection (Suricata; a recognised attacker is banned, but the first request can get through), DNS filtering, a mail gateway and a WireGuard VPN;
- isolation of a machine that mass-renames files on a share, after the first files are hit, with no agent on the PCs;
- immutable 15-minute backup snapshots and a network inventory;
- an optional AI assistant with hard-coded guardrails;
- a 24-language admin UI and signed A/B updates.

**Status: prototype proven on an isolated test bench, not yet in production. Version 0.4.0 passed its full test suite (104 series, 0 failures) and a real-browser test of every form (737/737).** Hardware: any x86-64 firewall, no CPU model required. Measured minimum: 2 x86-64 cores from 2010 or later, 4 GB RAM (8 GB with the mail cleaner), 2 network ports (4 or 8 for zones); one inspection thread per core: a 2010 core fully inspects about 0.12 Gb/s, 1.4 Gb/s measured with 24 logical cores; encrypted traffic (HTTPS, SSH) is inspected during its handshake only (details: docs/MATERIEL.md). The admin UI runs without root privileges.

Install: `sudo ./install.sh --production` (refused without the release public key, `etc/cle-versions.pem`), then `sudo /opt/ianpf/bin/ianpf-activer-pont` (automatic rollback after 2 minutes on failure). First login uses a one-time code shown in the terminal and on the firewall machine's screen, then mandatory TOTP.

**Anonymous statistics**: off by default. Nothing is sent unless the administrator ticks the box (code required, choice dated in `STATS_CHOIX`). Then, once a day, only the 8 fields shown above are sent: a random ID rotated every 13 months and no personal data. The firewall's IP address is seen when sending but never recorded. Change your mind at any time in Settings or on the Transparency page.

The software and its security updates are free. An optional subscription (prices shown on the Subscription page) adds automatic updates, an encrypted configuration backup the portal cannot read, portal alerts on the phone and a multi-site console, **without support** (paid remote support: coming soon, sold separately).

Report vulnerabilities to `security@electronisafe.fr`.
