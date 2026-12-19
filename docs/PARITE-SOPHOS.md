# IA-N Pare-feu face à Sophos Firewall (XGS) : parité fonction par fonction

*Document de travail interne, rédigé le 7 décembre 2026. Rien n'est publié.*

Ce document dresse l'**inventaire complet** des fonctions de Sophos Firewall (logiciel SFOS v22, appareils XGS), avec la **licence Sophos** qui les ouvre. En face, il donne l'**état réel** d'IA-N Pare-feu 0.4.0. Il complète [COMPARATIF.md](COMPARATIF.md), qui reste la version courte et publique.

**Règles suivies**
- Côté Sophos, une fonction n'est notée que si une **page officielle Sophos** la décrit (liste des sources en fin de document, consultées le 07/12/2026). La source principale est la *Sophos Firewall Feature List* datée du **25/11/2026**. Son tableau « Features by Subscription Summary » (page 11) dit quelle licence ouvre chaque fonction.
- Côté IA-N, « oui » veut dire **présent dans le dépôt** `C:\IA-N-Parefeu` (vérifié dans le code le 07/12/2026). Cela ne veut pas dire « prouvé chez un client » : rien n'est encore déployé chez un client.
- Aucun prix Sophos n'est donné : il dépend du modèle, de la durée et du revendeur.

---

## 0. Les licences Sophos en bref

D'après la Feature List du 25/11/2026 et la page « How to buy » :

| Licence Sophos | Ce qu'elle ouvre (résumé) |
|---|---|
| **Base License** | Obligatoire. Incluse à l'achat d'un appareil, matériel ou virtuel. Couvre l'administration (haute disponibilité comprise), le pare-feu, le réseau et le routage, le SD-WAN, la QoS de base, le wifi, l'authentification, l'API REST, le portail utilisateur, les VPN IPsec et SSL, le RED site à site, le client Sophos Connect et les rapports sur l'appareil. **Sans contrat de support, pas de mises à jour du micrologiciel**, ni de console Sophos Fusion, ni de passerelle ZTNA. |
| **Network Protection** | IPS, Active Threat Response avec les flux Sophos X-Ops, Security Heartbeat, gestion des SD-RED, VPN sans client (HTML5). |
| **Web Protection** | Filtrage web (92 catégories), contrôle applicatif, Synchronized Application Control, visibilité des applications cloud, QoS par application et par catégorie web. |
| **DNS Protection** | DNS filtrant hébergé dans le cloud de Sophos, avec catégories. Uniquement dans les offres groupées Xstream. |
| **« Bundle Only Features »** | Flux MDR/XDR, flux de menaces tiers, NDR Essentials. Uniquement dans les offres Xstream. |
| **Zero-Day Protection** (ex-Sandstorm) | Bac à sable dynamique dans le cloud et analyse des fichiers par apprentissage automatique. |
| **Central Orchestration** | Orchestration SD-WAN et VPN multi-sites, 30 jours de rapports dans le cloud, connecteur vers le lac de données MDR/XDR. |
| **Email Protection** | Relais de messagerie (MTA), antispam, quarantaine, chiffrement SPX, DLP. Absent des XGS 87/88. |
| **Web Server Protection** | Pare-feu applicatif web (WAF) et mandataire inverse. |
| **Workspace Protection** (vendu par utilisateur) | Sophos ZTNA, Protected Browser, DNS pour postes, Email Monitoring System. A remplacé l'offre « Sophos ZTNA » seule. |
| **Offres groupées** | **Standard** = Network + Web Protection + Enhanced Support. **Xstream Protection** = Standard + DNS Protection, fonctions réservées aux offres groupées, Zero-Day et Central Orchestration. **Xstream Plus** = Xstream Protection + Workspace Protection + rapports sur 1 an + Enhanced Plus Support. |
| **Enhanced / Enhanced Plus Support** | Support 24 h/24, mises à jour du micrologiciel, échange anticipé du matériel. |
| **Sophos MDR** | Surveillance humaine 24 h/24 : un **service séparé** de l'équipe Sophos, qui n'est pas une licence du pare-feu. Le pare-feu s'y raccorde par les flux MDR/XDR. |

Légende de la colonne IA-N :
- **oui** : présent dans le code ;
- **partiel** : présent, avec la limite dite dans la colonne ;
- **en cours** : brique en développement (mode routeur, règles lisibles, VPN utilisateurs et site à site, agent pour postes Windows) ;
- **prévu (outil)** : faisable en libre, avec l'outil envisagé ;
- **non** : avec la raison.

Sources : les **[Sx]** renvoient à la liste en fin de document.

---

## 1. Tableau fonction par fonction

### 1.1 Administration générale et sécurité de l'appareil

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Interface web avec tableau de bord à feu tricolore | Base | S1 | **oui** : feu tricolore, récit « Que s'est-il passé ? » |
| Double authentification (mot de passe à usage unique) pour l'administration, le portail, les VPN et le WAF | Base | S1 | **partiel** : TOTP obligatoire pour l'administration. Pas encore pour les VPN (WireGuard s'appuie sur des clés). La clé d'accès (passkey) est à faire. |
| Administration par rôles, connexion unique Entra ID | Base | S1 | **non** pour l'instant : un seul compte administrateur. **prévu (maison)** : rôles lecture seule et administrateur. |
| Interface en ligne de commande accessible depuis l'interface web | Base | S1 | **non** : accès SSH standard d'Ubuntu, volontairement hors de l'interface web. |
| Mises à jour du micrologiciel en SSL avec certificat épinglé | Base, avec support | S1 | **oui** : signées Ed25519, bascule A/B, retour automatique, SBOM, clé de secours. Gratuites, **sans contrat**. |
| Correctifs à chaud automatiques (« zero-touch hotfix ») | Base (Secure by Design) | S1 | **partiel** : automatiques avec l'abonnement facultatif, sinon un bouton. |
| Suivi des changements de configuration | Base | S1 | **partiel** : les actions du pare-feu sont journalisées (`ianpf-action`). Pas de comparaison de configurations. **prévu (maison, git local de `/etc/ianpf`)**. |
| Sauvegarde et restauration de la configuration (locale, FTP, courriel, planifiée) | Base | S1 | **partiel** : sauvegarde de configuration chiffrée et datée par le portail avec l'abonnement facultatif (illisible pour le portail, 7 gardées au plus, 30 jours), boutons Sauvegarder / Restaurer de la page Abonnement. **prévu** : export local à la demande. |
| Contrôle d'accès à l'administration par zone | Base | S1, S11 | **oui** : port 8443 fermé côté Internet, écoute locale seulement. |
| Bilan de santé de la configuration (Firewall Health Check) | Base (Secure by Design) | S1 | **prévu (maison)** : page « bilan » qui compare les réglages aux bonnes pratiques. |
| Surveillance d'intégrité de l'appareil par Sophos (capteur XDR) | Base (Secure by Design) | S1 | **non** sous cette forme : pas de télésurveillance par l'éditeur, par choix (vie privée). **prévu (AIDE, GPL-2.0, ou empreintes maison)** : contrôle d'intégrité local. |
| Noyau durci, conteneurisation des portails | Base | S1 | **partiel** : interface sans droits root, actions root par liste fermée, Suricata sans root, bac à sable systemd. Le noyau est celui d'Ubuntu. |
| Simulateur de règles (tester une règle par utilisateur, adresse et heure) | Base | S1 | **prévu (maison, `nft` trace)**, avec les règles lisibles en cours. |
| Assistant de mise en service | Base | S1 | **oui** : code de mise en service à usage unique, empreinte du certificat, TOTP, choix des protections. |
| Licences gérées en ligne (MySophos) | Base | S1 | **sans objet** : il n'y a pas de licence. |

### 1.2 Pare-feu, règles, objets, NAT

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Pare-feu à états, par zones (LAN, WAN, DMZ, LOCAL, VPN, Wi-Fi, zones personnalisées) | Base | S1, S4 | **oui** : nftables, 4 zones (Internet, PC, caméras, serveurs). Caméras privées d'Internet. |
| Règles par utilisateur, groupe, horaire ou réseau ; horaires d'accès | Base | S1, S22 | **en cours** : règles lisibles source / destination / service / horaire. Règles par utilisateur : voir 1.9. |
| Modèle de règles unifié (pare-feu, NAT et TLS sur un seul écran), groupes de règles | Base | S1, S13 | **en cours** : écran de règles lisibles. |
| Objets réutilisables (réseaux, services, hôtes, périodes) | Base | S1 | **en cours**, avec les règles lisibles. |
| NAT : masquage, NAT source, NAT destination (redirection de ports), boucle locale | Base | S1, S13 | **en cours** : en pont transparent, la box Internet fait le NAT. En mode routeur (en cours), masquage et redirections. |
| Protection contre les inondations : DoS, DDoS, balayage de ports | Base | S1, S19 | **partiel** : balayage détecté (seuils `SEUIL_BALAYAGE_*`), règles Suricata, CrowdSec. Pas d'anti-DDoS volumétrique : aucun pare-feu de PME ne tient un DDoS de lien. |
| Usurpation (spoof), faux DHCP, ARP mensonger | Base (DoS & spoof protection) | S19 | **oui** : faux serveurs DHCP, usurpation ARP et trames STP forgées bloqués sur les ports internes. |
| Blocage par pays (géo-IP) | Base | S1 | **prévu (nftables + base DB-IP Lite, CC BY 4.0)**. |
| Bloquer les tunnels et protocoles non inspectés | (implicite) | — | **oui** : GRE, ESP, AH et 6in4 refusés vers et depuis Internet ; seuls IPv4, IPv6 et ARP traversent. |
| Accélération FastPath du trafic de confiance | Base (Xstream) | S1 | **non** : accélération matérielle propre à Sophos. Le *flowtable* de nftables (GPL) offre un délestage logiciel, **prévu** après mesure de débit. |

### 1.3 Réseau, interfaces, VLAN, agrégation

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Mode pont (bridge) transparent, avec STP | Base | S1, S5 | **oui** : mode par défaut, retour automatique en 2 min. STP volontairement coupé et trames STP internes jetées. |
| Mode routeur (passerelle) | Base | S1 | **en cours** : routeur port par port, DHCP par zone. |
| VLAN (étiquetage, DHCP par VLAN, VLAN sur pont) | Base | S1, S5 | **prévu (ip-link + nftables)**, dans la suite du mode routeur. Aujourd'hui, les trames VLAN sont **refusées**, parce qu'elles contourneraient le filtrage. |
| Agrégation de liens 802.3ad (LAG) | Base | S1, S5 | **prévu (bonding du noyau Linux, netplan)**. |
| Alias d'adresses, trames géantes (jumbo), renommage des interfaces | Base | S1, S5 | **prévu (netplan)**. Peu demandé en PME. |
| Mode écoute passive (TAP / discover) | Base | S5 | **prévu (Suricata en écoute sur un port miroir)**. Facile, utile en démonstration. |
| DNS, DHCP, NTP complets | Base | S1, S4 | **partiel** : DNS filtrant (Unbound) ; garde contre les faux DHCP. Serveur DHCP par zone **en cours**. NTP : celui d'Ubuntu (systemd-timesyncd). |
| DNS dynamique (DDNS) | Base | S1, S4 | **prévu (ddclient, GPL-2.0+)**. Utile pour le VPN derrière une adresse IP variable. |
| IPv6 (annonces de routeur, délégation de préfixe, tunnels 6in4, 6to4, 6rd) | Base | S1, S4 | **partiel** : IPv6 filtré en pont (aucune connexion nouvelle depuis Internet). Annonces de routeur et délégation de préfixe **prévues** avec le mode routeur. Tunnels 6in4 : **refusés** volontairement. |
| Voisins ARP / NDP | Base | S4 | **oui** : inventaire et garde ARP. |
| Accès Internet cellulaire (4G/5G, WWAN) | Base (matériel) | S1, S4 | **prévu (ModemManager, GPL-2.0+)**, comme lien de secours en mode routeur. Pas sur le matériel livré. |
| Tunnels IP | Base | S4 | **prévu (ip-link)**, avec le mode routeur. |

### 1.4 Routage et SD-WAN

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Routes statiques, ECMP, route « trou noir » | Base | S1, S6 | **prévu (iproute2)**, avec le mode routeur. |
| Routage dynamique BGP, OSPF / OSPFv3, RIP | Base | S1, S6 | **prévu (FRRouting, GPL-2.0+)**. Rarement utile en PME : priorité basse. |
| Multidiffusion PIM-SM, IGMP snooping | Base | S1, S6 | **prévu (FRRouting pimd ; IGMP snooping du pont Linux)**. Priorité basse. |
| Mandataire amont (upstream proxy) | Base | S6 | **non** : pas de mandataire web, puisqu'il n'y a pas d'inspection TLS. |
| Gestionnaire de liens WAN (bascule, répartition) | Base | S4 | **prévu (iproute2 + sonde maison, ou keepalived)**, avec le mode routeur. |
| SD-WAN : profils, choix du lien selon la gigue, la latence et les pertes, bascule sans coupure, graphiques | Base | S1, S6 | **prévu (sonde maison + règles de routage nftables / iproute2)** : bascule et choix du lien simples. La « bascule sans coupure » des sessions n'est pas garantie. |
| Synchronized SD-WAN (routage selon l'application vue par l'agent de poste) | Base, avec les données de Synchronized App Control (Web Protection) | S1 | **non** pour l'instant : dépend du contrôle applicatif (1.8). |
| Orchestration SD-WAN et VPN multi-sites (hub-and-spoke, maillage) | Central Orchestration | S1, S2 | **prévu (WireGuard)**. Plus tard. La console multi-sites de l'abonnement montre l'état des sites, elle n'orchestre pas les VPN. |

### 1.5 VPN

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| VPN d'accès distant SSL (illimité) | Base | S1, S2, S7 | **oui (autrement)** : WireGuard avec QR code, plus moderne. Pas de VPN SSL/TLS. |
| VPN d'accès distant IPsec / IKEv2, client Sophos Connect | Base | S1, S7 | **prévu (strongSwan, GPL-2.0+)** pour les clients natifs (iOS, macOS, Windows IKEv2), sans application à installer. |
| Comptes VPN par utilisateur avec droits | Base | S1 | **en cours** : VPN utilisateurs avec droits. |
| Double authentification sur le VPN | Base | S1 | **prévu** : TOTP au portail de distribution des profils (WireGuard ne porte pas de mot de passe). |
| L2TP, PPTP | Base | S7 | **non** : protocoles anciens et peu sûrs, volontairement écartés. |
| VPN site à site IPsec (par politique et par route, interfaces xfrm, IKEv2, PFS, X.509, PSK, groupes DH 27-30) | Base | S1, S8 | **en cours** : site à site (WireGuard d'abord). **prévu (strongSwan)** pour se raccorder à un Sophos, un Fortinet ou un nuage existant. |
| VPN site à site SSL | Base | S8 | **non** : protocole propre à Sophos ; WireGuard le remplace. |
| Tunnels RED et SD-RED (Ethernet de niveau 2 vers un site distant, boîtier sans configuration) | Base (site à site) ; Network Protection (gestion des SD-RED) | S1, S8 | **non** : matériel propriétaire Sophos. Équivalent libre partiel **prévu** : petit pare-feu IA-N en site distant + WireGuard (+ VXLAN si le niveau 2 est nécessaire). |
| VPN sans client (portail HTML5 : RDP, SSH, Telnet, VNC) | Network Protection | S1, S7 | **prévu (Apache Guacamole, Apache-2.0)**. Priorité basse : surface d'attaque exposée sur Internet. |
| Bascule HA des tunnels IPsec sans perte de session | Base | S1 | **non** : dépend de la haute disponibilité (1.13). |
| Import et suivi des VPC AWS | Base | S1 | **non** : hors cible PME. |
| ZTNA (passerelle intégrée, accès par application) | Passerelle : tout support ou abonnement ; licences ZTNA : Workspace Protection (par utilisateur) | S1, S26 | **prévu (OpenZiti, Apache-2.0)**. Priorité basse : WireGuard avec des droits par utilisateur couvre le besoin des PME. |

### 1.6 IPS, détection, renseignement sur les menaces

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| IPS à inspection profonde, signatures par catégorie, politiques par règle | Network Protection | S1, S19 | **oui** : Suricata 8, ET Open + règles maison. Les règles gratuites sont moins fraîches que des règles commerciales. |
| Signatures IPS personnalisées | Network Protection | S1, S19 | **oui** : `regles/ianpf.rules`. L'assistant IA peut en **proposer**, qu'un humain valide. |
| Filtres intelligents IPS (politiques qui suivent les nouvelles signatures) | Network Protection | S1 | **oui** : mise à jour automatique des règles ET Open (suricata-update). |
| Active Threat Response : flux Sophos X-Ops (blocage sans règle) | Network Protection | S1, S20 | **partiel (équivalent libre)** : CrowdSec (bannissement 1 h) ; listes abuse.ch (Feodo…) ; environ 135 000 domaines bloqués par Unbound. Listes publiques, mises à jour chaque nuit, pas en continu. |
| Flux de menaces tiers (URL configurables) | Offres Xstream seulement | S1, S20 | **oui** : listes publiques chargées par `ianpf-listes` ; fichier `etc/menaces-locales.txt`. Ajouter une URL de flux depuis l'interface : **prévu**. |
| Flux MDR/XDR (analystes Sophos ou partenaire) | Offres Xstream + service MDR/XDR | S1, S20 | **non** : il faut une équipe d'analystes. **prévu** : import d'un flux STIX/TAXII ou MISP (outils libres), pour un prestataire de sécurité. |
| NDR Essentials (détection dans le cloud des DGA et des charges chiffrées suspectes sans déchiffrer) | Offres Xstream seulement | S1 | **partiel** : Suricata détecte des signatures TLS/JA3/JA4 et les DNS suspects ; l'anti-rançon repère le balayage et les contacts avec des serveurs de commande. Pas de modèle de détection des DGA. **prévu (règles maison + score sur le pare-feu, sans cloud)**. |
| Antivirus réseau à deux moteurs (Sophos + Avira) | Web / Email Protection | S1 | **partiel** : ClamAV, un seul moteur libre, sur la messagerie. Second moteur commercial : **non** (licence propriétaire). |

### 1.7 Bac à sable Zero-Day Protection

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Bac à sable dynamique dans le cloud (exe, dll, documents Office, PDF, archives), analyse du comportement, de la mémoire et des tentatives d'évasion | Zero-Day Protection | S1, S2 | **non** : demande un service cloud et une base de renseignement propriétaires. Un bac à sable local (CAPE, GPL-3.0) demande des machines virtuelles Windows sous licence et beaucoup de mémoire : inadapté à un pare-feu sur une machine de 8 Go. |
| Analyse statique par apprentissage automatique (base SophosLabs) | Zero-Day Protection | S1 | **non** : la base est propriétaire. Compensation : exécutables et doubles extensions refusés d'office en pièce jointe ; règles YARA libres envisageables (**prévu**, via ClamAV ou Rspamd). |
| CryptoGuard et protection contre les exploits dans le bac à sable | Zero-Day Protection | S1 | **non** (technologie de poste Sophos). Côté IA-N : anti-rançon réseau, fichiers appâts et règles anti-rançon de Defender pilotées par l'agent pour postes (en cours). |

### 1.8 Filtrage web, contrôle applicatif, inspection TLS

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Filtrage par URL, 92 catégories (base SophosLabs) | Web Protection | S1, S14 | **prévu (listes UT1 de l'Université Toulouse Capitole, CC BY-SA 4.0, appliquées par Unbound en DNS)** : catégories réseaux sociaux, jeux, adultes… sans déchiffrer. Limite : filtrage au niveau du domaine, pas de l'URL complète. |
| Filtrage DNS des menaces et catégories dans le cloud (DNS Protection) | Offres Xstream seulement | S1, S2 | **oui (sur le pare-feu, pas dans le cloud)** : Unbound, environ 135 000 domaines, interception du DNS même si un PC change de résolveur, DoT bloqué, DoH connu freiné. Catégories : voir la ligne précédente. |
| SafeSearch imposé, YouTube restreint | Web Protection | S1 | **prévu (réécriture DNS dans Unbound)**. Très facile. |
| Quotas de navigation et horaires d'accès par utilisateur | Web Protection / Base | S1, S14, S22 | **prévu** : horaires avec les règles lisibles ; quotas : priorité basse. |
| Antivirus web (HTTP/S, FTP), émulation JavaScript, programmes potentiellement indésirables | Web Protection | S1 | **non** : il faut un mandataire web et l'inspection TLS, écartés par choix. |
| Surveillance de mots-clés, filtrage par type de fichier, cache web | Web Protection | S1, S14 | **non** : même raison (mandataire et déchiffrement). |
| Restrictions de locataire Office 365 | Web Protection | S1 | **non** : exige l'inspection TLS. |
| Alertes de navigation interdite, dérogation pour un responsable | Web Protection | S1 | **prévu** avec les catégories (page de blocage DNS + journal). |
| Contrôle applicatif par signatures (milliers d'applications, catégorie, risque, technologie P2P…) | Web Protection | S1, S15 | **prévu (nDPI, LGPL-3.0)** : détection des applications sans déchiffrer, utilisable aussi par Suricata (règles `app-layer`). |
| Visibilité des applications cloud et du « shadow IT » | Web Protection | S1, S15 | **prévu (nDPI + page de l'interface)**. |
| Visibilité et contrôle de l'IA générative | Web Protection | S3 (page des fonctions), S1 | **prévu** : catégorie « IA générative » dans le filtrage DNS (liste maison). |
| Synchronized Application Control (applications inconnues identifiées par l'agent de poste) | Web Protection + Sophos Endpoint | S1, S15 | **prévu** : l'agent IA-N pour postes Windows (en cours) peut remonter le nom du programme d'une connexion. Pas avant que l'agent soit prouvé. |
| Inspection TLS 1.3 (déchiffrement), règles, profils de déchiffrement, exceptions | Network / Web Protection (moteur DPI Xstream) | S1, S13, S22 | **non, par choix** : intrusif au regard du RGPD (lecture de données personnelles et bancaires), source de pannes d'applications, demande d'installer une autorité de certification sur chaque poste. IA-N travaille sur les métadonnées (DNS, SNI, JA3/JA4). |

### 1.9 Utilisateurs et authentification

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Serveurs d'authentification : Active Directory, LDAP, RADIUS, TACACS+, eDirectory, Entra ID, Google Workspace | Base | S1, S9 | **prévu (sssd / Samba winbind GPL-3.0 pour AD et LDAP ; FreeRADIUS GPL-2.0)**, d'abord pour les VPN utilisateurs. |
| Authentification unique transparente (STAS, agents de poste, Kerberos / NTLM, comptabilité RADIUS) | Base | S1, S9 | **prévu** : l'agent IA-N pour postes pourrait déclarer l'utilisateur de session (même idée que Synchronized User ID). Priorité moyenne. |
| Synchronized User ID (utilisateur partagé par l'agent Sophos) | Base + Sophos Endpoint | S1 | **prévu**, avec l'agent pour postes (voir ligne précédente). |
| Portail captif d'authentification, utilisateurs invités, utilisateurs sans client | Base | S1, S9 | **prévu (openNDS, GPL-2.0, ou portail maison)**, après le mode routeur. |
| Portail utilisateur (profils VPN, mot de passe, quarantaine) | Base | S1 | **prévu** : portail de distribution des profils VPN avec les comptes utilisateurs (en cours). |
| Authentification multifacteur partout, jetons d'API | Base | S1 | **partiel** : TOTP pour l'administration. Jetons d'API : voir 1.15. |

### 1.10 Messagerie (Email Protection)

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Relais de messagerie (MTA) avec file d'attente, ou mandataire transparent | Email Protection | S1, S16 | **oui** : Postfix + Rspamd en filtre (milter), devant le serveur de messagerie interne. |
| Antispam par réputation, refus pendant la session SMTP | Email Protection | S1 | **oui** : Rspamd, refus francs au moment du SMTP. |
| SPF, DKIM, DMARC, BATV | Email Protection | S1 | **oui** pour SPF, DKIM et DMARC (Rspamd) ; BATV : **non** (rare). |
| Liste grise (greylisting) | Email Protection | S1 | **oui, désactivée par choix** (`greylist.conf`) : elle retarde les courriels de 5 min. |
| Antivirus des pièces jointes, filtrage par type de fichier | Email Protection | S1 | **oui** : ClamAV ; exécutables, doubles extensions et pièges Unicode refusés. |
| Détection des URL d'hameçonnage | Email Protection | S1 | **oui** : modules phishing et URL de Rspamd, listes publiques. |
| Quarantaine avec recherche, résumé périodique, portail de libération par l'utilisateur | Email Protection | S1, S16 | **non** pour l'instant : on refuse plutôt que de mettre en quarantaine. **prévu (Rspamd + page de l'interface)**. |
| Listes d'expéditeurs autorisés ou bloqués par utilisateur | Email Protection | S1 | **prévu (Rspamd multimap)**. |
| Chiffrement TLS SMTP, POP, IMAP | Email Protection | S1 | **partiel** : TLS SMTP de Postfix. POP et IMAP ne passent pas par le pare-feu. |
| Chiffrement SPX (message chiffré envoyé avec un mot de passe) | Email Protection | S1 | **non** : technologie propriétaire, besoin rare. |
| DLP (données sensibles, listes PII, PCI…) | Email Protection | S1 | **prévu (règles regexp de Rspamd)** : IBAN, numéro de carte. Priorité basse. |
| Signature automatique, archivage, hôte relais sortant | Email Protection | S1 | **partiel** : hôte relais sortant possible (Postfix). Archivage : **non**, ce n'est pas le rôle d'un pare-feu (RGPD : durée de conservation). |

### 1.11 Serveurs web (Web Server Protection, WAF)

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Mandataire inverse, déchargement TLS, répartition de charge, routage par chemin | Web Server Protection | S1, S17 | **prévu (HAProxy, GPL-2.0+, ou nginx, BSD-2)**. |
| WAF : injections SQL, XSS, durcissement des URL et des formulaires, signature des cookies | Web Server Protection | S1, S17 | **prévu (Coraza, Apache-2.0, ou ModSecurity v3, Apache-2.0, + OWASP Core Rule Set, Apache-2.0)**. Priorité basse : peu de PME hébergent leur site chez elles. |
| Authentification inverse (formulaire, basique) devant le serveur | Web Server Protection | S1 | **prévu**, avec le mandataire inverse. |
| Antivirus des envois vers le serveur web | Web Server Protection | S1 | **prévu (ClamAV)**, avec le WAF. |
| Géo-IP, plages autorisées ou bloquées | Web Server Protection | S1 | **prévu**, avec le blocage par pays (1.2). |

### 1.12 Synchronized Security, Security Heartbeat, MDR/XDR

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Security Heartbeat : état de santé de chaque poste (vert / jaune / rouge), conditions dans les règles | Network Protection + Sophos Endpoint (Intercept X) géré par Sophos Fusion | S1 | **en cours** : « Agent IA-N pour postes Windows ». Côté pare-feu, `agent/ianpf_postes.py` (battement de cœur en HTTPS, port 8444) ; côté poste, `postes/agent-windows` (C#, pilote Defender). Un poste compromis ou muet sans arrêt propre est isolé. Le code est écrit ; la preuve sur banc reste à faire. |
| Protection contre les mouvements latéraux (les postes sains refusent un poste compromis, même sur le même commutateur) | Network Protection + Sophos Endpoint | S1 | **partiel** : le pare-feu isole au niveau du pont. En option, il **coupe le port du commutateur** par SNMP (`agent/ianpf_switch.py`, désactivé par défaut). L'agent pour postes comprend un module pare-feu (`PareFeu.cs`) : à prouver. |
| Isolement automatique des postes gérés (Active Threat Response) | Network Protection + Sophos Endpoint | S1, S3 | **oui, sans agent** : anti-rançon réseau (indices forts → isolement ; indices faibles → alerte, puis isolement 4 h si deux sortes d'indices en 10 min) ; garde-fous contre les faux paquets. |
| Télémetrie d'indicateurs de compromission (utilisateur, processus, machine) | Central Orchestration (XDR/MDR) | S1 | **partiel** : l'agent pour postes ne transmet que le **nom du processus fautif** d'un incident. C'est une minimisation volontaire (RGPD). |
| Connecteur MDR/XDR vers un lac de données | Central Orchestration | S1, S2 | **prévu** : export syslog / JSON vers un SIEM libre (Wazuh, GPL-2.0 ; OpenSearch, Apache-2.0). |
| Service MDR (surveillance humaine 24 h/24) | Service Sophos MDR séparé | S2 | **non** : c'est un service humain, pas du logiciel. L'assistant IA (au choix, avec garde-fous) ne le remplace pas. Un prestataire local peut le proposer sur la base des journaux. |

### 1.13 Haute disponibilité

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Grappe de deux appareils actif-passif ou actif-actif, Quick HA, liens de synchronisation redondants | Base (en actif-passif, les abonnements se partagent ; en actif-actif, licences identiques) | S1, S24 | **prévu (keepalived, GPL-2.0+ ; conntrackd, GPL-2.0)** en mode routeur. En pont, la haute disponibilité est délicate (risque de boucle) : la parade actuelle est un **retour arrière en 10 s** (un câble) et la **continuité d'Internet si l'inspection s'arrête** (prouvée sur banc). |

### 1.14 QoS, quotas

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| QoS par réseau ou par utilisateur, priorité à la voix sur IP, marquage DSCP | Base | S1, S10 | **prévu (tc + CAKE, noyau Linux ; iproute2, GPL-2.0)** : CAKE supprime l'engorgement du lien (« bufferbloat ») presque sans réglage. C'est le meilleur rapport effet / effort pour une PME (visio, téléphonie). |
| Quotas de trafic par utilisateur (montant, descendant, cycliques) | Base | S1, S22 | **prévu** (compteurs nftables). Priorité basse. |
| QoS par application ou par catégorie web | Web Protection | S1 | **prévu**, après nDPI (1.8). |

### 1.15 Supervision, journaux, rapports, API, console

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Rapports sur l'appareil (centaines de rapports, conformité HIPAA, PCI…), activité en direct | Base (selon les modules) | S1 | **partiel** : page « Que s'est-il passé ? », tableau de bord, appareils, sauvegardes, page « Ce qui est envoyé ». Pas de rapports de conformité. **prévu** : rapport PDF mensuel simple. |
| Visionneuse de journaux avec filtres | Base | S1, S21 | **partiel** : récit des événements dans l'interface ; journaux complets en SSH (journald). |
| Envoi des journaux vers un serveur syslog | Base | S21, S10 | **prévu (rsyslog, GPL-3.0 / Apache-2.0, déjà dans Ubuntu)**. Effort très faible. |
| Anonymisation des données dans les rapports | Base | S1, S10 | **oui (autrement)** : adresses internes **pseudonymisées** pour l'assistant IA ; requêtes DNS non journalisées (seulement les blocages) ; journaux gardés 30 jours au plus. |
| Alertes par courriel ou SMS | Base | S11 | **oui** : alertes locales gratuites par courriel (`ALERTE_COURRIEL`) et sur le téléphone par **ntfy** (`ALERTE_NTFY`), désactivées par défaut. En plus, avec l'abonnement facultatif : alertes du portail sur le téléphone (application ntfy, serveur ntfy d'ElectroniSafe dans l'UE, sans réglage sur le pare-feu ; courriel de secours facultatif ; événements critiques seulement). Pas de SMS. |
| SNMP v3 (supervision, matériel), traps | Base | S1, S11 | **non** comme agent SNMP du pare-feu. **prévu (net-snmp snmpd, licence BSD)**. Le pare-feu sait déjà **piloter** des commutateurs en SNMP v2c/v3 (coupure de port). |
| NetFlow / sFlow / IPFIX | Base | S1, S11 | **prévu (pmacct, GPL-2.0+, ou softflowd, BSD)**. Priorité basse. |
| API REST avec jetons (OpenAPI 3.0) | Base | S1, S2 | **partiel** : serveur **MCP** (`agent/ianpf_mcp.py`) pour brancher un client IA avec les mêmes garde-fous. API REST documentée : **prévu (maison)**. |
| Console multi-appareils (Sophos Fusion, ex-Central) : stratégies de groupe, sauvegardes, mises à jour planifiées, déploiement sans intervention | Support ou abonnement | S1, S3 | **partiel** : console multi-sites de l'espace client avec l'abonnement facultatif (état de chaque pare-feu relié, nom du site, dernier rapport), plus sauvegardes chiffrées et mises à jour automatiques ; connecteur désactivé par défaut. Pas de stratégies de groupe ni de déploiement sans intervention. |
| Rapports dans le cloud : 7 jours gratuits, 30 jours (Central Orchestration), jusqu'à 1 an (CFR Advanced) | Selon la licence | S1, S25 | **non (par choix)** : rien n'est envoyé hors du pare-feu, à part les statistiques anonymes si l'administrateur les a cochées (non cochées par défaut). Les rapports restent sur le pare-feu. |

### 1.16 Certificats, services divers

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Certificats, autorités de certification, listes de révocation | Base | S12 | **partiel** : certificat propre au pare-feu, empreinte affichée à la mise en service. Pas de gestion d'autorité de certification dans l'interface. |
| Certificats Let's Encrypt (WAF, SMTP, console, portails, VPN) | Base | S1, S12 | **prévu (certbot, Apache-2.0, ou acme.sh, GPL-3.0)**. Utile surtout pour le TLS SMTP et un futur portail VPN public. Inutile pour l'administration, qui reste fermée côté Internet. |
| Accès à distance pour le support Sophos | Base | S1 | **non** : pas d'accès éditeur, par choix (pas de support contractuel). |

### 1.17 Wifi, bornes, hotspots

| Fonction Sophos | Licence Sophos | Source | IA-N Pare-feu |
|---|---|---|---|
| Gestion des bornes APX (réseaux, groupes, maillage, détection des bornes pirates) | Base. Bornes APX : **clients existants seulement**, selon la Feature List du 25/11/2026 | S1, S18 | **non** : matériel dédié. Le pare-feu se place derrière les bornes existantes ; une zone « invités » est possible en mode routeur. |
| Modèles XGS avec wifi intégré | Base (matériel) | S1 | **non** : matériel. Possible sur une carte wifi compatible (hostapd, BSD), mais pas visé. |
| Hotspots invités avec bons d'accès (vouchers), conditions d'utilisation | Base | S1, S18 | **prévu (openNDS + bons maison)**, avec le portail captif (1.9). |

### 1.18 Ce qu'IA-N fait et que Sophos Firewall ne fait pas lui-même

| Fonction IA-N | Équivalent Sophos | État IA-N |
|---|---|---|
| **Anti-rançon réseau sans agent** (renommages en masse sur un partage, fichiers appâts, serveur de commande confirmé) → isolement | Il faut Sophos Endpoint sur chaque poste, avec Security Heartbeat | **oui** |
| **Sauvegardes intouchables** (instantané btrfs en lecture seule toutes les 15 min, « Versions précédentes » de Windows, gel de la purge si un chiffrement est vu) | Aucun (ce n'est pas le rôle d'un pare-feu) | **oui** |
| **Inventaire des appareils**, zone « objets » en un clic, essai des mots de passe d'usine | Partiel (Control Center, applications) | **oui** |
| **Caméras privées d'Internet par défaut**, zone dédiée | Possible par des règles, pas par défaut | **oui** |
| **Coupure du port du commutateur** d'une machine isolée (SNMP) | Lateral movement protection (avec agent) | **oui (option)** |
| **Assistant IA au choix** (local, Mistral, Claude, ChatGPT…) + serveur MCP, avec garde-fous codés | Intégration aux services Sophos (MDR, XDR, « Sophos AI Defense », S1) ; aucun choix de fournisseur d'IA indiqué | **oui** |
| **Interface en 24 langues de l'UE**, récit « Que s'est-il passé ? », page « Ce qui est envoyé » | Nombre de langues de l'interface non vérifié dans les sources | **oui** |
| **Gratuit et code ouvert (GPL-3.0)**, mises à jour gratuites sans contrat | Mises à jour liées au contrat de support | **oui** |

---

## 2. Licences des briques libres envisagées

Règle de compatibilité pour un projet GPL-3.0-or-later :
- un **programme séparé**, lancé en commande ou joint par le réseau (tc, strongSwan, keepalived, FRRouting…), est une **simple agrégation**. Sa licence ne contraint pas le code d'IA-N, même en GPL-2.0-only. Le seul devoir est de respecter sa propre licence ; installé depuis les dépôts Ubuntu, sans binaire redistribué, c'est déjà le cas ;
- une **bibliothèque liée** au code d'IA-N (nDPI, par exemple) doit être compatible GPL-3.0 : LGPL, Apache-2.0, BSD et MIT le sont ; GPL-2.0-only ne l'est pas ;
- les **données** (listes de catégories, géo-IP) gardent leur licence : citer l'auteur, et pour une licence CC BY-SA, redistribuer les listes modifiées sous la même licence. Creative Commons déclare la CC BY-SA 4.0 compatible à sens unique avec la GPL-3.0.

| Brique | Usage prévu | Licence | Compatible GPL-3.0 | Remarque |
|---|---|---|---|---|
| tc + CAKE (noyau Linux, iproute2) | QoS | GPL-2.0 (noyau ; `sch_cake` en double licence BSD/GPL) ; iproute2 GPL-2.0+ | oui (programme séparé) | Déjà dans Ubuntu. |
| certbot | Let's Encrypt | Apache-2.0 | oui | Paquet Ubuntu. |
| acme.sh | Let's Encrypt (variante légère) | GPL-3.0 | oui | Pas dans les dépôts : à éviter (règle « aucun binaire tiers hors distribution »). |
| openNDS | Portail captif, hotspots | GPL-2.0 | oui (programme séparé) | Vérifier qu'il est disponible dans Ubuntu ; sinon, portail maison. |
| nodogsplash | Portail captif | GPL-2.0 | oui (programme séparé) | Projet peu actif : préférer openNDS. |
| Listes UT1 (Université Toulouse Capitole) | Catégories web | CC BY-SA 4.0 | oui (données ; mention de l'auteur obligatoire) | Une centaine de catégories, mises à jour régulières. |
| nDPI (ntop) | Contrôle applicatif | LGPL-3.0 | oui (même lié) | Suricata sait aussi reconnaître des protocoles. |
| keepalived | Haute disponibilité (VRRP) | GPL-2.0+ | oui | Paquet Ubuntu. |
| conntrackd (conntrack-tools) | Synchronisation des sessions en HA | GPL-2.0 | oui (programme séparé) | Paquet Ubuntu. |
| strongSwan | IPsec / IKEv2 | GPL-2.0+ | oui | Paquet Ubuntu. |
| FRRouting | BGP, OSPF, RIP, PIM | GPL-2.0+ (quelques fichiers sous d'autres licences libres) | oui (programme séparé) | Paquet Ubuntu. |
| ddclient | DNS dynamique | GPL-2.0+ | oui | Paquet Ubuntu. |
| Kea DHCP (ISC) | DHCP par zone | MPL-2.0 | oui (programme séparé) | Ou dnsmasq (GPL-2.0/3.0). |
| dnsmasq | DHCP / annonces de routeur IPv6 | GPL-2.0 ou GPL-3.0 | oui | Léger ; paquet Ubuntu. |
| ModemManager | Lien 4G/5G de secours | GPL-2.0+ | oui | Paquet Ubuntu. |
| rsyslog | Export syslog | GPL-3.0+ (cœur), Apache-2.0 (bibliothèques) | oui | Déjà installé. |
| net-snmp (snmpd) | Supervision SNMP v3 | BSD (licence propre, type BSD) | oui | Déjà utilisé en client (`ianpf_switch.py`). |
| pmacct / softflowd | NetFlow / IPFIX | GPL-2.0+ / BSD | oui | Priorité basse. |
| HAProxy / nginx | Mandataire inverse | GPL-2.0+ / BSD-2 | oui | — |
| Coraza / ModSecurity v3 + OWASP CRS | WAF | Apache-2.0 | oui | — |
| Apache Guacamole | VPN sans client (HTML5) | Apache-2.0 | oui | Lourd (Java) : priorité basse. |
| OpenZiti | ZTNA | Apache-2.0 | oui | Priorité basse. |
| sssd / Samba winbind | Active Directory, LDAP | GPL-3.0+ | oui | Samba est déjà installé (sauvegardes). |
| FreeRADIUS | RADIUS | GPL-2.0 | oui (programme séparé) | — |
| DB-IP « IP to Country Lite » | Blocage par pays | CC BY 4.0 | oui (données ; mention de l'auteur) | **Ne pas** prendre MaxMind GeoLite2, dont la licence d'utilisation est propriétaire. |
| AIDE | Intégrité du pare-feu | GPL-2.0+ | oui | — |
| Wazuh / OpenSearch | SIEM libre (destination des journaux) | GPL-2.0 / Apache-2.0 | oui (hors pare-feu) | Côté prestataire, pas sur le pare-feu. |
| CAPE Sandbox | Bac à sable local | GPL-3.0 | oui | **Écarté** : machines virtuelles Windows sous licence, trop de mémoire. |

---

## 3. Synthèse pour la communication

*Ton factuel, sans dénigrement. Utilisable presque tel quel, à condition de garder la mention « prototype prouvé sur banc, pas encore en service chez un client » tant qu'elle est vraie.*

### Ce qu'on égale déjà

- **Pare-feu à zones** et pose en **pont transparent**, sans changer une adresse (Sophos : licence de base).
- **Détection et blocage d'intrusion** avec un moteur reconnu (Suricata) et des signatures personnalisées (Sophos : Network Protection). Nos règles gratuites sont moins fraîches que des règles commerciales.
- **Blocage des menaces connues sans écrire de règle** : CrowdSec et listes publiques (Sophos : Active Threat Response, Network Protection et offres Xstream). Nos listes sont publiques et mises à jour chaque nuit, pas en continu.
- **Filtrage DNS des domaines malveillants**, y compris quand un PC tente de le contourner (Sophos : DNS Protection, offres Xstream seulement, dans le cloud). Chez IA-N, il est sur le pare-feu.
- **Passerelle de messagerie** : antivirus, pièces jointes dangereuses, SPF / DKIM / DMARC, hameçonnage (Sophos : Email Protection). Sans quarantaine ni chiffrement SPX pour l'instant.
- **VPN d'accès distant** moderne (WireGuard, QR code).
- **Isolement automatique** d'une machine qui se comporte comme un rançongiciel (chez Sophos : Security Heartbeat, avec Sophos Endpoint sur chaque poste).
- **Administration sûre** : pas de mot de passe par défaut, double authentification obligatoire, fermée côté Internet, mises à jour signées avec retour automatique.

### Ce qui manque vraiment

- **Renseignement propriétaire** : listes de menaces mises à jour en continu, base d'URL en 92 catégories, deuxième moteur antivirus commercial.
- **Bac à sable** des fichiers (Zero-Day Protection) et **analyse par apprentissage automatique** dans le cloud.
- **Inspection TLS** et tout ce qui en dépend : antivirus web, mots-clés, cache, restrictions Office 365. **Choix assumé** (vie privée, pannes), pas un oubli.
- **Mode routeur complet** : VLAN, agrégation de liens, NAT, DHCP par zone, plusieurs accès Internet (SD-WAN), routage dynamique. Le mode routeur est en cours.
- **VPN site à site** et **IPsec** pour se raccorder à un parc existant (en cours / prévu).
- **Contrôle applicatif** et **QoS**.
- **Haute disponibilité** à deux pare-feu.
- **Utilisateurs** : annuaire AD / LDAP / RADIUS, authentification unique, portail captif, hotspots.
- **Supervision d'entreprise** : SNMP, NetFlow, export syslog, API REST, rapports de conformité.
- **Administration multi-sites** depuis la console (celle de l'espace client montre l'état, elle n'administre pas), **support contractuel**, **surveillance humaine 24 h/24 (MDR)**, **certification**.
- **Débit mesuré** par modèle de machine.
- **Un vrai déploiement** chez un client.

### Ce qu'on fait et que Sophos Firewall ne fait pas lui-même

- **Gratuit, code ouvert (GPL-3.0)**, mises à jour de sécurité **gratuites pour tous, sans contrat**. Chez Sophos, les mises à jour du micrologiciel demandent un contrat de support.
- **Aucune fonction de sécurité payante** : l'abonnement facultatif (tarifs affichés dans la page Abonnement) apporte les mises à jour automatiques, la sauvegarde chiffrée par le portail, les alertes du portail et la console multi-sites ; sans lui, la protection est identique.
- **Anti-rançon réseau sans logiciel sur les postes**, avec des garde-fous contre les faux paquets.
- **Sauvegardes intouchables intégrées** (instantanés en lecture seule toutes les 15 min, « Versions précédentes » de Windows, purge gelée en cas de chiffrement).
- **Caméras privées d'Internet par défaut** et zone « objets » en un clic.
- **Assistant IA au choix**, y compris **local**, avec des garde-fous codés dans le pare-feu : l'IA ne peut ni couper une protection ni ouvrir un port.
- **Interface en 24 langues de l'UE**, pensée pour une personne non technicienne.
- **Transparence** : page « Ce qui est envoyé », aucune donnée envoyée à l'éditeur, sauf des statistiques anonymes **si l'administrateur coche la case** (non cochée par défaut).
- **Matériel libre** : le pare-feu tourne sur un simple petit PC du client (8 Go de mémoire suffisent), sans appareil propriétaire.

---

## 4. Ordre de priorité recommandé pour les fonctions « prévu »

Critères : **effet pour un client PME** (ce que demandent les installateurs) d'abord, puis **effort**. On suppose terminées les briques en cours : mode routeur, règles lisibles, VPN utilisateurs et site à site, agent pour postes.

| Rang | Fonction | Outil | Effet client | Effort | Pourquoi à ce rang |
|---|---|---|---|---|---|
| 1 | **QoS anti-engorgement** (CAKE) + priorité à la voix sur IP | tc / CAKE | Fort (visio, téléphonie) | Faible | Effet visible le premier jour, presque sans réglage. Arrive avec le mode routeur. |
| 2 | **Filtrage web par catégories** + SafeSearch + catégorie « IA générative » | Listes UT1 dans Unbound | Fort (demande n° 1 des dirigeants) | Faible à moyen | Unbound filtre déjà : il reste à charger les catégories, une page de choix et une page de blocage. |
| 3 | **Export syslog + agent SNMP v3** | rsyslog, net-snmp | Moyen (installateurs, supervision) | Très faible | Coche des cases d'appel d'offres pour presque rien. |
| 4 | **Blocage par pays** | nftables + DB-IP Lite | Moyen | Faible | Ensembles nftables : simple et lisible pour le client. |
| 5 | **Plusieurs accès Internet** (bascule + choix du lien) + **lien 4G de secours** | iproute2, sonde maison, ModemManager | Fort (continuité) | Moyen | Suite logique du mode routeur. |
| 6 | **DDNS** + **Let's Encrypt** | ddclient, certbot | Moyen (VPN, TLS SMTP) | Très faible | Complète le VPN derrière une adresse variable. |
| 7 | **IPsec / IKEv2** (site à site avec un parc Sophos ou Fortinet existant, clients natifs) | strongSwan | Moyen à fort (raccordement multi-sites) | Moyen | Permet d'entrer chez un client sans tout remplacer. |
| 8 | **Annuaire AD / LDAP / RADIUS** pour les VPN utilisateurs | sssd / winbind, FreeRADIUS | Moyen | Moyen | Indispensable dès 20 à 30 postes. |
| 9 | **Portail captif et hotspot invités** avec bons d'accès | openNDS ou portail maison | Moyen (hôtels, campings, commerces) | Moyen | Demande le mode routeur et les VLAN. |
| 10 | **Quarantaine des courriels** + listes d'expéditeurs par utilisateur | Rspamd + interface | Moyen | Moyen | Remplace des refus parfois mal compris. |
| 11 | **VLAN + agrégation de liens** | ip-link, bonding, netplan | Moyen (installateurs) | Faible à moyen | Dans la suite du mode routeur. Aujourd'hui, les VLAN sont refusés en pont par sécurité. |
| 12 | **Contrôle applicatif** et QoS par application | nDPI | Moyen | Fort | Gros travail d'interface et de tests ; utile, pas urgent. |
| 13 | **Bilan de configuration**, simulateur de règles, export de configuration local | maison | Moyen (confiance) | Faible à moyen | Rassure l'installateur ; s'appuie sur les règles lisibles. |
| 14 | **API REST documentée** | maison | Faible à moyen (intégrateurs) | Moyen | Le serveur MCP couvre déjà l'usage IA. |
| 15 | **Haute disponibilité** (deux pare-feu) | keepalived + conntrackd | Moyen (sites critiques) | Fort | Délicate en pont (boucles) ; à faire en mode routeur, après une mesure de débit. |
| 16 | **Mandataire inverse + WAF** | HAProxy / nginx + Coraza + OWASP CRS | Faible en PME | Moyen à fort | Peu de PME hébergent un site chez elles. |
| 17 | **NetFlow, routage dynamique, multidiffusion, ZTNA, VPN sans client** | pmacct, FRRouting, OpenZiti, Guacamole | Faible en PME | Variable | Cases de comparatif plus que besoins réels de la cible. |
| — | **Écartés** : bac à sable cloud, renseignement propriétaire, inspection TLS, SPX, bornes wifi propriétaires, MDR humain | — | — | — | Propriétaire, contraire à la vie privée ou hors logiciel. Compensations : refus des exécutables, sauvegardes intouchables, Defender piloté par l'agent pour postes. |

---

## 5. Sources (toutes consultées le 07/12/2026)

- **S1** : *Sophos Firewall Feature List*, document officiel daté du 25/11/2026, tableau « Features by Subscription Summary » en page 11. https://assets.sophos.com/X24WTUEQ/at/wqcgnwbmth9vsqggg8bnh5f/sophos-firewall-feature-list.pdf
- **S2** : *How to buy Sophos Firewall* (modules, offres groupées, support). https://www.sophos.com/en-us/products/next-gen-firewall/how-to-buy
- **S3** : *Sophos Firewall features* (page des fonctions, onglet « Visibility and protection »). https://www.sophos.com/en-gb/products/next-gen-firewall/features ; et l'aide administrateur SFOS 22.0 MR3, sommaire : https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/
- **S4** : Aide SFOS 22.0, *Network*. https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Network/
- **S5** : Aide SFOS 22.0, *Interfaces*. https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Network/Interfaces/
- **S6** : Aide SFOS 22.0, *Routing*. https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Routing/
- **S7** : Aide SFOS 22.0, *Remote access VPN*. https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/RemoteAccessVPN/
- **S8** : Aide SFOS 22.0, *Site-to-site VPN*. https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/SiteToSiteVPN/
- **S9** : Aide SFOS 22.0, *Authentication*. https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Authentication/
- **S10** : Aide SFOS 22.0, *System services* (HA, QoS, journaux, anonymisation). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/SystemServices/
- **S11** : Aide SFOS 22.0, *Administration* (accès, API, SNMP, NetFlow, notifications). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/
- **S12** : Aide SFOS 22.0, *Certificates* (dont Let's Encrypt). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Certificates/
- **S13** : Aide SFOS 22.0, *Rules and policies* (pare-feu, NAT, inspection TLS, WAF). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/RulesAndPolicies/
- **S14** : Aide SFOS 22.0, *Web*. https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Web/
- **S15** : Aide SFOS 22.0, *Applications*. https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Applications/
- **S16** : Aide SFOS 22.0, *Email* (MTA, mode historique, absent des XGS 87/88). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Email/
- **S17** : Aide SFOS 22.0, *Web server* (WAF, 60 règles au plus, pas de WebDAV). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/WebServer/
- **S18** : Aide SFOS 22.0, *Wireless* (bornes, maillage, hotspots, bons d'accès). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Wireless/
- **S19** : Aide SFOS 22.0, *Intrusion prevention*. On y lit qu'il faut « an active Network Protection subscription » pour activer l'IPS. https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/IntrusionPrevention/
- **S20** : Aide SFOS 22.0, *Active threat response* (flux X-Ops, MDR, tiers, NDR). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/ActiveThreatResponse/
- **S21** : Aide SFOS 22.0, *Logs* (syslog, visionneuse). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Logs/
- **S22** : Aide SFOS 22.0, *Profiles* (horaires, quotas, profils de déchiffrement). https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Profiles/
- **S23** : *Sophos Firewall licensing model*, guide des licences de Sophos Central, page datée du 13/07/2026 (Zero-Day = ex-Sandstorm ; MDR, NDR Essentials et flux tiers dans l'offre Xstream). https://docs.sophos.com/central/customer/help/en-us/LicensingGuide/ProductLicenses/FirewallLicenses/SFOSLicensingModel/index.html
- **S24** : *High availability licensing*. https://docs.sophos.com/central/customer/help/en-us/LicensingGuide/ProductLicenses/FirewallLicenses/FirewallHALicenses/
- **S25** : *Firewall reporting FAQs* (7 jours gratuits, offre Advanced jusqu'à 1 an). https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/FirewallManagement/FirewallReports/FirewallReportingFAQs/
- **S26** : *Sophos ZTNA transition to Sophos Workspace Protection* (actualité partenaires ; licence par utilisateur, bascule le 28/02/2026). https://www.sophos.com/en-us/partner-news/sophos-ztna-transition-to-sophos-workspace-protection

**Points à revérifier avant toute publication**
- L'offre **« Standard Protection »** apparaît dans la Feature List du 25/11/2026 (S1), mais pas sur la page « How to buy » consultée (S2). Elle a peut-être disparu du catalogue en ligne. Vérifier avant de la citer.
- Les pages de licence de la haute disponibilité en **virtuel** se contredisent selon leur version (S24).
- Sophos ne commercialise plus de nouvelles bornes APX (S1) : ne pas présenter le wifi Sophos comme une offre en cours de vente.
