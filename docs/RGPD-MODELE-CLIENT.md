# IA-N Pare-feu — Dossier RGPD à adapter par l'organisation qui l'utilise

**Modèle version 1.0 du 07/12/2026**, pour IA-N Pare-feu 0.4.0 et ses modules. À adapter à votre installation :
les champs `[À COMPLÉTER]` sont à remplir, les durées sont celles du logiciel **par défaut** et doivent être
reportées telles que vous les avez réglées.

## 0. Qui est responsable de quoi ?

- **Vous** (l'entreprise, l'association, la collectivité qui installe IA-N Pare-feu sur sa propre machine) êtes le
  **responsable du traitement** (RGPD, art. 4.7) pour tout ce que le logiciel fait sur votre réseau : vous choisissez
  les fonctions, les réglages et les durées. C'est à vous de tenir votre registre (art. 30), d'informer les personnes,
  et de réaliser une analyse d'impact (AIPD, art. 35) quand elle est requise.
- **ElectroniSafe**, éditeur du logiciel libre (GPL-3.0), n'a **aucun accès** au pare-feu ni à ses données. Elle
  ne reçoit que, si vous les acceptez : des compteurs anonymes d'utilisation (**désactivés par défaut**, envoyés seulement
  si l'administrateur coche la case, code exigé, choix daté ; 8 champs, voir § 6) ; et, si
  vous y souscrivez, les données de l'abonnement facultatif (rapports chiffrés en nombres pour la console multi-sites,
  sauvegarde chiffrée illisible par elle, 7 au plus, effacées après 30 jours et à la déliaison ; alertes du portail
  gardées 30 jours ; compte de l'espace client) et de l'assistance que vous déclenchez vous-même. Pour ces deux services, ElectroniSafe est votre
  **sous-traitant** (contrat de sous-traitance fourni à la souscription).
- Chaque **service tiers que vous branchez** (fournisseur d'IA distant, serveur syslog hébergé, ntfy, messagerie,
  CrowdSec communautaire) est un destinataire ou un sous-traitant **à vous** : il relève de votre contrat avec lui.

Ce modèle vous aide ; il ne remplace pas votre propre appréciation de votre situation.

---

## 1. Avant d'activer : liste de contrôle

| # | Question | Si oui |
|---|---|---|
| 1 | Le réseau est-il utilisé par des **salariés** ? | Information individuelle préalable (§ 4) ; charte informatique à jour |
| 2 | Avez-vous un **CSE** (France, 11 salariés et plus) ? | Information-consultation **avant** la mise en service des modules « agent postes Windows », « filtrage web avec journal nominatif », « nettoyeur mail sur boîtes professionnelles » (Code du travail, art. L2312-38) — modèle au § 5 |
| 3 | Activez-vous l'**agent postes Windows** ou le **journal nominatif du filtrage web** ? | AIPD recommandée (§ 3) |
| 4 | Activez-vous l'**autodéfense IA** ? | Désigner d'abord les postes administrateur et serveurs critiques « jamais isolés » ; informer les salariés (§ 4.3) |
| 5 | Branchez-vous une **IA distante** (Mistral, Claude, ChatGPT…) ? | Contrat de sous-traitance avec le fournisseur ; si hors UE : clauses contractuelles types ou décision d'adéquation ; inscrire au registre. Préférer l'IA locale (rien ne sort) |
| 6 | Envoyez-vous les journaux à un **serveur syslog** hébergé par un prestataire ? | Contrat de sous-traitance (art. 28) ; durée de conservation du serveur au registre |
| 7 | Gardez-vous des **sauvegardes plus de 30 jours** ? | Justification écrite (§ 2.9) |
| 8 | Avez-vous un **DPO** ? | Recueillir son avis sur l'AIPD |

---

## 2. Fiches pour votre registre des traitements (art. 30) — prêtes à copier

En-tête commun à toutes les fiches :

- **Responsable du traitement** : `[À COMPLÉTER : raison sociale, adresse, représentant]`
- **Contact « données personnelles » / DPO** : `[À COMPLÉTER]`
- **Outil** : IA-N Pare-feu `[version]`, installé sur `[machine, lieu]`, administré par `[fonction]`
- **Mesures de sécurité communes** : administration en HTTPS depuis le réseau local seulement ; mot de passe de
  12 caractères au moins haché (scrypt) ; double authentification obligatoire ; verrouillage après échecs ; code à
  6 chiffres redemandé pour toute action sensible ; services confinés (systemd) ; mises à jour signées ; page « Ce
  qui est envoyé » pour chaque fonction qui communique vers l'extérieur.
- **Transferts hors UE** : aucun, sauf services tiers que vous choisissez (à préciser fiche par fiche).

### 2.1 Socle : pare-feu, détection d'intrusion, DNS filtrant, journal des événements

| Rubrique | Contenu |
|---|---|
| Finalité | Protéger le système d'information contre les attaques (intrusion, logiciels malveillants, rançongiciels, sites malveillants) |
| Base légale | Intérêt légitime (art. 6.1.f) et obligation de sécurité (art. 32) |
| Personnes | Utilisateurs du réseau (salariés, visiteurs du Wi-Fi), auteurs de connexions entrantes |
| Données | Adresses IP internes et externes, ports, signatures d'attaque, domaines **bloqués** ; les questions DNS ordinaires ne sont pas journalisées ; aucun contenu déchiffré |
| Destinataires | Administrateurs du pare-feu `[noms ou fonctions]` ; si CrowdSec communautaire activé : adresses des attaquants envoyées à CrowdSec SAS (France), voir la ligne suivante |
| Résolveurs DNS amont (ajout 19/12/2026) | Le DNS filtrant pose les questions non bloquées à DNS4EU (consortium européen, UE ; 86.54.11.1 avec filtrage, 86.54.11.100 / .200 sans filtrage pour les noms en `.cloud`) puis à DNS.SB (xTom GmbH, Allemagne). Ils voient les **noms demandés** et l'**adresse publique du site**, jamais celle d'un poste. Aucun transfert hors UE. Base légale : intérêt légitime, sécurité du réseau (art. 6.1.f). Durée chez eux : `[à vérifier dans leurs politiques]` |
| CrowdSec communautaire (option) | CrowdSec SAS (France), **seulement si l'administrateur coche la case** « CrowdSec communautaire » (non cochée par défaut, code exigé). Envoyé : adresse IP de l'attaquant, scénario détecté, heure ; rien sur les machines internes. Reçu : la liste communautaire de blocage. Base légale : intérêt légitime, sécurité du réseau (considérant 49). Durée chez CrowdSec : selon la documentation publique de CrowdSec, à vérifier dans leur politique. Se désinscrire : décocher la case dans Réglages (action `crowdsec_capi non`) ; les identifiants restent sur la box, plus rien n'est envoyé |
| Console CrowdSec (option, ajout 12/12/2026) | CrowdSec SAS (France), **seulement si l'administrateur colle sa propre clé d'enrôlement** (Système > Sécurité, code exigé ; exige la CAPI, activée par une case non cochée par défaut). Envoyé : identifiant de machine et alertes (adresse IP de l'attaquant, scénario, heure) ; rien sur les machines internes. Reçu : les listes de blocage du compte de l'administrateur (aucune liste vendue ni redistribuée par l'éditeur d'IA-N Pare-feu). Base légale : intérêt légitime, sécurité du réseau (art. 6.1.f, considérant 49). Durée chez CrowdSec : selon leur politique, à vérifier. Délier : bouton « Délier » (`cscli console disable --all`) puis suppression de la machine dans la Console. La clé d'enrôlement n'est conservée nulle part sur la box |
| Durée | 30 jours (rotation et purge automatiques) |
| Journal système (journald, rsyslog) | 30 jours au plus, 1 Go au plus ; ne reçoit plus le détail des évènements |
| Journal des paquets refusés (`/var/log/ianpf/pare-feu.log`) | Adresses IP et ports seulement, **aucune adresse matérielle** ; 30 jours au plus, 50 Mo au plus |
| Alertes par courriel et ntfy (ajout 09/12/2026) | **Minimales par défaut** : le niveau de l'alerte seulement, sans adresse, nom de machine ni détail. Le détail n'est envoyé que si l'administrateur le choisit explicitement, avec le destinataire tiers annoncé. Destinataires : la messagerie de l'administrateur ; le serveur ntfy choisi (public ou le vôtre), pays `[à vérifier selon le serveur ntfy choisi]` |
| Sous-traitants / destinataires techniques : sources de listes et de signatures (ajout 10/12/2026) | Téléchargements quotidiens des mises à jour de sécurité et, toutes les 6 heures depuis la 0.4.3, du fichier signé des correctifs de sécurité (votre miroir, sinon GitHub puis Codeberg ; désactivable), détail des sources dans la notice (§ 11, « Sources tierces »). **Seule donnée transmise : l'adresse IP publique du site** (et un User-Agent sans identifiant), **plus un identifiant aléatoire persistant propre à l'installation pour ClamAV**. Destinataires : GitHub Inc. (États-Unis) et jsDelivr (CDN, Pologne / États-Unis) pour HaGeZi et dibdot ; abuse.ch (Suisse, adéquation) ; The Spamhaus Project (Andorre / Royaume-Uni) ; Proofpoint Inc. (États-Unis, ET Open) ; Cisco Talos et Cloudflare (États-Unis, ClamAV) ; DB-IP (France, si un pays est choisi) ; Université Toulouse Capitole (France) et miroir GitHub (États-Unis, si une catégorie est choisie) ; CrowdSec SAS (France, hub) ; Canonical (Royaume-Uni), Launchpad, packagecloud (États-Unis) pour les paquets. **Transferts hors UE** : GitHub, jsDelivr, Proofpoint, Cisco / Cloudflare. Base légale : intérêt légitime, sécurité du réseau (art. 6.1.f). Durée chez eux : `[à vérifier dans leurs politiques]`. Couper : `ianpf-listes.timer`, `crowdsec-hubupdate.timer`, aucun pays / aucune catégorie ; ClamAV : désactivable par l'exploitant, page « Boîtes mail », carte « Mises à jour de l'antivirus » : décocher « Mettre à jour les signatures de l'antivirus (ClamAV) » (code demandé) (réglage `/etc/ianpf/antivirus-maj`, action `antivirus_maj`) ; signatures alors figées, alerte au bout de 7 jours |

### 2.2 Autodéfense IA autonome et assistant IA (si activés)

| Rubrique | Contenu |
|---|---|
| Finalité | Réagir automatiquement et rapidement à une attaque en cours (isoler temporairement une machine source, bloquer une adresse ou un domaine malveillant) ; aider l'administrateur à analyser les alertes |
| Base légale | Intérêt légitime (sécurité du SI) |
| Personnes | Utilisateurs des machines du réseau |
| Données | Résumé minimisé des alertes : adresses internes **pseudonymisées** (`machine-xxxxxxxx`), racines de domaines, extensions de fichiers ; jamais de nom d'appareil ni de contenu ; journal des décisions (auteur, action, cible, raison, réversibilité, échéance) |
| Décision automatisée | Limitée à des mesures **techniques temporaires sur des machines** (isolement 2 h au plus sans confirmation humaine, blocage 1 h), réversibles ; intervention humaine garantie (confirmer, annuler, suspendre). Elle ne vise pas une personne ; elle n'est pas utilisée pour évaluer ni sanctionner quiconque `[à confirmer par vous]` |
| Destinataires | Administrateurs ; fournisseur d'IA : `[aucun — IA locale]` ou `[nom, pays, contrat, garanties de transfert]` |
| Durée | Journal des décisions : 30 jours (2 000 lignes au plus) ; 20 derniers résumés envoyés à l'IA |
| Minimisation (mise à jour 09/12/2026) | Toute adresse IPv6 est pseudonymisée (y compris l'adresse globale d'un poste) ; pseudonymes **renouvelés chaque jour** (le fournisseur ne peut pas suivre une machine d'un jour à l'autre) ; journal de transparence lisible par root seul (affiché par l'interface) et alimenté aussi par le serveur MCP ; service payant : 30 appels par jour au plus par défaut (`IA_BUDGET_JOUR`) |
| Règles proposées par l'IA | Liste blanche stricte de mots-clés, règle reconstruite ; niveau imposé « information » (priorité 4) : une règle d'IA ne fait **jamais** bannir d'adresse par CrowdSec |

### 2.2 bis Assistance payante avec agent IA d'ElectroniSafe (si vous l'utilisez) — ajout du 09/12/2026

| Rubrique | Contenu |
|---|---|
| Finalité | Dépanner le logiciel à votre demande ; un agent IA d'ElectroniSafe pose les questions et propose les actions de la liste fermée |
| Rôle | ElectroniSafe : sous-traitant (art. 28) ; fournisseur du modèle d'IA : **sous-traitant ultérieur** |
| Base légale | Exécution du contrat d'assistance (art. 6.1.b) ; votre intérêt légitime (sécurité de votre réseau) pour les données de tiers éventuellement citées |
| Choix de la personne | L'écran nomme le fournisseur du modèle et son pays **avant** l'ouverture du ticket ; vous pouvez **refuser l'IA** : un technicien humain seul traite alors le ticket (le serveur d'assistance ne démarre l'agent IA que sur un OUI explicite, et seulement si le fournisseur est bien celui annoncé) |
| Données envoyées | Description du problème et vos réponses **après minimisation automatique sur le pare-feu** (adresses IP pseudonymisées, noms d'hôte et de machines, adresses de courriel, liens, noms de personnes, chemins et secrets retirés) ; diagnostic anonymisé si vous le joignez ; ce qui part est affiché dans « Ce qui est parti » |
| Destinataires | Techniciens habilités d'ElectroniSafe ; fournisseur du modèle : **Mistral AI (France, API hébergée dans l'Union européenne)**, sous-traitant ultérieur annoncé (réglage `ASSISTANCE_IA_FOURNISSEUR=mistral`, valeur par défaut depuis le 09/12/2026) |
| Transferts hors UE | **Aucun** (Mistral AI traite les données dans l'UE) |
| Durée | 30 jours après la fin de la session sur le serveur d'assistance ; chez Mistral AI : selon son contrat de sous-traitance (`[à compléter : durée de rétention de l'API, sans entraînement]`) |

### 2.3 Agent postes Windows (si déployé)

| Rubrique | Contenu |
|---|---|
| Finalité | Protéger les postes contre les rançongiciels : état de l'antivirus Microsoft Defender, isolement des postes entre eux, fichiers pièges, alerte sur des renommages de fichiers en série, isolement d'un poste attaqué |
| Base légale | Intérêt légitime (sécurité, art. 32) |
| Personnes | Utilisateurs des postes équipés (salariés) |
| Données | Identifiant tiré au hasard du poste (pas son nom), version de Windows, état de Defender et du pare-feu Windows, incidents (type, lieu : Documents, Bureau ou clé USB, heure) avec le **nom de l'exécutable fautif** quand un fichier piège est touché, incidents « renommages en série » (type, lieu et heure seulement, sans nom de fichier ni de programme), règles Defender en audit avec le nom de l'exécutable, outils de prise en main à distance vus et leurs heures, adresses locales des PC qui se connectent (pendant l'apprentissage). **Jamais** : nom d'utilisateur, liste de fichiers ou de processus, chemins ou empreintes de chemins, historique, contenu ; aucune copie de documents |
| Destinataires | Administrateurs du pare-feu ; rien ne sort du réseau local. Microsoft (protection cloud de Defender, active par défaut dans Windows) : métadonnées de fichiers suspects |
| Durée | Journal : 30 jours ; état du poste tant qu'il est appairé (effacé par « Retirer ce poste ») ; incidents : 20 derniers par poste et **90 jours au plus**, sur le pare-feu comme sur le poste |
| Isolement | Fichier piège touché : poste isolé jusqu'à la levée par un administrateur (bouton « Libérer »), si « Isoler un poste attaqué » est coché. Renommages en série : **alerte seule** par défaut ; isolement seulement si l'administrateur l'a coché **et** qu'un fichier piège est aussi touché dans la fenêtre, **4 heures au plus**, levée possible à tout moment. Sur le poste, le blocage SMB local suit la décision du pare-feu et tombe **au plus tard 1 heure** après la dernière réponse du pare-feu. Décision prise par le pare-feu, jamais par une IA ni par le poste seul |

### 2.4 Nettoyeur de boîtes mail (si activé)

| Rubrique | Contenu |
|---|---|
| Finalité | Protéger les utilisateurs contre l'hameçonnage et les arnaques en rangeant les messages frauduleux |
| Base légale | Boîtes professionnelles : intérêt légitime de l'employeur (sécurité). Boîte personnelle reliée par son titulaire : consentement (art. 6.1.a), retiré d'un clic |
| Personnes | Titulaires des boîtes reliées ; expéditeurs des messages |
| Données | Messages analysés **en mémoire** sur le pare-feu, puis oubliés ; pour les seuls messages douteux : date, compte, score, catégorie, raisons, domaine tronqué, empreinte salée ; liste blanche en empreintes. **Jamais** l'objet, l'adresse ni le contenu dans un journal ; rien n'est supprimé |
| Destinataires | Administrateurs (résumés chiffrés) ; Google / Microsoft / votre fournisseur de messagerie, sous votre contrat existant |
| Durée | 30 jours (journal, résumés, compteurs) ; journal plafonné à 8 Mo et 20 000 lignes ; empreintes de la liste blanche gardées **395 jours sans usage** puis purgées ; à la révocation d'une boîte : ses lignes de journal, sa file et ses attentes effacées **aussitôt**, accès effacés |
| **Option « défi humain »** (désactivée par défaut) | Un expéditeur inconnu est mis de côté (dossier « IA-N - En attente », rien n'est supprimé). S'il est authentifié (SPF / DKIM / DMARC), il reçoit **un** court courriel de défi envoyé **par la boîte de l'utilisateur** lui-même (son fournisseur de messagerie, aucun tiers ; aucun changement de DNS). Données : liste blanche / liste noire en **empreintes salées** ; adresse de l'expéditeur en attente **chiffrée**, effacée à la décision et au plus tard après **30 jours** ; code du défi en empreinte. **Base légale** : intérêt légitime (protection contre les indésirables). **Destinataire** supplémentaire : l'expéditeur inconnu authentifié, et lui seul. 7 jours d'observation avant toute action |

### 2.4 bis Passerelle mail anti-spam (Rspamd, si activée) — Listes anti-spam de tiers (option), mise à jour du 09/12/2026

| Rubrique | Contenu |
|---|---|
| Finalité | Lutte contre le spam et le hameçonnage sur le courrier qui arrive par la passerelle |
| Base légale | Intérêt légitime (art. 6.1.f), sécurité du réseau et des communications (considérant 49) |
| Personnes | Expéditeurs des messages et exploitants des serveurs relais |
| Par défaut | Rspamd n'envoie **rien** à des tiers : seulement les contrôles SPF, DKIM, DMARC et ARC auprès du DNS du domaine de l'expéditeur |
| Listes anti-spam de tiers (option) | Case **non cochée par défaut**, code exigé (écran Courrier). Envoyé, par tiers : Spamhaus et SpamEatingMonkey : adresse du serveur d'envoi et domaines tirés du contenu ; SURBL et URIBL : domaines tirés du contenu ; DNSWL.org : adresse du serveur d'envoi et domaine qui signe (DKIM) ; Mailspike, Virusfree.cz, blocklist.de : adresse du serveur d'envoi. Requêtes DNS passées par le DNS du pare-feu : les listes voient l'adresse publique du pare-feu, jamais celle d'un poste |
| Avertissement Spamhaus | Spamhaus refuse les requêtes passées par des résolveurs publics et exige une clé (DQS) pour un usage commercial |
| Désinscription | Décocher la case (action `courrier_tiers non`) : plus aucune requête vers ces listes |
| Destinataires et pays (option cochée) | Spamhaus (Andorre / Royaume-Uni), SURBL et URIBL (États-Unis) ; SpamEatingMonkey, DNSWL.org, Mailspike, Virusfree.cz, blocklist.de : pays `[à vérifier]`. Certains sont **hors UE** : transfert à évaluer par l'administrateur avant de cocher |
| Durée | **Aucune conservation côté IA-N** (réponse utilisée pour le score du message, rien n'est gardé) ; chez chaque tiers : `[à vérifier]` dans sa politique |
| Nature des destinataires | Les listes de réputation DNS sont des **destinataires de données techniques** (adresse du serveur d'envoi, domaines), à inscrire au registre si la case est cochée |
| Journal Rspamd | Niveau `warning` par défaut : aucune ligne par message. Si un administrateur repasse en `info` pour un diagnostic, Rspamd écrit **une ligne par message** (expéditeur, Message-ID, domaines destinataires), gardée 4 jours (rotation) : le noter au registre pendant cette période |
| Coupé par minimisation, même case cochée | Empreintes fuzzy, RSPAMD_EMAILBL, RSPAMD_URIBL, ASN (rspamd.com), PhishTank, cartes `maps.rspamd.com`, et les **4 listes qui recevraient des adresses de courriel ou des URL complètes** (RSPAMD_EMAILBL, RSPAMD_URIBL, MSBL EBL, SURBL HASHBL). Le nettoyeur de boîtes mail n'interroge aucune de ces listes |

### 2.5 Filtrage web par catégories (si activé)

| Rubrique | Contenu |
|---|---|
| Finalité | Sécurité et usage professionnel de l'accès à Internet `[préciser les catégories bloquées et les horaires]` |
| Base légale | Intérêt légitime |
| Personnes | Utilisateurs du réseau |
| Données | Par défaut : **statistiques agrégées** sans adresse ni domaine. Journal nominatif (adresse interne, site, heure, catégorie) : `[désactivé]` / `[activé le …, motif : …]` |
| Destinataires | Administrateurs |
| Durée | Statistiques : 90 jours ; journal nominatif s'il est activé : `[7]` jours (30 au plus), effacé dès sa désactivation |

### 2.6 VPN (si activé)

| Rubrique | Contenu |
|---|---|
| Finalité | Accès distant sécurisé au réseau ; liaison entre sites |
| Base légale | Intérêt légitime (sécurité des accès) ; exécution du contrat de travail pour le télétravail |
| Personnes | Utilisateurs du VPN |
| Données | Identifiant, nom affiché, groupes, appareils (nom, clé publique, adresse VPN) ; journal : connexion, déconnexion, adresse VPN, adresse publique **tronquée**, volume |
| Durée | Journal : `[180]` jours (réglable 30 à 365) |

### 2.7 Journaux distants syslog (si activés)

| Rubrique | Contenu |
|---|---|
| Finalité | Centraliser la supervision de sécurité |
| Données | Événements du pare-feu, **pseudonymisés par défaut** : adresses remplacées par une empreinte HMAC dont la clé reste sur le pare-feu et change chaque jour ; aucun texte libre. En clair seulement sur choix explicite de l'administrateur, accord tracé |
| Destinataires | Serveur syslog `[nom, hébergeur, contrat art. 28 si prestataire]` |
| Durée | Sur le pare-feu : file d'attente bornée (50 Mo), effacée à la coupure ; sur le serveur syslog : `[À COMPLÉTER]` |

### 2.8 Inventaire réseau et plan d'adresses

| Rubrique | Contenu |
|---|---|
| Finalité | Connaître les appareils du réseau et signaler un appareil inconnu |
| Base légale | Intérêt légitime (sécurité) |
| Données | Adresse matérielle, adresse IP, nom d'hôte (peut contenir un prénom, par exemple « iPhone-de-Marie »), fabricant, dates de vue |
| Durée | Appareil absent : effacé après `[30]` jours (1 à 365) ; noms sans réservation : `[365]` jours ; rapports : 12 derniers |

### 2.9 Sauvegardes intouchables

| Rubrique | Contenu |
|---|---|
| Finalité | Continuité d'activité et restauration après un rançongiciel |
| Base légale | Intérêt légitime (sécurité, art. 32) |
| Données | Fichiers déposés par les PC (peuvent contenir des données personnelles ; non analysés par le pare-feu) |
| Durée | Instantanés : tous pendant 24 h, 1 par heure jusqu'à `[7]` jours, 1 par jour jusqu'à `[30]` jours, mensuels `[0]` (jusqu'à 24 mois) ; au-delà de 30 jours, justification : `[À COMPLÉTER]`. Gel automatique de la purge en cas d'attaque, tracé |
| Effacement à la demande | Une donnée effacée à la demande d'une personne reste dans les instantanés jusqu'à leur expiration : le dire dans la réponse, ou effacer les instantanés concernés |

---

## 3. Modèle d'analyse d'impact (AIPD)

**Quand la faire ?** Avant la mise en service, si vous activez l'agent postes Windows ou le journal nominatif du
filtrage web, ou si vous déployez l'autodéfense IA ou le nettoyeur mail sur des boîtes professionnelles à grande
échelle. Une AIPD reste utile dans les autres cas pour documenter vos choix.

### 3.1 Contexte

- Organisation : `[À COMPLÉTER]` — nombre de personnes utilisant le réseau : `[N]` — salariés : `[N]`
- Modules activés : `[cocher : socle / autodéfense IA / assistant IA (local ou distant) / agent postes / nettoyeur mail / filtrage web (journal nominatif oui/non) / VPN / syslog / inventaire / sauvegardes]`
- Administrateurs habilités : `[fonctions]` — prestataire informatique : `[nom, contrat]`

### 3.2 Nécessité et proportionnalité

| Question | Réponse |
|---|---|
| Quel risque de sécurité justifie chaque module ? | `[ex. : rançongiciel subi par un confrère, hameçonnage reçu, obligation contractuelle d'un client]` |
| Un moyen moins intrusif suffirait-il ? | `[ex. : filtrage web sans journal nominatif ; agent postes sans détection des outils de prise en main…]` |
| Les durées sont-elles les plus courtes possibles ? | `[reprendre le § 2]` |
| Les personnes sont-elles informées ? | `[date et moyen : note, charte, affichage, courriel]` |
| Le CSE a-t-il été consulté ? | `[date, avis]` |
| Les données servent-elles à autre chose que la sécurité ? | Non. Elles ne servent ni à évaluer ni à sanctionner ni à contrôler le temps de travail `[à confirmer]` |

### 3.3 Risques pour les personnes (évaluation après mesures, à valider)

| Risque | Mesures du logiciel | Vos mesures | Vraisemblance | Gravité |
|---|---|---|---|---|
| Surveillance détournée des salariés (heures d'usage, sites visités) | Champs limités ; identifiant aléatoire des postes ; journal web nominatif désactivé par défaut et activable seulement avec code et case « base légale et personnes informées » | Charte interdisant l'usage disciplinaire ; accès réservé `[fonctions]` | `[Limitée]` | `[Importante]` |
| Isolement à tort d'un poste par l'IA ou l'agent | IA : 2 h au plus ; agent : fichier piège touché = jusqu'à « Libérer », renommages en série = alerte seule par défaut, isolement facultatif 4 h au plus et seulement avec un fichier piège touché ; plafonds, postes protégés, annulation, suspension | Liste des postes administrateur et serveurs critiques renseignée ; procédure de recours ; bouton « Incident vu » pour les alertes | `[Limitée]` | `[Limitée]` |
| Lecture de correspondances | Analyse automatique en mémoire, aucun contenu journalisé, aucune suppression | Information des salariés ; pas de lecture humaine | `[Négligeable]` | `[Importante]` |
| Accès illégitime aux journaux | Double authentification, administration locale seulement, verrouillage | Comptes nominatifs, revue des accès `[fréquence]` | `[Limitée]` | `[Limitée]` |
| Alertes et journaux envoyés hors du pare-feu (courriel, ntfy, syslog distant) — ajout 09/12/2026 | Alertes minimales par défaut (niveau seulement) ; détail sur choix explicite ; journaux distants pseudonymisés (HMAC, clé locale renouvelée chaque jour, aucun texte libre), en clair seulement sur choix tracé | Choisir un serveur ntfy / syslog dans l'UE ou le vôtre ; contrat art. 28 si prestataire | `[Négligeable]` | `[Limitée]` |
| Transfert hors UE (IA distante) | IA locale par défaut ; résumé pseudonymisé (IPv6 comprises, pseudonymes du jour) ; accord enregistré | Contrat et garanties de transfert, ou IA locale / européenne | `[Limitée]` | `[Limitée]` |
| Assistance payante : texte libre transmis à l'IA de Mistral AI (noms de salariés, adresses) — ajout 09/12/2026 | Fournisseur (Mistral AI, France, UE) affiché avant le ticket ; refus possible (humain seul) ; texte minimisé sur le pare-feu avant l'envoi (IP, noms d'hôte, courriels, noms de personnes) ; agent IA démarré seulement sur accord explicite ; aucun transfert hors UE ; DPA de Mistral AI ; 40 appels au modèle au plus par session | Ne pas écrire de données de santé ni de noms dans le ticket | `[Limitée]` | `[Limitée]` |
| Règle de détection écrite par une IA qui ferait bannir des adresses (CrowdSec) — ajout 09/12/2026 | Liste blanche stricte de mots-clés, niveau « information » imposé (priorité 4), revalidation des anciennes règles | Lire la règle avant de l'accepter | `[Négligeable]` | `[Limitée]` |
| Listes anti-spam de tiers (option) : adresses de serveurs d'envoi et domaines tirés du contenu des messages envoyés à des tiers, certains hors UE — ajout 09/12/2026 | **Désactivé par défaut** (case + code) ; les 4 listes qui recevraient des adresses de courriel ou des URL complètes restent coupées même case cochée ; aucune conservation côté IA-N ; requêtes sous l'adresse du pare-feu ; désinscription d'un clic | Évaluer le transfert hors UE avant de cocher ; inscrire les tiers au registre | `[Limitée]` | `[Limitée]` |
| Nettoyeur et passerelle mail : conservation (liste blanche, journaux) — ajout 09/12/2026 | Liste blanche purgée après 395 jours sans usage ; tout effacé à la révocation d'une boîte ; journal du nettoyeur plafonné (8 Mo, 20 000 lignes) ; journal Rspamd en `warning` (pas de ligne par message ; `info` seulement pour un diagnostic, 4 jours) | Ne repasser en `info` que le temps d'un diagnostic | `[Négligeable]` | `[Limitée]` |
| Adresses d'attaquants envoyées à CrowdSec SAS (option communautaire) — ajout 09/12/2026 | Désactivé par défaut, activation par case + code ; seulement IP de l'attaquant, scénario, heure ; rien sur les machines internes ; désinscription d'un clic | Vérifier la durée de conservation dans la politique de CrowdSec | `[Négligeable]` | `[Limitée]` |
| Identifiant de machine et alertes envoyés à la Console CrowdSec (option) — ajout 12/12/2026 | Non liée par défaut ; clé de l'administrateur + code ; CAPI exigée avec case non cochée ; clé jamais sur disque ni au journal, invisible pour l'interface (ProtectProc) ; aucune requête avant un clic | Vérifier la politique de conservation de CrowdSec ; délier puis supprimer la machine dans la Console | `[Négligeable]` | `[Limitée]` |
| Téléchargement des listes et signatures : adresse IP publique du site vue par des éditeurs, certains hors UE (GitHub, jsDelivr, Proofpoint, Cisco / Cloudflare) ; identifiant persistant de ClamAV envoyé à Cisco (États-Unis) — ajout 10/12/2026 | Requêtes HTTPS sans cookie ni identifiant de box ou de client (sauf l'identifiant aléatoire de freshclam) ; User-Agent fixe ; rien sur le réseau interne ni sur les utilisateurs ; chaque source coupable (notice § 11) ; identifiant ClamAV = pseudonyme d'installation transmis aux États-Unis, désactivable par l'exploitant : page « Boîtes mail », carte « Mises à jour de l'antivirus » : décocher « Mettre à jour les signatures de l'antivirus (ClamAV) » (code demandé) ; signatures alors figées, alerte au bout de 7 jours | Inscrire ces destinataires au registre ; décider du maintien des mises à jour ClamAV | `[Négligeable]` | `[Limitée]` |
| Conservation excessive | Purges automatiques (30 jours pour la plupart) | Durées reportées au registre, justification au-delà de 30 jours | `[Négligeable]` | `[Limitée]` |

### 3.4 Conclusion et validation

Risque résiduel : `[négligeable / limité / important]`. Si un risque reste important à la fois en vraisemblance et en
gravité, consulter la CNIL avant la mise en service (art. 36).

| Acteur | Nom et fonction | Date | Avis / signature |
|---|---|---|---|
| Responsable du traitement | `[À COMPLÉTER]` | | |
| DPO (s'il existe) | `[À COMPLÉTER]` | | |
| CSE (s'il a été consulté) | `[À COMPLÉTER]` | | |

Révision : au plus tard dans un an, et à chaque nouveau module activé.

---

## 4. Information des salariés et des utilisateurs — textes prêts à afficher

À diffuser **avant** la mise en service : note de service remise à chacun ou envoyée par courriel, annexe de la
charte informatique, affichage près des postes et au point d'accès Wi-Fi. Supprimez les paragraphes des modules non
activés.

### 4.1 Note générale (à afficher)

> **Protection du réseau informatique — information des utilisateurs**
>
> `[Nom de l'organisation]` protège son réseau informatique avec le logiciel IA-N Pare-feu, installé sur une machine
> de l'organisation. Il bloque les attaques, les logiciels malveillants et les sites dangereux.
>
> **Pourquoi** : la sécurité de notre système d'information et de vos données (intérêt légitime de l'organisation et
> obligation de sécurité, RGPD art. 6.1.f et 32).
>
> **Ce qui est enregistré** : les adresses techniques des appareils, les attaques détectées et les sites malveillants
> bloqués. Le contenu de vos échanges n'est pas lu, et les sites ordinaires que vous consultez ne sont pas enregistrés
> `[sauf journal du filtrage web, voir ci-dessous]`.
>
> **Combien de temps** : 30 jours en général `[préciser les autres durées]`.
>
> **Qui y a accès** : `[fonctions des administrateurs]` seulement. Ces informations ne servent **ni à évaluer ni à
> sanctionner** quiconque, ni à contrôler le temps de travail.
>
> **Vos droits** : accès, rectification, effacement, limitation, opposition, en écrivant à `[contact / DPO]`. Vous
> pouvez aussi saisir la CNIL (www.cnil.fr).
>
> Responsable du traitement : `[raison sociale, adresse]`.

### 4.2 Paragraphe « postes de travail » (agent postes Windows)

> Votre ordinateur est équipé d'un agent de sécurité qui vérifie que l'antivirus Microsoft Defender fonctionne,
> empêche les autres postes de s'y connecter et surveille des fichiers pièges. En cas d'attaque, votre poste peut être
> **coupé du réseau** le temps d'intervenir, jusqu'à ce qu'un administrateur le libère (4 heures au plus quand la seule
> cause est une série de renommages de fichiers). L'agent transmet au pare-feu de l'organisation l'état de la protection,
> le nom d'un programme jugé dangereux, le signalement de renommages de fichiers en série (sans nom de fichier) et
> l'apparition d'outils de prise en main à distance (avec l'heure). Il ne transmet **ni votre nom, ni vos fichiers, ni
> votre historique**, et ne copie aucun document. Microsoft Defender peut envoyer à Microsoft des informations sur un
> fichier suspect. Le journal est gardé 30 jours, les incidents 90 jours au plus ; ces informations ne servent qu'à la
> sécurité.

### 4.3 Paragraphe « réaction automatique » (autodéfense IA)

> En cas d'attaque grave, un système automatique (intelligence artificielle) peut **couper temporairement du réseau**
> une machine d'où vient l'attaque, pendant **2 heures au plus**, ou bloquer une adresse Internet pendant 1 heure. Cette
> mesure vise une machine, pas une personne ; un administrateur peut l'annuler à tout moment. Si votre poste a été
> isolé et que vous pensez qu'il s'agit d'une erreur, prévenez `[contact]` : la mesure sera vérifiée par une personne.
> `[Si une IA distante est utilisée : « Un résumé des alertes, sans nom d'appareil ni contenu, est envoyé à [fournisseur,
> pays] pour analyse. »]`

### 4.4 Paragraphe « messagerie » (nettoyeur de boîtes mail)

> Les nouveaux messages de votre boîte `[professionnelle]` sont analysés **automatiquement** pour repérer les arnaques
> et l'hameçonnage. Les messages suspects sont rangés dans le dossier « IA-N : arnaques » ; **rien n'est supprimé** et
> personne ne lit vos messages. Seuls des indicateurs techniques des messages suspects sont gardés 30 jours, jamais
> leur objet, leur expéditeur ni leur contenu. Un message rangé à tort se remet en place d'un clic (« Ce n'était pas une
> arnaque »).
>
> `[Si l'option « défi humain » est activée]` Un expéditeur que vous n'avez encore jamais contacté peut recevoir un
> court message automatique, envoyé depuis votre boîte, lui demandant de répondre pour confirmer son envoi ; son message
> attend dans le dossier « IA-N - En attente » (rien n'est supprimé). Ce message automatique est signé `[votre nom]`,
> ne contient aucun lien et n'est jamais envoyé à une adresse usurpée, à une liste de diffusion ni à une adresse « ne
> pas répondre ». Seules des empreintes des adresses de confiance sont gardées ; l'adresse d'un expéditeur en attente
> est chiffrée et effacée au plus tard après 30 jours.

**Information de l'expéditeur inconnu** : le courriel de défi lui-même l'informe (qui l'envoie : le titulaire de la
boîte ; pourquoi : filtre anti-indésirables ; que faire : répondre une fois). Aucune donnée de l'expéditeur ne quitte
la boîte et le pare-feu ; si un tiers vous demande l'effacement, « Retirer des listes » (page « Boîtes mail », mode
avancé) retire son empreinte.

### 4.5 Paragraphe « navigation web » (filtrage par catégories)

> L'accès à certaines catégories de sites est bloqué `[toujours / aux horaires suivants]` : `[catégories]`. Par défaut,
> seuls des **totaux** sans nom ni adresse sont gardés. `[Si le journal nominatif est activé : « Pour [motif], un journal
> indiquant l'adresse de l'appareil, le site bloqué ou consulté, l'heure et la catégorie est tenu pendant [7] jours,
> consultable seulement par [fonctions]. »]`

### 4.6 Paragraphe « accès à distance » (VPN)

> Les connexions au VPN sont enregistrées (heure, appareil, adresse Internet tronquée, volume) pendant `[180]` jours
> pour la sécurité des accès. Ce journal ne sert pas à contrôler les horaires de travail.

---

## 5. Information-consultation du CSE — modèle de note (France)

> **Objet : information-consultation sur un dispositif de sécurité informatique**
>
> L'organisation envisage de mettre en service le `[date]` le logiciel IA-N Pare-feu avec les modules suivants :
> `[liste]`. Finalité : sécurité du système d'information. Données traitées, durées, personnes habilitées : voir
> annexe (fiches du § 2). Garanties : pas d'usage disciplinaire ni de contrôle du temps de travail ; durées courtes ;
> accès restreints ; information individuelle des salariés. L'avis du CSE est sollicité conformément à
> l'article L2312-38 du Code du travail.

---

## 6. Services tiers à inscrire à votre registre (si vous les branchez)

| Service | Rôle | À faire |
|---|---|---|
| Fournisseur d'IA distant (Mistral, Anthropic, OpenAI, autre) | Sous-traitant | Contrat art. 28 ; si hors UE : clauses contractuelles types ou adéquation ; option « pas d'entraînement sur vos données » |
| Serveur syslog hébergé | Sous-traitant | Contrat art. 28 ; durée de conservation |
| ntfy (serveur public ou le vôtre), messagerie des alertes | Destinataire tiers / sous-traitant | Alertes minimales par défaut (niveau seulement) ; détail seulement sur votre choix explicite ; pays du serveur ntfy : `[à vérifier selon le serveur choisi]` ; ne pas mettre de nom de personne dans les alertes |
| CrowdSec SAS (France) — CrowdSec communautaire | Destinataire (envoyé : IP de l'attaquant, scénario, heure ; reçu : la liste communautaire de blocage) | Seulement sur votre choix (case non cochée par défaut, code exigé) ; intérêt légitime (considérant 49) ; durée : à vérifier dans leur politique ; désinscription : décocher la case (`crowdsec_capi non`) |
| CrowdSec SAS (France) — Console CrowdSec | Destinataire (envoyé : identifiant de machine, alertes : IP de l'attaquant, scénario, heure ; reçu : les listes du compte de l'administrateur) | Seulement si l'administrateur lie SA Console (clé + code, CAPI activée avec case non cochée par défaut) ; intérêt légitime (considérant 49) ; durée : à vérifier dans leur politique ; délier : Système > Sécurité (`cscli console disable --all`) |
| ntfy.sh (éditeur de l'application ntfy), puis Google Firebase et Apple — réveil des iPhone pour les alertes du portail (abonnement, option) | Sous-traitants ultérieurs d'ElectroniSafe | Seulement si vous créez l'accès aux alertes : pour chaque alerte, ils reçoivent une empreinte du sujet, l'identifiant du message, l'heure, l'adresse et la version du serveur d'ElectroniSafe, jamais le contenu ; société relevant des États-Unis : encadrement du transfert indiqué au contrat de sous-traitance. Le contenu des alertes reste sur le serveur ntfy d'ElectroniSafe (UE, 24 h) |
| ElectroniSafe — abonnement facultatif (console, sauvegarde chiffrée, alertes du portail), assistance | Sous-traitant | Contrat de sous-traitance remis à la souscription ; l'assistance n'existe que si vous la déclenchez, pour une durée que vous choisissez |
| Mistral AI (France, API hébergée dans l'UE) — modèle d'IA de l'assistance payante | Sous-traitant ultérieur d'ElectroniSafe | Seulement si vous acceptez l'IA à l'ouverture du ticket ; contrat de sous-traitance (DPA) de Mistral AI ; aucun transfert hors UE ; garanties : `docs/DPA-FOURNISSEUR-IA-ASSISTANCE.md` |
| Listes anti-spam de tiers (option) : Spamhaus, SpamEatingMonkey, SURBL, URIBL, DNSWL.org, Mailspike, Virusfree.cz, blocklist.de | Destinataires (requêtes DNS) | Seulement si vous cochez la case (non cochée par défaut, code exigé) ; intérêt légitime (considérant 49) ; pays : Spamhaus Andorre / Royaume-Uni, SURBL et URIBL États-Unis, autres `[à vérifier]` : transfert hors UE à évaluer ; durée chez eux : `[à vérifier]` ; Spamhaus : clé exigée pour un usage commercial ; désinscription : `courrier_tiers non` |
| ElectroniSafe — compteurs anonymes (option) | Destinataire (France) | **Désactivé par défaut** : rien n'est envoyé si l'administrateur ne coche pas la case (code exigé, choix daté `STATS_CHOIX`). Cochée : une fois par jour, 8 champs : `id` (tiré au hasard, renouvelé tous les 13 mois), `evenement`, `jour`, `version`, `langue`, `offre`, `alertes_traitees`, `menaces_bloquees` ; aucune adresse, aucun nom de machine, aucun domaine, aucun fichier. L'adresse IP du pare-feu est vue au moment de l'envoi mais jamais enregistrée. Changer d'avis : Réglages ou page Transparence |
| Résolveurs DNS amont : DNS4EU (UE), DNS.SB (xTom GmbH, Allemagne) | Destinataires (requêtes DNS du réseau) | Toujours actifs (c'est la fonction même du DNS) ; ils voient les noms demandés et l'adresse publique du site ; aucun transfert hors UE ; intérêt légitime, sécurité du réseau (art. 6.1.f) ; durée chez eux : `[à vérifier]` |
| Let's Encrypt (certificat public) | Destinataire | Le nom choisi devient public |
| Sources de listes et de signatures : GitHub (États-Unis), jsDelivr (Pologne / États-Unis), abuse.ch (Suisse), Spamhaus (Andorre / Royaume-Uni), Proofpoint (États-Unis), Cisco Talos et Cloudflare (États-Unis), DB-IP (France), Université Toulouse Capitole (France), CrowdSec SAS (France), Canonical (Royaume-Uni), packagecloud (États-Unis) | Destinataires techniques (téléchargements ; ajout 10/12/2026) | Seule donnée : l'adresse IP publique du site, plus l'identifiant aléatoire persistant de ClamAV envoyé à Cisco ; transferts hors UE : GitHub, jsDelivr, Proofpoint, Cisco / Cloudflare ; intérêt légitime, sécurité du réseau (art. 6.1.f) ; durée chez eux : `[à vérifier]` ; couper : notice § 11 « Sources tierces » ; ClamAV : désactivable par l'exploitant, page « Boîtes mail », carte « Mises à jour de l'antivirus » : décocher « Mettre à jour les signatures de l'antivirus (ClamAV) » (code demandé) (réglage `/etc/ianpf/antivirus-maj`, action `antivirus_maj`) ; signatures alors figées, alerte au bout de 7 jours |

## 7. Répondre aux demandes des personnes

- **Délai** : un mois (art. 12.3), prolongeable de deux mois si nécessaire, en prévenant la personne.
- **Où chercher** : journal des événements, journal des décisions de l'IA, page « Postes Windows », journal nominatif
  du filtrage web (s'il est activé), journal VPN, inventaire, sauvegardes.
- **Effacement** : les données des journaux s'effacent seules à l'échéance ; une donnée dans une sauvegarde disparaît
  à l'expiration de l'instantané (le préciser dans la réponse).
- **Contestation d'un isolement automatique** : vérification par une personne, explication à partir du journal des
  décisions (qui, quoi, pourquoi), annulation si l'isolement était injustifié.

---

*Modèle fourni avec le logiciel libre IA-N Pare-feu par son éditeur, ElectroniSafe SAS (France). Il décrit le
logiciel au 07/12/2026 ; les valeurs exactes de votre version figurent sur les pages « Ce qui est envoyé » de
l'administration. Contact de l'éditeur pour une question sur le logiciel : contact@electronisafe.fr.*
