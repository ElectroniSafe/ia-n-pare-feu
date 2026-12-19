# Plan de la notice finale (FR) : préparation

> **Statut : PRÉPARATION, pas le texte final.** La notice sera rédigée **après l'audit de sécurité**, d'après le
> produit validé. Ce plan fixe la structure, les captures, les encadrés et la **source de vérité** à relire pour
> chaque section. Toute fonction modifiée ou retirée par l'audit doit être revue ici avant la rédaction.
> Version anglaise du plan, avec les mêmes identifiants : `PLAN-NOTICE-en.md`. Captures : `LISTE-CAPTURES.md`.
> Gabarit et chaîne de fabrication : `gabarit/LISEZMOI.md`.

## 0. Règles de rédaction (valables pour tout le document)

- **Lecteur** : gérant de TPE ou installateur débutant, **non-informaticien**. Une action par étape, verbes à
  l'impératif, phrases courtes, aucun terme technique sans explication (renvoi au glossaire en fin de notice).
- **Vocabulaire imposé** : « **pare-feu** » pour notre machine, **jamais « box »**. « Box Internet » est réservé à la
  box de l'opérateur. ⚠️ La notice actuelle (`docs/notice/NOTICE-fr.md`) dit encore « la box » plus de 40 fois : on
  ne la recopie pas, on la réécrit.
- **Honnêteté** : chiffres **mesurés** cités tels quels avec leur source (`docs/MATERIEL.md`), les estimations sont
  dites « estimées ». Pas de promesse de sécurité absolue. Une fonction pas encore prouvée sur le banc garde la
  mention « Fonction récente », ou est retirée de la notice.
- **Encadrés** : **Attention** (ambre, triangle) quand une erreur coupe le réseau, efface des données ou expose
  quelque chose. **Astuce** (vert, ampoule) pour un gain de temps. **Au plus 2 encadrés par page.**
- **Mise en page** : voir `gabarit/LISEZMOI.md`. Chaque capture a une légende « Figure N.M — … » et est annoncée par
  une phrase qui se termine par « : » (le gabarit garde la phrase et la capture ensemble). Le rapport du gabarit
  doit afficher « DÉFAUTS : aucun » et la relecture en image doit donner zéro défaut avant de livrer.
- **RGPD** : chaque chapitre qui fait traiter des données personnelles (VPN, agent Windows, nettoyeur mail, filtrage
  web, IA, journaux) a un encadré court, **« Vos obligations »**, qui renvoie au dossier modèle
  `docs/RGPD-MODELE-CLIENT.md` (registre, information des salariés). Rôle d'ElectroniSafe : éditeur du logiciel,
  pas responsable du traitement chez le client.
- Les captures sont toutes prises en **thème clair**, dans la **langue de la notice**, sur les **données de
  démonstration** de l'aperçu (`outils/apercu-interface.py`). Jamais de donnée réelle d'un client.

Légende des fiches : **Objectif** · **Captures** (identifiant, voir `LISTE-CAPTURES.md`) · **Schémas** ·
**Encadrés** · **Source de vérité** (fichiers à relire au moment de rédiger).

---

## Pages liminaires

| Élément | Contenu prévu | Source de vérité |
|---|---|---|
| Couverture | logo, « IA-N Pare-feu », titre « Notice d'installation et d'utilisation », sous-titre (lecteur visé), schéma S1 en petit, version, date, electronisafe.cloud, GPL-3.0 | `VERSION`, `ui/statique/logo.svg` |
| Page 2 | mentions : éditeur ElectroniSafe SAS, licence, marques (`TRADEMARKS.md`), **statut du produit après l'audit** (phrase à reprendre telle que validée), contact sécurité `security@electronisafe.fr` | `README.md` (Statut, Sécurité), `TRADEMARKS.md`, `LICENCE` |
| Sommaire | cliquable, numéros de page automatiques | gabarit |
| Comment lire cette notice | les encadrés, la mention « Fonction récente », le glossaire, mode simple / mode avancé de l'interface | `ui/gabarits/base.html` (bascule de mode) |

## 1. Avant de commencer

**1.1 Ce que fait IA-N Pare-feu.** Objectif : en une page, ce que la machine protège (pare-feu, détection
d'intrusion, filtrage DNS, filtre mail, anti-rançon, sauvegardes intouchables, inventaire). Schéma : S1 (avant /
après). Source : `README.md` § Ce qu'il fait.

**1.2 Ce qu'il ne fait pas.** Objectif : limites honnêtes (ne remplace ni une sauvegarde débranchée, ni Microsoft
Defender réglé ; trafic chiffré inspecté seulement pendant la poignée de main ; DoH par adresse IP possible ; débit
inspecté limité par le processeur). Encadré : Attention « ne remplace pas une sauvegarde hors ligne ». Source :
`docs/MATERIEL.md` § 4.3 et § 5, `README.md`, `docs/FILTRAGE-WEB.md` § 6, `docs/BLOCAGE-PAYS.md` § 8, `docs/QOS.md` § 9.

**1.3 Le déroulé en 6 étapes.** Objectif : carte du parcours (acheter → installer → brancher → premier démarrage →
régler → entretenir), avec renvoi aux chapitres. Schéma : S9 (frise de 6 pictogrammes).

## 2. Ce qu'il faut acheter

**2.1 La machine du pare-feu : tout PC x86-64 qui tourne sans ramer.** Objectif : aucun modèle imposé ; minimum **mesuré** :
2 cœurs x86-64 de 2010 ou plus récents, 4 Go (8 Go avec le nettoyeur mail), 2 ports réseau, 32 Go de disque
conseillés (estimation). Débit inspecté par nombre de cœurs (tableau court tiré de MATERIEL). Source :
`docs/MATERIEL.md` § 1, § 2, § 4.2, § 4.5 (Core i5 = **estimé**).

**2.2 Trois exemples.** Tableau : petit bureau (mini-PC Core i3/i5, 2 ports 2,5 G), PME (PC de bureau recyclé + carte
réseau 4 ports), plus gros (serveur 8 ports). Schéma : S3 (les ports numérotés de chaque exemple). Encadré : Astuce
« un PC recyclé fait l'affaire : ajoutez une carte 4 ports ». Source : `docs/MATERIEL.md` § 2.

**2.3 Le disque des sauvegardes intouchables (facultatif).** Objectif : disque dédié, effacé à la préparation.
Encadré : Attention « le disque choisi sera entièrement effacé ». Source : `docs/INTEGRATION-sauvegardes.md` § 1b, § 2e.

**2.4 Le switch administrable (facultatif).** Objectif : mode « postes isolés ». Source : `docs/POSTES-ISOLES-SWITCH.md`.

**2.5 À prévoir aussi.** Câbles, clé USB 8 Go, écran et clavier pour l'installation, créneau de 30 min sans
coupure gênante, téléphone avec application d'authentification. Source : `docs/notice/NOTICE-fr.md` § 1 (à vérifier).

## 3. Brancher : pont transparent ou routeur

**3.1 Lequel choisir ?** Objectif : tableau de décision en 4 lignes (réseau existant à ne pas toucher → pont ;
réseau neuf ou plusieurs zones avec adresses séparées → routeur). Source : `docs/notice/NOTICE-fr.md` § 5.1,
`docs/SCHEMA-RESEAU.md`.

**3.2 Le mode pont (conseillé).** Objectif : « câble intelligent », aucune adresse ne change ; ports 1 Internet,
2 PC, 3 caméras, 4 serveurs ; sans ports 3-4 tout reste sur le port 2. Schémas : S1, S2a (câblage pont, ports
numérotés). Encadrés : Attention « ne jamais relier deux switchs branchés sur deux ports différents (boucle) » ;
Astuce « retour arrière en 10 secondes : remettre le câble de la box Internet dans le switch ». Source :
`README.md` § Branchement, `bin/ianpf-activer-pont`, `bin/ianpf-reseau`.

**3.3 Le mode routeur.** Objectif : chaque port = un réseau séparé ; plus complet, plus délicat. Schéma : S2b. Renvoi
au chapitre 6. Source : `docs/SCHEMA-RESEAU.md`, `ui/modules/interfaces.py`.

## 4. Installer

**4.1 Installer Ubuntu Server.** Objectif : version testée (Ubuntu 26.04 LTS ; Debian 13 et Ubuntu 24.04 « annoncés
compatibles, sans essai complet » — à reprendre selon l'état après audit), étapes de l'installateur Ubuntu en 6
lignes, réseau sur le port 1. Captures : pas de capture de l'installateur Ubuntu (marque tierce, change souvent) ;
texte seulement. Source : `README.md` § Matériel (Système), `install.sh` (contrôles de version).

**4.2 Installer IA-N Pare-feu : une commande.** Objectif : récupérer la version, **vérifier la signature**, lancer
`install.sh --production` ; rien ne change sur le réseau à ce stade ; noter le **code de mise en service** et
l'**empreinte du certificat**. Visuel : sortie de fin d'installation en **bloc texte** (pas une photo d'écran),
recopiée de l'installateur réel après l'audit. Encadrés : Attention « installation refusée sans la clé publique des
versions : normal » ; Astuce « notez le code et l'empreinte sur la fiche de mise en service (annexe A) ». Source :
`README.md` § Installation, `install.sh` (messages de fin), `docs/INTEGRATION-maj.md` § 2, § 4.

**4.3 Le jour du branchement.** Objectif : `ianpf-activer-pont`, le geste de câblage, « Pont actif », retour
automatique en 2 minutes. Visuel : bloc texte de la sortie « Pont actif » et de la sortie « ÉCHEC… retour
automatique ». Schéma : S2a avec la flèche du câble à déplacer. Encadré : Attention « faites-le hors des heures de
travail ». Source : `bin/ianpf-activer-pont`.

## 5. Premier démarrage

**5.1 Ouvrir l'interface.** Objectif : `https://<adresse>:8443` depuis un PC du réseau local ; avertissement du
navigateur normal ; **comparer l'empreinte**. Capture : C05b (page d'avertissement du navigateur — manuel, ou
schéma simplifié S10 si la capture d'un navigateur tiers pose problème). Encadré : Attention « si l'empreinte
diffère, n'allez pas plus loin ». Source : `ui/ianpf_ui.py` (port, certificat), `bin/ianpf-certificats`.

**5.2 L'assistant de mise en service.** Une sous-partie par étape, chacune avec sa capture :
- étape 1, langue et code de mise en service (12 caractères, usage unique) — **C01** ;
- étape 2, mot de passe (12 caractères minimum) — **C02** ;
- étape 3, double authentification obligatoire (QR à scanner ; FreeOTP, Aegis, Google ou Microsoft Authenticator) —
  **C03** ; Encadré : Astuce « gardez les codes de secours hors du pare-feu » (à confirmer : existe-t-il des codes
  de secours après l'audit ?) ;
- étape 4, protections (isolement automatique, caméras séparées, statistiques anonymes) — **C04**.
Encadré : Attention « il n'existe aucun mot de passe par défaut ». Source : `ui/gabarits/installation.html`,
`ui/ianpf_ui.py` (route `/installation`, verrouillages), `README.md` § Premier démarrage et § Sécurité.

**5.3 Se connecter ensuite.** Capture : **C05**. Objectif : verrouillages après échecs (5 essais / 15 min ; 10 mauvais
codes). Source : `ui/ianpf_ui.py` (`/connexion`), `README.md` § Sécurité.

**5.4 Lire le tableau de bord.** Capture : **C06** (état rouge : 1 machine isolée). Tableau vert / orange / rouge.
Source : `ui/gabarits/tableau.html`, `ui/ianpf_ui.py` (calcul du feu).

**5.5 « Que s'est-il passé ? » et les alertes.** Captures : **C07**, **C07b** (`/alertes`). Source :
`ui/modules/recit.py`, `ui/gabarits/recit.html`, `ui/gabarits/alertes.html`.

**5.6 Mode simple et mode avancé, réglages de base.** Captures : **C08**, **C09**. Source : `ui/gabarits/reglages.html`.

## 6. Interfaces et zones

**6.1 Voir les ports et les zones.** Capture : **C10** (mode pont). Source : `ui/modules/interfaces.py`,
`ui/gabarits/interfaces.html`, `docs/SCHEMA-RESEAU.md`.

**6.2 Passer en mode routeur, en sécurité.** Objectif : aperçu des changements → essai avec compte à rebours →
confirmation, retour seul au bout de 90 secondes sans confirmation. Captures : **C11** (aperçu), **C12** (essai en
cours), **C13** (mode routeur actif). Encadré : Attention « restez sur la page pendant l'essai ». Source :
`ui/gabarits/interfaces_apercu.html`, `interfaces_essai.html`, `ui/modules/interfaces.py`.

**6.3 Caméras, serveurs, invités : la matrice des zones.** Capture : **C14** (matrice). Source :
`ui/modules/interfaces.py` (`/interfaces/matrice`), `docs/REGLES.md`.

**6.4 Règles lisibles et redirections (mode avancé).** Captures : **C15** (`/regles`), **C16** (`/nat`). Encadré :
Attention « une redirection expose un appareil à Internet ». Source : `docs/REGLES.md`, `ui/modules/regles.py`.

## 7. Adresses IP et DHCP

**7.1 Voir et nommer les appareils.** Captures : **C17** (`/adresses`), **C18** (`/appareils`). Source :
`docs/ADRESSES-IP.md` § 1, `ui/modules/adresses.py`, `ui/modules/appareils.py`.

**7.2 Réserver une adresse fixe.** Capture : **C19** (formulaire de réservation ouvert). Source : `docs/ADRESSES-IP.md`.

**7.3 Passer le DHCP sur le pare-feu, sans coupure.** Objectif : ordre des gestes (activer ici, puis couper sur
la box Internet) ; fiches courtes par box opérateur (Livebox, Freebox, Bbox, SFR Box, autre). Capture : **C20**
(section DHCP). Encadré : Attention « deux serveurs DHCP sur le même réseau = pannes aléatoires ». Source :
`docs/ADRESSES-IP.md` § 3, clés `adr.box.*` de `ui/langues/adresses/fr.json`.

**7.4 Import / export et alertes d'adresses.** Source : `docs/ADRESSES-IP.md` § 4, § 6.

## 8. VPN : travailler à distance

**8.1 Préparer la box Internet.** Objectif : ouvrir un seul port UDP vers le pare-feu. Encadré : Astuce
« adresse qui change : DNS dynamique (chapitre 18) ». Source : `docs/INTEGRATION-vpn.md` § 1, `docs/SYSTEME.md` (DDNS).

**8.2 Groupes et droits.** Capture : **C24** (`/vpn/groupes`). Source : `ui/gabarits/vpn_groupes.html`.

**8.3 Créer un utilisateur.** Captures : **C22** (liste), **C23** (fiche), **C25** (mot de passe initial affiché une
fois). Encadré : Attention « le mot de passe initial n'est montré qu'une fois ». Source : `ui/modules/vpn.py`,
`ui/gabarits/vpn_utilisateur.html`, `vpn_mdp_initial.html`.

**8.4 Ajouter un appareil : QR ou fichier.** Capture : **C26** (configuration + QR, QR **fictif** de démonstration).
Source : `ui/gabarits/vpn_configuration.html`.

**8.5 Le portail VPN des utilisateurs** (l'utilisateur se sert seul : connexion, double authentification, ses
appareils). Captures : **C27a-d** (portail VPN : connexion, 2FA, appareils, configuration) — méthode manuelle, voir
`LISTE-CAPTURES.md`. Source : `ui/portail_vpn/portail_vpn.py`, `ui/portail_vpn/gabarits/*`,
`docs/INTEGRATION-vpn.md` § 2.

**8.6 Installer le client WireGuard** (Windows, Android, iPhone, macOS). Pas de capture des magasins
d'applications ; texte + lien officiel wireguard.com. Source : `docs/notice/NOTICE-fr.md` § 7.6.

**8.7 Relier deux sites.** Capture : **C28** (`/vpn/sites`). Schéma : S4b. Source : `docs/INTEGRATION-vpn.md`
(jeton d'appairage).

**8.8 Réglages et journal du VPN.** Captures : **C29** (`/vpn/reglages`), **C29b** (`/vpn/journal`). IPsec : une
phrase seulement, ou retiré si l'audit le désactive. Encadré : « Vos obligations » (journal des connexions = donnée
personnelle). Source : `ui/gabarits/vpn_reglages.html`, `docs/RGPD-MODELE-CLIENT.md` § 2.6.

Schéma du chapitre : S4 (téléphone ou portable → Internet → box Internet → pare-feu → réseau).

## 9. Agent pour les PC Windows

**9.1 À quoi il sert.** Objectif : pilote Defender, isole les postes voisins, fichiers appâts, battement vers le
pare-feu ; **ne bloque jamais la prise en main à distance**. Schéma : S7. Source : `docs/AGENT-POSTES.md` § 1 à 3.

**9.2 Créer un code d'appairage.** Captures : **C30** (`/postes`), **C31** (code créé). Source : `ui/modules/postes.py`.

**9.3 Installer à la main (MSI).** Captures : **C32a-c** (assistant d'installation MSI sur un Windows de test,
manuel). Source : `postes/agent-windows/installateur/`, `postes/agent-windows/construire.cmd`.

**9.4 Installer par stratégie de groupe (GPO).** Capture : **C33** (console GPMC sur machine de test, manuel) ou
étapes texte seulement. Source : `docs/AGENT-POSTES.md`, `docs/ISOLEMENT-POSTES.md` § Méthode 2.

**9.5 Installer par Intune.** Capture : **C34** (portail Intune sur un locataire de test, manuel — sinon texte seul).
Source : `docs/ISOLEMENT-POSTES.md` § Méthode 3.

**9.6 Le mode apprentissage (7 jours, réglable de 0 à 60).** Capture : **C35** (réglages des postes). Source :
`docs/AGENT-POSTES.md` § 3.6.

**9.7 La prise en main à distance n'est jamais bloquée.** Encadré : Astuce. Source : `docs/AGENT-POSTES.md` § 3.5, § 7.

**9.8 Ce que l'agent envoie, et désinstaller l'agent.** Encadré : « Vos obligations » (information des salariés,
texte prêt § 4.2 du dossier RGPD). Source : `docs/AGENT-POSTES.md` § 4, `docs/RGPD-MODELE-CLIENT.md` § 2.3 et § 4.2.

## 10. Sauvegardes et restauration

**10.1 Le principe.** Schéma : S5 (PC → partage du pare-feu → instantanés en lecture seule toutes les 15 min). Source :
`README.md` (Sauvegardes intouchables), `docs/INTEGRATION-sauvegardes.md`.

**10.2 Préparer le disque (une fois).** Bloc commande. Encadré : Attention « disque effacé ». Source :
`bin/ianpf-sauvegardes`, `docs/INTEGRATION-sauvegardes.md` § 1.

**10.3 Faire sauvegarder les PC.** Capture : **C36** (`/sauvegardes`, recadrée en haut : partage, place, instantanés).
Source : `ui/gabarits/sauvegardes.html`.

**10.4 Restaurer un fichier (Versions précédentes de Windows) ou tout un dossier.** Captures : **C37** (Windows
« Versions précédentes », manuel), **C38** (`/sauvegardes`, bas de page : restauration). Encadré : Attention
« une restauration complète remplace le contenu actuel ». Source : `docs/INTEGRATION-sauvegardes.md` § 4.

**10.5 Purge gelée en cas de chiffrement massif ; durées de conservation.** Source : `README.md`,
`docs/INTEGRATION-sauvegardes.md` § 2c. Encadré : « Vos obligations » (durées). Source RGPD : `docs/RGPD-MODELE-CLIENT.md` § 2.9.

**10.6 Sauvegarder la configuration du pare-feu.** Source : `bin/ianpf-sauvegardes`, `ui/modules/portail.py`
(sauvegarde chiffrée par le portail, option de l'abonnement facultatif : boutons Sauvegarder / Restaurer de la page
Abonnement, masqués si la licence ne la comprend pas ; renvoi au § 20).

## 11. Une machine est isolée : que faire

**11.1 Pourquoi elle l'a été** (indice fort / indices faibles, durée 4 h, au plus 3 isolements « faibles »).
Schéma : S8 (logigramme). Capture : **C39** (fiche machine, `/machine/…`). Source : `README.md` (Anti-rançon),
`agent/ianpf_agent.py`, `ui/gabarits/machine.html`.

**11.2 Les gestes, dans l'ordre** (débrancher, vérifier avec l'antivirus, libérer). Capture : **C40** (bouton
« Libérer » sur le tableau de bord). Encadré : Attention « ne libérez pas une machine sans l'avoir vérifiée ».
Source : `bin/ianpf-liberer`, `ui/gabarits/guide.html` (guide anti-rançon).

**11.3 Régler sur « me prévenir seulement ».** Source : `ui/gabarits/reglages.html`.

## 12. Mises à jour

**12.1 Gratuites pour tous, vérifiées par signature.** Capture : **C41** (`/mises-a-jour`). Source :
`docs/INTEGRATION-maj.md`, `bin/ianpf-maj`, `ui/modules/mises_a_jour.py`.

**12.2 Mettre à jour à la main (bouton ou commande), retour automatique A/B.** Capture : **C42** (`/portail`, bloc
« Mises à jour (gratuites pour tous) »). Source : `docs/INTEGRATION-portail.md` § 6.

**12.3 Site sans Internet : dépôt d'une version.** Source : `docs/INTEGRATION-maj.md` § 5.

## 13. Filtrage web par catégories

Objectif : choisir des catégories (listes UT1), tester une adresse, limites (HTTPS : pas de page de blocage
lisible). Captures : **C43** (`/web`), **C43b** (test d'une adresse). Encadré : « Vos obligations » (information
des salariés). Source : `docs/FILTRAGE-WEB.md` § 1, 2, 4, 5, 6 ; `ui/modules/web.py`.

## 14. Blocage par pays

Objectif : préréglages, liste blanche, limites (VPN et relais contournent). Capture : **C44** (`/pays`). Source :
`docs/BLOCAGE-PAYS.md` § 1, 8 ; `ui/modules/pays.py`.

## 15. Priorité de bande passante (QoS)

Objectif : anti-engorgement, priorités (visio, téléphonie), mesure sur demande. Capture : **C45** (`/qos`). Source :
`docs/QOS.md` § 1, 5, 9 ; `ui/modules/qos.py`.

## 16. Nettoyeur de boîtes mail et défi humain

**16.1 Ce qu'il fait** (analyse locale, rien n'est envoyé ailleurs, arnaques classées). Capture : **C46**
(`/courrier`). Source : `docs/NETTOYEUR-MAIL.md` § 1, 4.

**16.2 Relier une boîte** (Gmail, Microsoft 365, IMAP). Captures : **C47** (`/courrier/ajouter`, simple), **C47b**
(avancé replié/déplié), **C47c** (erreur de connexion). Encadré : Attention « mot de passe d'application ». Source :
`docs/NETTOYEUR-MAIL.md` § 3 ; `ui/gabarits/courrier_compte.html`.

**16.3 Le défi humain** (expéditeur inconnu : message de vérification, quarantaine, libération). Capture : **C48**
(section défi). Source : `agent/ianpf_courrier_defi.py`, `ui/modules/courrier.py` (`/courrier/defi/*`).

**16.4 Ce qui a été envoyé.** Capture : **C49** (`/courrier/envoye`). Encadré : « Vos obligations » (texte § 4.4 du
dossier RGPD). Source : `docs/RGPD-MODELE-CLIENT.md` § 2.4, § 4.4.

## 17. Assistant IA et autodéfense

**17.1 Choisir son IA** (locale recommandée, ou service externe) ; ce qui part vers un service externe. Capture :
**C50** (`/ia`). Source : `docs/IA-AUTONOME.md` § 6 ; `ui/gabarits/ia.html`.

**17.2 Les garde-fous codés** (liste fermée de ce que l'IA peut faire seule ; ce qu'elle ne peut jamais faire :
couper une protection, ouvrir un port, changer un réglage). Tableau « peut / ne peut pas ». Capture : **C51**
(propositions de l'assistant / journal). Source : `docs/IA-AUTONOME.md` § 1, 2, 3.

**17.3 Interrupteur et annulation.** Encadré : Astuce. Source : `docs/IA-AUTONOME.md` § 4, 5. Encadré : « Vos
obligations » (AI Act / information, § 4.3 du dossier RGPD). Limites : `docs/IA-AUTONOME.md` § 9.

## 18. Système, vie privée et ce qui est envoyé

**18.1 Ce qui est envoyé** (statistiques anonymes : le message exact, désactivation). Capture : **C52**
(`/transparence`). Source : `README.md` § Statistiques anonymes, `agent/ianpf_stats.py`.

**18.2 Journaux distants, SNMP, DNS dynamique, certificat, rapports.** Captures : **C53** (`/systeme`), **C53b**
(onglet rapports). Source : `docs/SYSTEME.md`.

**18.3 Votre dossier RGPD.** Objectif : où trouver le modèle, que remplir. Source : `docs/RGPD-MODELE-CLIENT.md` § 0, 1.

## 19. Assistance

**19.1 Gratuite : la communauté** (où poser une question, quoi joindre). **19.2 Payante (facultative).** Capture :
**C54** (`/assistance`). Objectif : tarifs affichés avant tout paiement, accord à chaque action, accès coupé
automatiquement, compte rendu. Source : `docs/ASSISTANCE.md`, `docs/ASSISTANCE-PAYANTE.md` § 1 à 3.
Le README dit désormais : « l'abonnement n'inclut pas de support ; l'assistance à distance payante est vendue à part »,
avec un **tarif abonné** et un tarif non abonné (par bloc de 15 min, `docs/ASSISTANCE-PAYANTE.md`). La notice reprendra **uniquement** les tarifs et conditions publiés sur le portail le jour de la rédaction.

## 20. L'abonnement facultatif (tarifs affichés dans la page Abonnement)

**20.1 Ce qu'il apporte, ce qui reste gratuit.** Tableau deux colonnes : gratuit (logiciel complet, **toutes** les
mises à jour de sécurité, toutes les protections, alertes locales courriel / ntfy, sauvegardes locales) / abonnement
(mises à jour automatiques ; sauvegarde chiffrée de la configuration par le portail, illisible pour lui ; alertes du
portail sur le téléphone ; console multi-sites). Encadrés : Astuce « aucune fonction de sécurité n'en dépend ; à
l'expiration ou à la résiliation, seules ces options s'arrêtent » ; À savoir « une option n'agit que si le portail la
propose et si l'administrateur l'accepte sur le pare-feu ». Source : `docs/INTEGRATION-portail.md` § 1, `README.md`
§ Gratuit, `docs/notice/NOTICE-fr.md` § 11.

**20.2 S'abonner, pas à pas, depuis la page Abonnement du pare-feu** : voir les offres (mensuel, 1 an, 2 ans) →
payer sur la page Stripe → le pare-feu se relie seul ; le compte de l'espace client est créé à l'achat (courriel
d'invitation, double authentification TOTP obligatoire). Captures : **P01 à P04** (environnement de test, voir
`LISTE-CAPTURES.md`). Source : page Abonnement, `docs/notice/NOTICE-fr.md` § 11, portail ElectroniSafe (parcours
réel à relever le jour de la rédaction).

**20.3 Relier le pare-feu avec la clé.** Captures : **C55** (`/portail` non relié, champ « Clé de licence »), **C56**
(relié : site, options, dernier rapport), **C57** (code de récupération affiché une fois). Encadré : Attention
« notez le code de récupération hors du pare-feu : sans lui, la sauvegarde par le portail ne peut pas être
déchiffrée ». Source : `ui/gabarits/portail.html`, `ui/langues/portail/fr.json`, `agent/ianpf_portail.py`.

**20.4 L'espace client et la console multi-sites.** Objectif : `https://portail.electronisafe.cloud/pare-feu/espace/` ;
licences (échéance, jours restants, clé masquée), résiliation / reprise, renouvellement, factures, sauvegardes
(télécharger, effacer), compte (mot de passe, export des données, suppression) ; console : état de chaque pare-feu
relié, nom du site, dernier rapport. Captures : **P05**, **P06** (portail). Source : portail ElectroniSafe.

**20.4 bis Alertes du portail sur le téléphone.** Objectif : créer l'accès dans l'espace client, l'ajouter à l'application
gratuite ntfy, envoyer un essai ; serveur ntfy d'ElectroniSafe hébergé dans l'UE, courriel de secours facultatif ; événements critiques seulement, 20 par heure au plus, gardés 30 jours.
Encadré : À savoir « distinctes des alertes locales gratuites (courriel, ntfy), qui restent disponibles ».

**20.4 ter Réinstaller le pare-feu.** Objectif : espace client, « Libérer pour réinstallation » (code TOTP, 3 fois par
30 jours) → pare-feu réinstallé, page Abonnement, « J'ai déjà une clé » (la licence revient avec son échéance) →
« Restaurer » avec l'ancien code de récupération.

**20.5 Ce qui part vers le portail** (liste exacte, jamais d'adresse IP ni de nom d'appareil). Source :
`docs/INTEGRATION-portail.md` § 8, 9 ; clés `portail.env_*`.

**20.6 Résilier.** Objectif : résiliation dans l'espace client (ou « Arrêter le renouvellement » sur la page Abonnement) + « Délier » sur le pare-feu (efface licence, jeton, clé de
sauvegarde) ; à l'expiration, tout continue à fonctionner. Captures : **P07** (résiliation, portail), **C58**
(confirmation « Délier »). Source : clés `portail.delier*`, `portail.etat_expire`.

## 21. Désinstaller

Objectif : remettre le câblage d'origine **d'abord** (sinon refus), `ianpf-desinstaller` (garde réglages et
données) ou `--tout`. Encadré : Attention « remettez le câble de la box Internet dans le switch avant ». Source :
`bin/ianpf-desinstaller` (en-tête), `docs/BLOCAGE-PAYS.md` § 5, `docs/QOS.md` § 8.3.

## 22. Dépannage

Tableau « Symptôme → Cause probable → Que faire » (Internet coupé après le branchement, page inaccessible, code
refusé, téléphone perdu / double authentification, machine isolée à tort, sauvegarde pleine, VPN qui ne se connecte
pas, mail non relié, mise à jour refusée, ralentissements = capacité d'inspection atteinte). Source :
`docs/notice/NOTICE-fr.md` § 14 (à mettre à jour), `docs/MATERIEL.md` § 4.4, retours de l'audit (`docs/audit/`).

## 23. Limites

Partie « Limites » de la notice (`docs/notice/NOTICE-fr.md` § 15), même texte : usurpation ARP entre deux postes d'un
même switch aval (remède : DAI + DHCP snooping sur le switch ; **pas dans l'AIPD**) ; mise à jour de sécurité d'unbound
(l'ancienne version reste active jusqu'au redémarrage du service ; services relancés seuls, un par un ; DNS : relève sans coupure ou redémarrage à 3 h selon la mesure, **à réaligner après le passage 14**). Le débit n'est plus une limite : chiffres mesurés dans la notice § 1 (serveur de test de 2010, cœurs choisis automatiquement : TCP 1,24, HTTP 1,12, HTTPS 2,30 Gb/s ; aucun chiffre sur N97/N100/N150, non mesurés ; 1 Gbit/s et plus = processeur récent).

## 24. Glossaire

Termes : box Internet, pare-feu, pont transparent, routeur, port, zone, DHCP, adresse IP, DNS, VPN, WireGuard,
double authentification (TOTP), empreinte de certificat, instantané, rançongiciel, isolement, GPO, Intune, MSI,
QoS, IMAP, SPF/DKIM/DMARC, liste blanche. Source : `docs/notice/NOTICE-fr.md` § 15.

## Annexes

- **A. Fiche de mise en service à remplir** (adresse du pare-feu, empreinte, date, emplacement du code de
  récupération — **jamais** le mot de passe). Une page, à imprimer.
- **B. Caractéristiques et mesures** (tableau court de `docs/MATERIEL.md` § 1, avec la date de mesure).
- **C. Logiciels libres utilisés et licences** (Suricata, nftables, Unbound, Rspamd, ClamAV, CrowdSec, Samba,
  WireGuard, icônes Lucide ISC, listes UT1, DB-IP Lite). Source : `README.md` § Licence, SBOM `/a-propos/sbom.cdx.json`,
  `ui/statique/LICENCE-icones.txt`, `docs/FILTRAGE-WEB.md` § 1, `docs/BLOCAGE-PAYS.md` § 2.

## Schémas à dessiner (SVG, charte du gabarit)

| Id | Sujet | Utilisé en |
|---|---|---|
| S1 | avant / après (box Internet → switch, puis box Internet → pare-feu → réseau) — **prototype fait** : `essai/schemas/pont-avant-apres.svg` | couverture, 1.1, 3.2 |
| S2a | câblage en mode pont, ports 1 à 4 numérotés, flèche « câble à déplacer » | 3.2, 4.3 |
| S2b | mode routeur : un réseau par port (PC, caméras, serveurs, invités) | 3.3, 6 |
| S3 | les trois exemples de machines, ports numérotés | 2.2 |
| S4 / S4b | VPN nomade ; VPN entre deux sites | 8 |
| S5 | sauvegardes : PC → partage → instantanés en lecture seule | 10.1 |
| S6 | abonnement facultatif : pare-feu ↔ portail, ce qui part / ce qui ne part jamais | 20 |
| S7 | agent Windows : postes → pare-feu (battement), Defender, appâts | 9.1 |
| S8 | logigramme de l'isolement (indice fort / indices faibles → isolé → vérifier → libérer) | 11.1 |
| S9 | frise des 6 étapes | 1.3 |
| S10 | (si pas de capture de navigateur) avertissement de certificat + où lire l'empreinte | 5.1 |

## Points à vérifier après l'audit, avant d'écrire une ligne

1. Fonctions retirées, désactivées par défaut ou modifiées par l'audit (relire `docs/audit/*` et le journal de la
   version) ; mettre à jour la liste des captures en conséquence.
2. Statut du produit et phrase « prototype » (README) : reprendre la formulation validée.
3. Codes de secours de la double authentification, verrouillages : valeurs réelles dans `ui/ianpf_ui.py`.
4. Tarifs et CGV de l'assistance, prix et parcours de l'abonnement facultatif : uniquement ce qui est publié sur le portail.
5. Vocabulaire de l'interface : plus aucun « box » pour notre machine dans les captures (vérifier `ui/langues/*/fr.json`,
   ex. « Code d'installation » à l'étape 1 contre « code de mise en service » dans la notice : aligner l'un ou l'autre).
6. Systèmes d'exploitation réellement testés (Ubuntu 26.04 ; Debian 13 / Ubuntu 24.04 ?).
