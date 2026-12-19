# Captures à refaire après l'audit (FR et EN)

> **Toutes** les captures de la notice finale sont à refaire après l'audit, sur la version validée. Les captures
> actuelles (`docs/notice/captures/fr|en/`, `docs/captures/`) **ne sont pas réutilisables** : prises à 1280 px de
> large et au facteur 1, elles sortent entre 4 et 5,6 pt une fois imprimées (texte illisible, contrôle du gabarit
> en échec), et certaines montrent l'ancien vocabulaire (« Box de sécurité réseau », « box »).
> Manifeste exploitable par l'outil (même liste, mêmes identifiants) : `gabarit/captures-manifeste.json`.

## 1. Méthode standard (pages de l'interface d'administration)

Tout se fait **en local**, sur les **données de démonstration** de l'aperçu (aucune box, aucun banc, aucune donnée
réelle) :

```
python outils/apercu-interface.py --port 8767                       # terminal 1 : aperçu sur 127.0.0.1
python docs/notice-finale/gabarit/captures.py docs/notice-finale/gabarit/captures-manifeste.json ^
       --base http://127.0.0.1:8767 --sortie docs/notice-finale/captures          # terminal 2 : FR et EN
python docs/notice-finale/gabarit/captures.py ... --lang en --seulement 06-dashboard   # une seule, en anglais
```

Réglages imposés par l'outil (ne pas changer sans refaire l'essai de mise en page) :

| Réglage | Valeur | Pourquoi |
|---|---|---|
| Fenêtre | **1024 px** de large | le contenu (`main#contenu`) fait ≈ 788 px : à l'échelle commune de la notice (0,62 pt par px), 14 px d'interface sortent à ≈ 8,7 pt |
| Facteur d'échelle | **2** | image nette à l'impression (≈ 300 points par pouce) |
| Thème / langue | `?theme=clair&lang=fr` ou `&lang=en` | identique dans toute la notice |
| Mode | `?mode=simple` ou `?mode=avance` (selon l'entrée) | la notice explique le mode simple d'abord |
| Cadre | `main#contenu` (sans la barre latérale) ; `fenetre` seulement pour montrer la navigation (C06n) | moins large = plus lisible |
| Recadrage | `coupe` = hauteur maximale en px CSS ; la coupe se cale sur le **bas du dernier bloc entier**, les blocs suivants sont masqués, marge basse 24 px | aucune carte, aucun graphique, aucune ligne tranchée ; l'outil avertit si la bande du bas n'est pas unie |

Après la prise : **construire la notice** (le gabarit contrôle la lisibilité : défaut si le texte d'interface
imprimé passe sous 6 pt) puis **relecture en image** de chaque capture.

Contrôles avant d'accepter une capture :
- aucune donnée réelle : seulement les données de démonstration (`192.168.10.x`, `*.example`, `*.test`, noms
  `PC-COMPTA-01`…) ; QR codes et clés **fictifs** ;
- vocabulaire de l'interface : « pare-feu », jamais « box » pour notre machine (sinon : corriger la traduction,
  pas la capture) ;
- même date / heure de démonstration sur toutes les captures d'un même chapitre si possible ;
- légende de la notice alignée sur ce que montre la capture recadrée.

## 2. Méthodes particulières

| Méthode | Captures | Comment |
|---|---|---|
| **Bloc texte** (pas de capture) | sorties d'`install.sh`, `ianpf-activer-pont`, `ianpf-desinstaller` | recopier la sortie réelle de la version validée (journal de l'audit ou du banc) dans un bloc de code de la notice : plus net, traduisible, sans photo d'écran |
| **Rendu hors ligne** | C27a-d (portail VPN des utilisateurs) | le portail VPN n'est pas servi par l'aperçu ; deux voies : (a) petit script de rendu des gabarits `ui/portail_vpn/gabarits/*.html` avec des données fictives (à écrire, hors de cette préparation, car c'est du code) ; (b) capture sur le banc **après l'audit et avec l'accord du client** |
| **Machine Windows de test** | C32a-c (MSI), C33 (GPO), C34 (Intune), C37 (Versions précédentes) | machine virtuelle Windows de test, domaine / locataire de test, aucune donnée réelle ; Windows en FR puis en EN ; à défaut, texte seul (C33, C34) |
| **Navigateur réel** | C05b (avertissement de certificat) | sur le pare-feu de test après l'audit, avec accord ; à défaut, schéma S10 |
| **Portail ElectroniSafe** | P01 à P07 | environnement de **test** du portail (géré par une autre équipe), compte fictif, paiement en **mode test** du prestataire avec sa carte de test publiée, clé de licence de test masquée en partie ; rien de réel |

## 3. Liste complète

Colonnes : identifiant · fichier FR · fichier EN · page de l'aperçu (paramètres ajoutés par l'outil :
`?theme=clair&lang=fr|en&mode=…`) · état / données à montrer · chapitre du plan. « ⚑ » = état ou sélecteur à
confirmer au moment de la prise (clé `a_verifier` du manifeste).

### Mise en service et prise en main
| Id | Fichier FR | Fichier EN | Page | État à montrer | § |
|---|---|---|---|---|---|
| C01 | 01-mise-en-service-code | 01-setup-code | `/installation?etape=1` | langue choisie, champ du code vide | 5.2 |
| C02 | 02-mise-en-service-mot-de-passe | 02-setup-password | `/installation?etape=2` | champs vides, règle des 12 caractères visible | 5.2 |
| C03 | 03-mise-en-service-double-authentification | 03-setup-two-factor | `/installation?etape=3` | QR fictif de démonstration | 5.2 |
| C04 | 04-mise-en-service-protections | 04-setup-protections | `/installation?etape=4` | choix par défaut | 5.2 |
| C05 | 05-connexion | 05-sign-in | `/connexion` | formulaire vide | 5.3 |
| C05b | 05b-avertissement-certificat | 05b-certificate-warning | navigateur réel | avertissement + empreinte | 5.1 |
| C06 | 06-tableau-de-bord | 06-dashboard | `/` simple, coupe 760 | feu rouge, 1 machine isolée | 5.4, présentation |
| C06n | 06n-tableau-de-bord-navigation | 06n-dashboard-navigation | `/` simple, fenêtre 640 px de haut | barre latérale visible (où sont les pages) | 5.4 |
| C07 | 07-que-s-est-il-passe | 07-what-happened | `/recit` simple | récit des 7 jours | 5.5 |
| C07b | 07b-alertes | 07b-alerts | `/alertes` simple | liste filtrée | 5.5 |
| C08 | 08-reglages-simple | 08-settings-simple | `/reglages` simple | réglages de base | 5.6 |
| C09 | 09-reglages-avance | 09-settings-advanced | `/reglages` avancé | réglages complets | 5.6 |

### Interfaces, zones, adresses
| Id | Fichier FR | Fichier EN | Page | État à montrer | § |
|---|---|---|---|---|---|
| C10 | 10-interfaces-pont | 10-interfaces-bridge | `/interfaces` avancé | mode pont, 4 ports | 6.1 |
| C11 | 11-interfaces-apercu | 11-interfaces-preview | `/interfaces/apercu` | changements prévus | 6.2 |
| C12 | 12-interfaces-essai | 12-interfaces-trial | `/interfaces/essai` | compte à rebours visible | 6.2 |
| C13 | 13-interfaces-routeur | 13-interfaces-router | `/interfaces` ⚑ | mode routeur actif | 6.2 |
| C14 | 14-matrice-des-zones | 14-zone-matrix | `/interfaces` ⚑ | matrice PC / caméras / serveurs / invités | 6.3 |
| C15 | 15-regles | 15-rules | `/regles` avancé | règles lisibles | 6.4 |
| C16 | 16-redirections | 16-port-forwarding | `/nat` avancé | redirection inactive préparée | 6.4 |
| C17 | 17-adresses-ip | 17-ip-addresses | `/adresses` avancé | machines nommées | 7.1 |
| C18 | 18-appareils | 18-devices | `/appareils` simple | nouvel appareil signalé | 7.1 |
| C19 | 19-adresse-reservee | 19-reserved-address | `/adresses` ⚑ | formulaire « Réserver » ouvert | 7.2 |
| C20 | 20-dhcp | 20-dhcp | `/adresses` ⚑ | section DHCP | 7.3 |

### VPN
| Id | Fichier FR | Fichier EN | Page | État à montrer | § |
|---|---|---|---|---|---|
| C22 | 22-vpn-utilisateurs | 22-vpn-users | `/vpn` avancé | liste des utilisateurs | 8.3 |
| C23 | 23-vpn-fiche-utilisateur | 23-vpn-user-account | `/vpn/utilisateur/direction` | fiche, droits, appareils | 8.3 |
| C24 | 24-vpn-groupes | 24-vpn-groups | `/vpn/groupes` | groupes et droits | 8.2 |
| C25 | 25-vpn-mot-de-passe-initial | 25-vpn-initial-password | `/vpn` ⚑ | mot de passe initial (fictif) affiché une fois | 8.3 |
| C26 | 26-vpn-configuration-qr | 26-vpn-configuration-qr | `/vpn/utilisateur/direction` ⚑ | QR fictif + fichier | 8.4 |
| C27a-d | 27a…27d-portail-vpn-… | 27a…27d-vpn-portal-… | portail VPN (rendu hors ligne) | connexion, 2FA, appareils, configuration | 8.5 |
| C28 | 28-vpn-sites | 28-vpn-site-to-site | `/vpn/sites` | un site relié | 8.7 |
| C29 | 29-vpn-reglages | 29-vpn-settings | `/vpn/reglages` | port, durée d'invitation | 8.8 |
| C29b | 29b-vpn-journal | 29b-vpn-log | `/vpn/journal` | connexions de démonstration | 8.8 |

### Postes Windows, sauvegardes, isolement
| Id | Fichier FR | Fichier EN | Page | État à montrer | § |
|---|---|---|---|---|---|
| C30 | 30-postes-windows | 30-windows-pcs | `/postes` avancé | postes reliés, un en apprentissage | 9.2 |
| C31 | 31-postes-code | 31-windows-pcs-code | `/postes` ⚑ | code d'appairage fictif affiché | 9.2 |
| C32a-c | 32a-msi-accueil… | 32a-msi-welcome… | Windows de test | accueil, saisie du code, fin | 9.3 |
| C33 | 33-gpo | 33-group-policy | domaine de test | affectation du MSI | 9.4 |
| C34 | 34-intune | 34-intune | locataire de test | application Win32 | 9.5 |
| C35 | 35-postes-reglages | 35-windows-pcs-settings | `/postes` ⚑ | apprentissage 7 jours | 9.6 |
| C36 | 36-sauvegardes | 36-backups | `/sauvegardes` simple, coupe 900 | partage, place, instantanés | 10.3 |
| C37 | 37-windows-versions-precedentes | 37-windows-previous-versions | Windows de test | onglet « Versions précédentes » | 10.4 |
| C38 | 38-sauvegardes-restaurer | 38-backups-restore | `/sauvegardes` ⚑ | carte « Restaurer tout le partage » (4 lignes) | 10.4 |
| C39 | 39-machine-isolee | 39-isolated-machine | `/machine/…` ⚑ | motif de l'isolement | 11.1 |
| C40 | 40-liberer | 40-release | `/` ⚑ | carte « Machines isolées », bouton Libérer | 11.2 |

### Mises à jour, filtrage, mail, IA, système, assistance, service
| Id | Fichier FR | Fichier EN | Page | État à montrer | § |
|---|---|---|---|---|---|
| C41 | 41-mises-a-jour | 41-updates | `/mises-a-jour` | version installée, retour possible | 12.1 |
| C42 | 42-portail-mises-a-jour | 42-portal-updates | `/portail` ⚑ | bloc « Mises à jour (gratuites pour tous) » | 12.2 |
| C43 | 43-filtrage-web | 43-web-filtering | `/web` avancé | catégories cochées | 13 |
| C43b | 43b-filtrage-web-test | 43b-web-filtering-test | `/web` ⚑ | test d'une adresse `.example` | 13 |
| C44 | 44-blocage-pays | 44-country-blocking | `/pays` avancé | préréglage appliqué | 14 |
| C45 | 45-bande-passante | 45-bandwidth | `/qos` avancé | priorités | 15 |
| C46 | 46-nettoyeur-mail | 46-mail-cleaner | `/courrier` simple | boîte reliée, messages classés (fictifs `.test`) | 16.1 |
| C47 | 47-relier-une-boite | 47-link-mailbox | `/courrier/ajouter` simple | formulaire | 16.2 |
| C47b | 47b-relier-une-boite-avance | 47b-link-mailbox-advanced | `/courrier/ajouter` ⚑ | partie avancée dépliée | 16.2 |
| C47c | 47c-relier-une-boite-erreur | 47c-link-mailbox-error | `/courrier/ajouter` ⚑ | message d'erreur | 16.2 |
| C48 | 48-defi-humain | 48-human-challenge | `/courrier` ⚑ | défi envoyé, quarantaine | 16.3 |
| C49 | 49-courrier-envoye | 49-mail-sent | `/courrier/envoye` | messages envoyés | 16.4 |
| C50 | 50-assistant-ia | 50-ai-assistant | `/ia` simple | choix de l'IA, propositions | 17.1 |
| C51 | 51-autodefense-journal | 51-self-defence-log | `/ia` ⚑ | journal de l'autodéfense | 17.2 |
| C52 | 52-ce-qui-est-envoye | 52-what-is-sent | `/transparence` | message des statistiques | 18.1 |
| C53 | 53-systeme | 53-system | `/systeme` avancé | onglets | 18.2 |
| C53b | 53b-systeme-rapports | 53b-system-reports | `/systeme/rapports` | rapport de démonstration | 18.2 |
| C54 | 54-assistance | 54-support | `/assistance` | tarifs affichés avant paiement | 19.2 |
| C55 | 55-portail-non-relie | 55-portal-not-linked | `/portail` ⚑ | champ « Clé de licence » (l'aperçu montre aujourd'hui l'état relié) | 20.3 |
| C56 | 56-portail-relie | 56-portal-linked | `/portail` avancé | site, options, dernier rapport | 20.3 |
| C57 | 57-code-de-recuperation | 57-recovery-code | `/portail` ⚑ | code fictif affiché une fois | 20.3 |
| C58 | 58-delier | 58-unlink | `/portail` ⚑ | confirmation « Délier » | 20.6 |
| P01-P07 | p01…p07-portail-… | p01…p07-portal-… | portail ElectroniSafe (test) | compte, sites, paiement test, clé, console, résiliation | 20 |

Total : 77 entrées (FR et EN, soit 154 images), dont 58 prises automatiquement sur l'aperçu, 19 manuelles ou
hors aperçu. Les identifiants C21 et C21b sont libres (réservés si un chapitre « zones » est ajouté).

## 4. Points à régler avant la prise (aucun code n'a été modifié pour cette préparation)
1. Libellé de l'étape 1 de l'assistant : « Code d'installation » (avec apostrophe droite) alors que la notice dit
   « code de mise en service » : aligner le libellé dans `ui/langues/*` (ou la notice).
2. État « portail non relié » et « code de récupération affiché » absents de l'aperçu : à ajouter à
   `outils/apercu-interface.py` (petite option d'état) ou capturer sur le banc après l'audit.
3. Sélecteurs ⚑ : à relever dans les gabarits après l'audit (les pages peuvent changer).
