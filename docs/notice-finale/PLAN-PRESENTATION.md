# Plan de la page de présentation (FR / EN) : préparation

> **Statut : PRÉPARATION.** Textes définitifs à écrire **après l'audit**, d'après le produit validé. Les phrases
> ci-dessous sont des **ébauches de structure**, pas des textes à publier.

## 1. Trois usages, un seul contenu

| Support | Forme | Contraintes |
|---|---|---|
| **README GitHub** (`README.md` / `README.en.md`, en tête) | Markdown GitHub : pas de CSS, icônes en `<img src="docs/presentation/icones/x.svg" width="28">`, blocs dans un tableau à 2 colonnes, schéma avant/après en SVG du dépôt | le reste du README (technique, installation détaillée, sécurité) reste dessous, inchangé |
| **Page de téléchargement du portail** ElectroniSafe | HTML, charte de l'interface (`ui/statique/style.css` : neutres + vert émeraude `#047857`, police système) | page gérée par l'équipe du portail : on lui livre le texte FR/EN, les SVG et la maquette ; aucun script externe |
| **Tête de notice** | 1re page après le sommaire (« Pourquoi IA-N Pare-feu ») ; mêmes blocs, version imprimée | gabarit `gabarit/notice.css` |

Ordre identique partout : **problème → solution en blocs → avant/après → pourquoi l'installer → ce qu'il ne fait
pas → démarrer en 3 étapes**.

## 2. Ton

Factuel et modeste : on décrit, on ne promet pas. Pas de superlatif (« le plus sûr », « imparable »), pas de peur
(« êtes-vous la prochaine victime ? »). **Aucun nom de concurrent** dans les titres, slogans ou blocs.
⚠️ Le README actuel renvoie à « face à Sophos XGS et Fortinet FortiGate » (`docs/COMPARATIF.md`) dans le corps du
texte : ce lien reste hors de la partie présentation (à garder plus bas, ou à retirer : décision du client).
Vocabulaire : « pare-feu », jamais « box » pour notre machine. Statut du produit : la phrase validée après
l'audit, visible dès le haut de la page (aujourd'hui : « prototype prouvé sur banc, pas encore en production »).

## 3. Structure détaillée

### 3.1 Titre et sous-titre
- FR (ébauche) : « IA-N Pare-feu — un pare-feu libre et gratuit pour protéger une petite entreprise ».
- EN (draft): "IA-N Pare-feu — a free and open-source firewall to protect a small business".
- Sous la ligne : statut du produit + version + liens « Télécharger » / « Notice (PDF) ».

### 3.2 Le problème, en 3 phrases chiffrées (sources : § 6)
- FR (ébauche) :
  1. « En 2025, les PME, TPE et ETI représentent près de la moitié (48 %) des victimes de rançongiciel connues de
     l'ANSSI. [1] »
  2. « Le piratage de compte est la première menace signalée par les professionnels (+45 % en un an), et
     l'hameçonnage la première menace tous publics confondus (+70 %). [2] »
  3. « Cybermalveillance.gouv.fr a assisté plus de 500 000 victimes en 2025, 20 % de plus qu'en 2024. [2] »
- EN (draft):
  1. "In 2025, SMEs and mid-size companies made up 48% of the ransomware victims known to ANSSI, France's
     national cybersecurity agency. [1]"
  2. "Account takeover is the top threat reported by businesses (+45% in one year); phishing is the top threat
     overall (+70%). [2]"
  3. "France's national cyber-assistance service helped more than 500,000 victims in 2025, 20% more than in 2024. [2]"
- Renvois [1] [2] en petits caractères sous le bloc, avec le titre du document, l'année et le lien.
- **Ne pas** ajouter de chiffre non vérifié dans la source (voir § 6.3).

### 3.3 Blocs illustrés (8 blocs : icône + titre + 2 lignes)

Icônes : jeu **Lucide** (licence ISC) déjà utilisé, `ui/statique/icones.svg` (id entre parenthèses). Trait
1,75 px, couleur `#047857` sur pastille `#e8f5ef`.

| # | Icône (id) | Titre FR / EN | 2 lignes (idée, à rédiger) | Source de vérité |
|---|---|---|---|---|
| 1 | `bouclier-ok` | Pare-feu et détection d'intrusion / Firewall and intrusion prevention | Filtre ce qui entre et sort ; bloque les attaques connues (Suricata) ; bannit les attaquants (CrowdSec). | `README.md` § Ce qu'il fait |
| 2 | `bouclier-alerte` | Anti-rançon / Anti-ransomware | Isole une machine qui chiffre des fichiers en masse ; on la libère d'un clic. | `README.md`, `docs/AGENT-POSTES.md` |
| 3 | `sauvegarde` | Sauvegardes intouchables / Immutable backups | Instantané en lecture seule toutes les 15 min, hors de portée du réseau ; restauration en un clic. | `docs/INTEGRATION-sauvegardes.md` |
| 4 | `filtre` | Filtrage DNS et web / DNS and web filtering | Domaines malveillants bloqués ; catégories web au choix. | `README.md`, `docs/FILTRAGE-WEB.md` |
| 5 | `envoi` | Mail : pièces piégées et arnaques / Mail: traps and scams | Virus, pièces jointes déguisées, usurpations ; défi humain pour les expéditeurs inconnus. | `docs/NETTOYEUR-MAIL.md` |
| 6 | `cadenas` | VPN pour le travail à distance / VPN for remote work | WireGuard, un QR code par téléphone ; droits par groupe. | `docs/INTEGRATION-vpn.md` |
| 7 | `reseau` | Inventaire du réseau / Network inventory | Liste des appareils, nouvel appareil signalé, mots de passe d'usine vérifiés à la demande. | `README.md` |
| 8 | `assistant` | Assistant IA avec garde-fous / AI assistant with guardrails | IA locale ou au choix ; elle ne peut ni couper une protection, ni ouvrir un port. | `docs/IA-AUTONOME.md` |

Variante 6 blocs (si la place manque) : fusionner 4+5 (« Filtrage DNS, web et mail ») et retirer 7.

### 3.4 Schéma avant / après (à dessiner en SVG, FR et EN)
- **Avant** : box Internet → switch → PC, caméras, NAS ; mention ambre « Rien n'est filtré entre Internet et le
  réseau ».
- **Après** : box Internet → **pare-feu** (cadre vert émeraude) → PC, caméras, NAS ; mention verte « Tout passe
  par le pare-feu. Aucune adresse ne change. »
- Option « 4 ports » : sous « Après », les 4 sorties PC / caméras / serveurs / invités, caméras privées d'Internet.
- Prototype existant (à reprendre) : `essai/schemas/pont-avant-apres.svg` (cases de même largeur, textes sur 2
  lignes, police système). Version EN : mêmes coordonnées, libellés traduits.

### 3.5 Pourquoi l'installer (6 points courts)
| Point | Icône (id) | Idée | Source |
|---|---|---|---|
| Gratuit, mises à jour de sécurité comprises | `maj` | le logiciel complet et toutes ses mises à jour de sécurité, sans abonnement | `README.md` § Gratuit |
| Libre (GPL-3.0) | `livre` | code lisible et vérifiable ; aucun binaire redistribué | `LICENCE`, `README.md` § Licence |
| Conçu en France | `globe` (ou icône à ajouter, voir § 5) | « logiciel conçu en France » — ne pas écrire « Made in France » (le matériel n'est pas français) | règle de communication ElectroniSafe |
| Pensé pour le RGPD | `document` | dossier RGPD modèle fourni ; journaux limités à 30 jours ; statistiques anonymes désactivables | `docs/RGPD-MODELE-CLIENT.md`, `README.md` § Vie privée |
| Vos données restent chez vous | `cadenas` | tout est traité sur le pare-feu ; la page « Ce qui est envoyé » montre tout ce qui sort | `README.md` § Statistiques, `/transparence` |
| Un PC recyclé suffit | `ecran` (ou `recycle`, voir § 5) | 2 cœurs de 2010, 4 Go, 2 ports réseau : minimum **mesuré** | `docs/MATERIEL.md` § 1 |

### 3.6 Ce qu'il ne fait pas (honnête, 5 lignes)
- Il ne remplace ni une **sauvegarde débranchée**, ni un antivirus bien réglé sur chaque PC.
- Il ne lit pas le contenu du trafic **chiffré** (HTTPS) : il l'inspecte pendant la poignée de main seulement.
- Son débit inspecté dépend du processeur (0,12 Gb/s par cœur de 2010, 1,4 Gb/s mesuré sur 24 cœurs logiques) ;
  au-delà, le trafic ralentit, il ne passe pas sans inspection.
- Il ne protège pas un PC **hors du bureau** sans VPN.
- Ce n'est **pas un service géré** : l'assistance gratuite passe par la communauté ; l'assistance payante est
  facultative.
- Statut : ajouter la phrase validée après l'audit (prototype / production).
Sources : `docs/MATERIEL.md` § 4.3, § 5 ; `README.md` ; `docs/ASSISTANCE*.md`.

### 3.7 Démarrer en 3 étapes
1. **Choisir un PC** x86-64 avec 2 ports réseau (minimum mesuré : 2 cœurs, 4 Go). → lien `docs/MATERIEL.md`.
2. **Installer en une commande** sur Ubuntu Server, puis brancher le pare-feu entre la box Internet et le réseau.
3. **Premier démarrage** : code de mise en service, mot de passe, double authentification.
→ « Notice pas à pas (PDF, FR / EN) » : lien vers la notice finale.
→ Ligne de l'abonnement : « Envie de mises à jour automatiques, d'une sauvegarde chiffrée de la configuration, des
alertes du portail sur le téléphone et d'une console multi-sites ? Abonnement facultatif (tarifs affichés dans la
page Abonnement) ; aucune protection n'en dépend. » (EN: "Optional subscription (prices shown on the Subscription
page), for automatic updates, an encrypted configuration backup, portal alerts on the phone and a multi-site
console; no protection depends on it.")

## 4. Mise en page (portail et notice)
- Grille : 4 blocs par ligne sur écran large, 2 sur tablette, 1 sur téléphone ; marge latérale 16 px sur téléphone.
- Couleurs : `--accent #047857`, `--accent-doux #e8f5ef`, `--texte #15181c`, `--texte-2 #4b535d` ; ambre `#a14a07`
  seulement pour « Avant » et « Ce qu'il ne fait pas ».
- Thème sombre du portail : reprendre les variables sombres de `ui/statique/style.css`.
- Pas de photo de stock ; seules images : schéma avant/après et 1 capture du tableau de bord (C06, voir
  `LISTE-CAPTURES.md`), en thème clair.
- README GitHub : capture C06 (FR dans `README.md`, EN dans `README.en.md`) en remplacement de
  `docs/captures/v2_fr_tableau.png` (ancienne interface).

## 5. Icônes manquantes (décision du client)
Le jeu local a 33 icônes Lucide. Utiles mais absentes : `recycle` (PC recyclé), `mail` (mail), `hard-drive`
(sauvegardes), `key-round` (clé de licence), `map-pin` ou drapeau (conçu en France), `lightbulb` (encadré
« Astuce » : recopié dans le gabarit de la notice, `gabarit/construire.py`, licence ISC). Les ajouter demande de
récupérer les tracés sur lucide.dev ou le paquet npm `lucide-static` (ISC) : **téléchargement soumis à l'accord du
client**. Sans accord : les correspondances du tableau § 3.3 / § 3.5 suffisent.

## 6. Chiffres sourcés

Date de consultation : **8 décembre 2026**. Chiffres relevés dans les documents officiels ouverts par un agent de
recherche ; **à revérifier dans la source au moment de publier** (une nouvelle édition peut sortir entre-temps).

### 6.1 ANSSI — « Panorama de la cybermenace 2025 » (année 2025, publié le 11 mars 2026)
- Document : https://cert.cyber.gouv.fr/uploads/CERTFR-2026-CTI-002.pdf
- Page de présentation : https://cyber.gouv.fr/nous-connaitre/publications/panoramas-de-la-cybermenace/panorama-de-la-cybermenace-2025/

| Chiffre | Où | Citation courte (< 15 mots) | Remarque |
|---|---|---|---|
| **48 %** des victimes de rançongiciel connues de l'ANSSI sont des PME/TPE/ETI (37 % en 2024) | p. 10, graphique (anneau 2025) | p. 11 : « les PME/TPE/ETI restent la catégorie d'entités la plus affectée par des rançongiciels » | chiffre **lu sur un graphique** : revérifier ; la presse cite parfois 37 %, qui est le chiffre 2024 |
| **128** compromissions par rançongiciel en 2025 (141 en 2024) ; 11 % des victimes = collectivités | p. 11 | « En 2025, 128 compromissions par rançongiciel ont été portées à la connaissance de l'ANSSI » | |
| **1 366** incidents traités en 2025 (1 361 en 2024) | p. 7 | « 1366 incidents ont été portés à la connaissance de l'ANSSI » | |

### 6.2 Cybermalveillance.gouv.fr — rapport d'activité 2025 (communiqué du 26 mars 2026)
- Document : https://www.cybermalveillance.gouv.fr/medias/2026/03/CP-RA2026.pdf

| Chiffre | Où | Citation courte (< 15 mots) | Remarque |
|---|---|---|---|
| **plus de 500 000** victimes assistées en 2025, **+20 %** | p. 2 | « plus de 500 000 victimes assistées, en hausse de 20 % par rapport à 2024 » | |
| Piratage de compte = **1re menace des professionnels, +45 %** ; hameçonnage = 1re menace tous publics, **+70 %** | p. 2 | « des piratages de comptes en ligne, en tête des menaces touchant les professionnels (+45%) » | |
| Entreprises : piratage de compte **21 %**, hameçonnage **16 %**, fraude au virement **13,5 %** | p. 2, infographie | pas de citation (chiffres dans une image) | lu sur l'image : revérifier |

### 6.3 Écartés (non vérifiés dans une source officielle)
Répartition 93 % particuliers / 6 % entreprises / 1 % collectivités et « +73 % de demandes d'entreprises » (presse
seulement) ; « 33 012 professionnels sur 17Cyber » ; coût moyen d'une attaque ; chiffres CNIL des violations : non
recherchés ou non confirmés. **Ne pas utiliser** sans source officielle ouverte.

## 7. Fichiers à produire après l'audit
- `docs/presentation/presentation-fr.md`, `presentation-en.md` (texte source unique) ;
- `docs/presentation/schema-avant-apres-fr.svg`, `-en.svg` ; `docs/presentation/icones/*.svg` (extraits du jeu Lucide local) ;
- maquette HTML de la page portail (livrée à l'équipe du portail, rien publié par nous) ;
- en-tête des deux README ; page « Pourquoi IA-N Pare-feu » de la notice.
