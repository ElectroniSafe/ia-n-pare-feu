# Preuves sur de vrais Windows : agent IA-N pour postes Windows

Synthèse des essais de décembre 2026 sur de vrais systèmes Windows. Complète le § 10.3 de `AGENT-POSTES.md`
(plan W1-W16). Ce document donne les **résultats** et la **façon de les refaire** ; il ne remplace pas
`banc/preuve-postes.sh`, qui prouve la partie pare-feu sur le banc Linux.

## 1. Montage

| Élément | Valeur |
|---|---|
| Système des postes | **Windows Server 2022** (version 10.0.20348), français, .NET Framework 4.8 |
| Defender | moteur normal, temps réel actif, signatures anciennes (aucune mise à jour hors ligne), protection contre la falsification **désactivée** |
| Postes | 2 machines virtuelles Hyper-V **jetables** (`PC1` 192.168.50.11, `PC2` 192.168.50.12) : 2 processeurs virtuels, **1,5 Go**, aucun GPU, créées à partir d'une image Windows prête, sur disques **différentiels** |
| Réseau | commutateur Hyper-V **privé** : ni réseau local, ni hôte, ni Internet |
| « pare-feu » | récepteur + surveillant de `agent/ianpf_postes.py` lancés dans une des VM, avec une doublure de nftables (quarantaine **simulée**) et une présence lue par ping + table ARP. `MODE=banc`, délai « poste muet » réduit (60 à 120 s) |
| « Clé USB » | petit disque VHDX branché à chaud sur PC1 |
| Simulateurs | `simu_rancon.exe` (C#, non signé) : XOR + renommage `*.locked`, non destructif ; `faux_outil.exe` (inerte) copié en `TeamViewer.exe`, `AnyDesk.exe`, `rustdesk.exe` |

**Limites du montage** (à garder en tête pour lire les résultats) :
- Hyper-V ne sait pas présenter un disque comme **amovible** : la « clé » est un lecteur **fixe**. Les appâts à la racine d'une clé (`DriveType.Removable`) et la règle ASR `b2b3f03d` (programme non signé lancé depuis une clé) **ne sont pas éprouvés**.
- Pas d'Internet : le cloud de Defender est **réglé** (MAPS = avancé) mais injoignable ; aucun logiciel de prise en main réel n'a pu fonctionner.
- La quarantaine du pare-feu est **simulée** : on prouve la **décision** du pare-feu, pas le blocage réseau du pont (prouvé par ailleurs sur le banc Linux).
- VM très chargées (1,5 Go, signatures Defender anciennes qui ré-analysent tout) : c'est un cas défavorable, proche d'un petit PC.
- La doublure du pare-feu tourne sous Windows (outil d'essai, hors dépôt) : `os.replace` y échoue quand un lecteur tient le fichier ouvert, ce qui a gêné quelques essais (signalés). Ce n'est pas un défaut du code livré, qui tourne sous Linux.

## 2. Résultats de l'agent (script d'installation)

| # | Essai | Attendu | Obtenu | Verdict |
|---|---|---|---|---|
| W1 | Installation `installer-agent.ps1` + appairage (code « déploiement » 2 postes ; PC1 par **défi**, PC2 avec `-Empreinte`) | 2 postes « sain », apprentissage J+7, aucune règle | 2 postes appairés et « sain » ; apprentissage jusqu'à J+7 ; **0** règle « IA-N Agent » ; service `IANAgent` en Système local, démarrage auto ; dossier de données réservé à SYSTEM + Administrateurs (héritage coupé) ; avertissement « non signé » affiché | ✅ |
| W1b | Relance du script sur un poste déjà appairé (mise à jour, GPO au démarrage) | pas de doublon | 1er passage = mise à jour, appairage conservé ; 2e passage = « rien à faire » (service non arrêté) | ✅ (corrigé, n° 14) |
| D1 | Pilote Defender, apprentissage | temps réel/cloud rallumés ; dossiers protégés et ASR en audit | **CFA = audit, 18 règles ASR en audit**, temps réel et MAPS actifs | ✅ |
| D2 | « Rien n'est affaibli » : temps réel **coupé**, MAPS **0**, CFA **Bloquer**, règle `c1db55ab` **Bloquer** posés à la main | temps réel et cloud rallumés ; Bloquer conservés | **temps réel rallumé, MAPS = 2, CFA reste Bloquer, c1db55ab reste Bloquer**, 17 autres en audit | ✅ |
| D3 | Fin d'apprentissage | CFA Bloquer, 16 ASR Bloquer, 2 en audit permanent | **CFA = 1, 16 Bloquer, `d1e49aac` et `01443614` en audit** | ✅ |
| D4 | Protection contre la falsification | signalée, jamais modifiée | signalée au journal du poste et au pare-feu (`falsification: false`), non modifiée | ✅ |
| W2 | Apprentissage : SMB monté + WinRM + RDP/RPC tenus depuis PC2 | propositions, aucun refus | propositions **192.168.50.12 → SMB, RPC, RDP, WinRM** sur PC1 ; tout passe | ✅ |
| W3/W4 | Isolement des voisins (après « Terminer l'apprentissage ») | SMB, RDP, WinRM, RPC refusés depuis PC2 | **partage refusé, WinRM refusé, ports 445/139/3389/5985/135 filtrés** ; 7 règles entrantes, **0 sortante, 0 autorisation** ; blocages listés dans le pare-feu avec PC2 | ✅ |
| W5 | PC2 déclaré « administrateur » dans le pare-feu | accès rétabli pour PC2 seulement | partage, WinRM et les 5 ports rouverts depuis PC2 en **32 s** ; le complément exclut 192.168.50.12 seulement | ✅ (corrigé, n° 7) |
| W6 | Rançongiciel lancé depuis la « clé » (accès contrôlé en **audit**) | appât touché → processus arrêté → compromis → isolé | `simu_rancon.exe` identifié et **arrêté** en ~6 s ; 5 fichiers touchés (3 appâts + 2) ; incident puis isolement ; « Libérer » → acquitté → sain | ✅ (corrigé, n° 1) |
| W7 | Même rançongiciel, accès contrôlé en **Bloquer** | Defender bloque l'écriture (1123) | **0 fichier chiffré dans Documents**, appâts « accès refusé », événements 1123 ; les fichiers de la clé (non protégée) sont chiffrés | ✅ |
| W6b | Rançongiciel **non signé nommé `AnyDesk.exe`** | ne doit pas profiter de la liste blanche | identifié et **arrêté** en 4 s ; les faux outils non signés ne sont plus ajoutés à l'accès contrôlé | ✅ (corrigé, n° 3) |
| W8 | Prise en main : `TeamViewer.exe`, `AnyDesk.exe`, `rustdesk.exe` lancés après l'apprentissage | alerte « 1re fois », jamais arrêtés, aucune règle ne les vise | alertes **« premiere_fois »** ×3 ; « hors_liste » pour RustDesk retiré de la liste ; « hors_heures » ×3 ; les 3 tournent encore à la fin ; **0 règle visant un programme, 0 règle sortante** | ✅ (corrigé, n° 11) |
| W8b | Fonctionnement réel de TeamViewer/AnyDesk/RustDesk par Internet | sessions OK | **non prouvable hors ligne** | ⏸ |
| W9a | `taskkill /F` de l'agent | relance auto, pas d'isolement | service relancé par Windows en **~10 s**, **aucun isolement** | ✅ |
| W9b | Service désactivé + `taskkill /F` | isolé après le délai | isolé après le délai « poste muet » + un intervalle + 2 contrôles de présence | ✅ |
| W9c | `Stop-Service` | « service » n'est **pas** un arrêt propre → isolé (conception, § 3.4 de `AGENT-POSTES.md`) | « agent arrêté (service) » à +8 s ; **isolé** après ~3 min 40 s | ✅ (conforme à la conception) |
| W9d | Libération d'un poste isolé pour silence et compromis **pendant** l'isolement | une seule libération suffit | une libération, incident acquitté, poste sain | ✅ (corrigé, n° 16) |
| W10 | Arrêt propre de Windows (3 essais) | « extinction » annoncée, pas d'isolement | **aucun isolement**, mais l'annonce « extinction » **n'arrive pas** (canal TLS refusé pendant l'arrêt de Windows) ; le pare-feu s'appuie sur la présence : muet **et absent** → « éteint ou parti : pas d'isolement » | ⚠️ voir § 5 |
| W14 | Consommation (service au repos, 3 min) | < 30 Mo, processeur ≈ 0 | **23 à 24 Mo** de mémoire de travail (privée 29 Mo), processeur **0,017 %** | ✅ (corrigé, n° 15 ; 24 h non mesurées) |

## 3. Délai compromis → isolé

| Construction | Délai depuis le 1er appât touché |
|---|---|
| D'origine (alerte envoyée après identification et arrêt du fautif) | 13 à 15 s |
| Corrigée (battement **immédiat**, puis 2e battement qui complète le même incident) | **0,3 s et 1,4 s** (2 essais valides) |

L'agent prévient maintenant **dans la seconde** ; le pare-feu isole **< 0,1 s** après réception. Avec l'accès
contrôlé en **Bloquer**, les appâts de Documents et Bureau sont protégés par Defender : le délai mesuré vaut donc pour
l'apprentissage et pour les appâts non protégés (clé USB réelle).

## 4. Consommation mesurée

Service `IANAgent` (Server 2022, 2 processeurs virtuels, 1,5 Go), au repos, relevé toutes les 15 s par `Get-Process` :

| Construction | Mémoire de travail | Mémoire privée | Pic | Processeur | Fils / poignées |
|---|---|---|---|---|---|
| D'origine (allègement toutes les heures seulement) | **46,3 à 46,8 Mo** | 32,6 à 32,9 Mo | 46,9 Mo | 0,016 % | 12-13 / ~610 |
| Corrigée (mémoire rendue après chaque entretien) | **22,9 à 24,3 Mo** | 28,6 à 29,5 Mo | 37,8 Mo (entretien) | **0,017 %** | 13-15 / ~620 |

- La cible de **30 Mo** est tenue en mémoire de travail ; elle remonte doucement (~0,4 Mo/min) puis redescend à chaque entretien (10 min).
- Pendant un incident, l'identification du fautif mesure tous les processus jusqu'à 5 s : pointe brève, non chiffrée.
- **24 h non mesurées.**

## 5. Défauts trouvés et corrigés

| # | Fichier | Défaut constaté sur Windows | Correction |
|---|---|---|---|
| 1 | `Appats.cs` (`Processus.Identifier`) | Le processus fautif n'était **jamais** identifié (fenêtre d'une seconde, seuil trop haut pour un simulateur ralenti par Defender ; Defender lui-même pouvait être désigné) | Candidats filtrés **avant** la mesure (Windows, sécurité, critiques, agent) ; jusqu'à 5 fenêtres, seuil 8 Ko/s ; toutes les 250 ms, **gestionnaire de redémarrage sur les fichiers en cours d'écriture** ; exécutables **signés** jamais désignés |
| 2 | `Appats.cs` | L'agent ouvrait **lsass.exe** pendant l'identification → règle ASR « vol d'identifiants LSASS » déclenchée par l'agent | `lsass.exe` et processus protégés jamais ouverts ; l'agent ne se propose jamais lui-même comme exception (`Agent.cs`) |
| 3 | `Appats.cs`, `Observation.cs` | Un exécutable **quelconque nommé `anydesk.exe`** n'était jamais arrêté et entrait dans les applications autorisées de l'accès contrôlé | Exemption seulement si **signature Authenticode valide** (WinVerifyTrust, sans réseau) ou composant de Windows |
| 4 | `Appats.cs` (`Arreter`) | « Échec de l'arrêt » annoncé alors que le processus mourait 3-4 s plus tard | Attente portée à 8 s |
| 5 | `Appats.cs` (`EstAppat`) | Supprimer les **restes** chiffrés déclenchait un nouvel incident → ré-isolement | Seul le nom **exact** d'un appât compte |
| 6 | `Agent.cs` | Après une attaque, Documents restait **sans appât** jusqu'à 10 min | Appâts reposés dès l'incident acquitté |
| 7 | `Agent.cs` | Fin d'apprentissage / nouvelle adresse autorisée appliquées seulement au prochain entretien, et « appliquées » affiché **sans aucune règle** | Entretien immédiat ; « appliquées » seulement si les 7 règles existent |
| 8 | `Agent.cs`, `Defender.cs` | L'accès contrôlé en « Bloquer » interdisait à l'agent de **reposer ses appâts** | L'agent s'ajoute aux applications autorisées de l'accès contrôlé |
| 9 | `Agent.cs` | Compteur `seq` refusé (409) : le poste restait muet un intervalle de plus | Nouvel essai immédiat avec le compteur du pare-feu |
| 10 | `Agent.cs` | État Defender remonté périmé après une correction | Defender relu au battement suivant une correction |
| 11 | `Reseau.cs` (`Reglages.Depuis`) | Les **heures et jours** réglés dans le pare-feu n'étaient **jamais appliqués** (tableau JSON lu comme `ArrayList`) | Lecture par `IList` |
| 12 | `Reseau.cs` | Une panne TLS était annoncée comme « certificat du pare-feu différent » | Message d'usurpation seulement si un certificat a été vu et ne correspond pas |
| 13 | `Defender.cs`, `Agent.cs` | Au démarrage de Windows, Defender « Not running » était pris pour **un autre antivirus** | « inconnu » ; nouvel essai à l'entretien suivant (relu et compilé, cas non reproduit) |
| 14 | `installer-agent.ps1` | Relancé sur un poste appairé : ré-appairage obligatoire → doublon → **PC isolé** | Poste appairé = mise à jour sans code ; déjà à jour = rien ; `-Reappairer` pour forcer |
| 15 | `Agent.cs` | Mémoire de travail 46 Mo au repos | Mémoire rendue après chaque entretien : 23-24 Mo |
| 16 | `agent/ianpf_postes.py` (surveillant) | Poste isolé pour silence, incident pendant l'isolement : « Libérer » ré-isolait 5 s plus tard | Tous les incidents connus à la libération sont acquittés |
| 17 | `Agent.cs` (`Incident`) | L'alerte partait **après** l'identification et l'arrêt du fautif (13 à 15 s) | Incident noté `arret = "en_cours"` et **battement immédiat** ; 2e battement qui **complète le même incident** |
| 18 | `ianpf_postes.py` (récepteur) | Un incident déjà connu était ignoré | `ARRET_PROC` accepte `en_cours` ; l'incident est complété (programme, arrêt) et journalisé |
| 19 | `ianpf_postes.py` (surveillant) | Boucle de 5 s : jusqu'à 5 s perdues | `attendre_message()` : réveil dès que `postes.json` est réécrit, contrôle toutes les 0,2 s ; aucun canal nouveau du récepteur vers le surveillant |
| 20 | `Defender.cs`, `Agent.cs` | Tout événement 1121-1124 devenait une proposition « Autoriser », même un programme **bloqué** ou le fautif d'un incident | 1121/1123 jamais proposés ; détections et fautifs = **suspects**, jamais proposés ni autorisés |
| 21 | `ianpf_postes.py` (interface, action) | — | `asr_autorisable()` : pas de bouton « Autoriser » et action refusée pour un programme bloqué ou fautif (défense en profondeur) |
| 22 | `Observation.cs` | À chaque redémarrage de l'agent, les outils de prise en main déjà lancés ré-alertaient | Processus signalés mémorisés par **(pid, heure de création)** |
| 23 | `ui/langues/postes/*.json` (24) | — | clé `postes.arret.en_cours` (« Identification du programme en cours. ») |

Vocabulaire : « box » remplacé par « pare-feu » dans les textes affichés de l'agent (`postes/agent-windows/langues/*.txt`,
24 langues), dans `installer-agent.ps1`, `desinstaller-agent.ps1`, `IA-N-Agent.wxs` et `construire-msi.cmd`. Noms
techniques inchangés (`-Box`, `-PosteRetireDeLaBox`, propriété `BOX`, clés).

### Résultats après corrections (série 2)

| # | Essai | Obtenu | Verdict |
|---|---|---|---|
| S1 | Appairage puis battement | 2 postes « sain », apprentissage J+7, défenses Defender en audit | ✅ |
| S2 | **Délai compromis → isolé** (rançongiciel lancé depuis la « clé », apprentissage) | **0,3 s et 1,4 s** après le 1er appât chiffré ; fautif identifié et arrêté ; incident complété ~1 s plus tard ; libération → sain, appâts reposés | ✅ |
| S3 | **« Autoriser » jamais proposé pour le rançongiciel** (apprentissage puis Bloquer) | aucune proposition pour le fautif | ✅ |
| S4 | **Outils déjà lancés + redémarrage de l'agent** | **0 alerte** en 110 s après `Restart-Service` ; un nouveau processus déclenche bien son alerte | ✅ |
| S5 | Agent tué de force (service désactivé + `taskkill /F`) | isolé après le délai + contrôle de présence ; remis en service et libéré : sain en 7 s | ✅ |
| S6 | TeamViewer/AnyDesk/RustDesk factices (non signés) | **jamais arrêtés** ; 7 règles « IA-N Agent », **entrantes seulement, 0 sortante, 0 règle visant un programme** | ✅ |
| S7 | Mise à jour de l'agent par `installer-agent.ps1` (sans code) | appairage conservé, nouveaux messages en place | ✅ |

## 6. Paquet MSI

Paquet `postes/agent-windows/sortie/IA-N-Agent.msi`, construit par WiX Toolset **3.14.1**, essayé dans une VM
jetable avec le récepteur du pare-feu lancé dans la même VM, apprentissage réglé à **0 jour** pour que les 7 règles
existent dès l'installation (et que leur retrait soit prouvé).

**Inspection statique** : « IA-N Agent », éditeur **ElectroniSafe**, langue 1036, x64, par ordinateur, `UpgradeCode`
fixe ; conditions .NET 4.8, droits administrateur, pas de retour à une version plus ancienne ; 26 fichiers
(`IA-N-Agent.exe`, `LICENCE.txt`, 24 `langues\*.txt`) ; service `IANAgent` en LocalSystem, démarrage automatique,
relance après 5 s aux 3 premiers échecs ; propriétés publiques `BOX`, `CODE` (cachée), `EMPREINTE`, `NOM`, `PORT`,
`LANGUE`, `REAPPAIRER`, `PURGER` ; action `Appairer` différée en SYSTEM, cible cachée, échec = installation annulée ;
**aucun secret embarqué** ; MSI et exe **non signés**.

**Défauts trouvés et corrigés** :

| # | Défaut | Correction |
|---|---|---|
| A | Une construction de **même version** s'installait **à côté** de l'autre | `MajorUpgrade AllowSameVersionUpgrades="yes"` (avertissement ICE61 voulu) |
| B | **Ré-appairage à chaque mise à jour** passée avec `BOX`/`CODE` (GPO, RMM) : doublon, ancien poste muet → **PC isolé** | recherche `DEJA_APPAIRE` (jeton présent) ; appairage seulement si `NOT DEJA_APPAIRE OR REAPPAIRER="1"` |
| C | Désinstallation : **appâts laissés** (cachés, indélébiles tant que l'accès contrôlé reste en « Bloquer ») et agent laissé dans les applications autorisées | `IA-N-Agent.exe --nettoyer [--purger]` : règles, appâts (seulement les fichiers qui ont toutes les marques d'un appât), retrait de l'agent des applications autorisées ; appelé par le MSI (jamais pendant une mise à jour) et par `desinstaller-agent.ps1` |
| D | Pas de moyen d'effacer jeton, état et journal avec le MSI | propriété `PURGER=1` à la désinstallation |
| E | Version figée dans le `.wxs` | `<?ifndef Version?>` + `VERSION_MSI` dans `construire-msi.cmd` |

**Essais du MSI corrigé** :

| # | Essai | Obtenu | Verdict |
|---|---|---|---|
| C1 | Installation silencieuse avec `BOX`, `CODE`, `EMPREINTE`, `NOM` | code 0 ; service démarré ; 26 fichiers ; 7 règles ; 1 poste ajouté, battement reçu ; code en clair dans le journal : **0** | ✅ |
| C2 | Même MSI relancé avec les propriétés | rien ne change, aucun poste ajouté | ✅ |
| C3 | Construction de **même version**, mêmes propriétés | remplace l'ancienne, `Appairer` sautée, **1 seul** programme, même jeton | ✅ |
| C4 | Mise à jour **0.4.1** avec `BOX`/`CODE` | une seule version, appairage gardé | ✅ |
| C5 | `msiexec /x {…} PURGER=1 /qn` | 7 règles et tous les appâts retirés, données effacées, service et dossiers supprimés, agent retiré des applications autorisées ; réglages Defender laissés | ✅ |
| C6 | Installation avec un **code faux** | **1603**, retour arrière complet, code absent du journal | ✅ |
| C7-C9 | **« Comme par GPO »** : tâche au démarrage en SYSTEM, `msiexec /i … /qn`, puis mise à jour 0.4.1 par la même ligne | installé, appairé, **toujours 1 poste** ; si le pare-feu ne répond pas encore, installation annulée sans reste et retentée au démarrage suivant (d'où la consigne « Toujours attendre le réseau au démarrage », `AGENT-POSTES.md` § 8) | ✅ |
| C10 | **Installation logicielle GPO** simulée (transformation `.mst`, SYSTEM) | installé, appairé, code en clair dans le journal : **0** | ✅ |
| C11 | Désinstallation **sans** `PURGER` | tout retiré sauf le jeton (réinstallation sans nouveau code) | ✅ |
| C12 | Signature, SmartScreen | `NotSigned` ; fenêtre « Éditeur : inconnu » non observée (MSI copié sans marque « Internet ») ; sans effet sur `msiexec /qn` | ⚠️ attendu, non observé |

## 7. Ce qui reste non prouvé

1. **Clé USB réelle** (lecteur amovible) : appâts à la racine, détection en ≤ 5 s, ASR `b2b3f03d`, retrait des appâts par `--nettoyer` — impossible sous Hyper-V (VM avec passage USB, ou poste réel).
2. **Annonce « extinction » / « veille »** : à l'extinction de Windows, la connexion TLS vers le pare-feu échoue (le service reçoit l'arrêt trop tard). Sans conséquence (PC éteint = « absent », jamais isolé), mais l'annonce n'est pas fiable. Piste : notification *preshutdown* (non exposée par `ServiceBase` de .NET 4.8). Veille non essayée.
3. **Logiciels de prise en main réels** : Internet indisponible. Prouvé seulement : aucune règle, aucun arrêt, alertes par nom.
4. **Message à l'écran** (`WTSSendMessage`) : non observé (personne connecté à la console).
5. **Quarantaine réelle** du pont et présence ARP sur un vrai commutateur : à confirmer par `banc/preuve-postes.sh`.
6. **Windows 10/11**, **Server 2016** (W15), **antivirus tiers / GPO** (W11), **vraie GPO de domaine**, **Intune**, installation **avec interface**, **24 h de consommation** (W14 complet).
7. Détections Defender 1116/1117 → suspects : code relu et compilé, **pas éprouvé**.
8. `desinstaller-agent.ps1` avec `--nettoyer` : même code que le MSI, relu et compilé, **pas rejoué**.
9. Identification du fautif : trouvée dans tous les essais après correction, mais reste une **heuristique** (un rançongiciel signé, ou qui écrit par un processus de Windows, n'est pas arrêté ; le pare-feu isole quand même le poste).
10. Le battement peut dériver au-delà de 60 s (tâches dans la même boucle) : avec le minimum « banc » de 20 s, un poste sain peut être isolé pour silence. En production le minimum est 120 s : sans effet.
11. Les réglages Defender restent après désinstallation (choix de conception) : l'accès contrôlé en « Bloquer » peut gêner un logiciel métier non signé qui écrit dans Documents ; à remettre à la main si le client le souhaite (`AGENT-POSTES.md` § 8).

## 8. Refaire les essais

1. **Construire l'agent** (sans SDK, compilateur C# de .NET Framework 4.8) depuis la racine du dépôt :
   ```bat
   postes\agent-windows\construire.cmd
   ```
   → `postes\agent-windows\sortie\IA-N-Agent.exe` et `sortie\langues\*.txt`.
2. **Construire le MSI** avec WiX Toolset v3.14.1 (binaires officiels `wix314-binaries.zip`, sans installation ;
   `WIX` = dossier où ils sont décompressés, terminé par `\`) :
   ```bat
   set WIX=<dossier de WiX>\
   postes\agent-windows\installateur\construire-msi.cmd
   ```
   `set VERSION_MSI=0.4.1` avant l'appel donne un numéro de version d'essai (mise à jour). Seul avertissement attendu : `ICE61`.
3. **Monter deux postes Windows jetables** (VM ou PC d'essai) sur un réseau **privé**, .NET 4.8, Defender actif.
   Lancer le récepteur et le surveillant de `agent/ianpf_postes.py` en `MODE=banc` sur une machine du même réseau
   (ou le vrai pare-feu), créer un code d'appairage par l'action `code`, puis installer l'agent :
   ```bat
   msiexec /i IA-N-Agent.msi BOX=<adresse du pare-feu> CODE=<code> EMPREINTE=<sha256> NOM=PC1 /qn /l*v %TEMP%\ia-n-agent.log
   ```
   ou `installer-agent.ps1 -Box … -Code … -Empreinte …`.
4. Rejouer les essais des tableaux ci-dessus avec les simulateurs (rançongiciel non destructif, faux outils de prise
   en main) ; ne jamais utiliser un vrai poste de production.
5. La partie pare-feu (quarantaine réelle du pont) se prouve sur le banc Linux par `banc/preuve-postes.sh`.

## 9. Essais de la 0.4.3 en VM (22/12/2026)

**Montage.** Une VM Hyper-V jetable : Windows Server 2022 Standard (évaluation), .NET 4.8, Defender actif (temps réel,
signatures anciennes), **2 processeurs virtuels, 1,5 Go**, disque différentiel, commutateur **privé** (ni réseau local, ni
Internet), point de contrôle remis avant chaque essai. Agent installé comme service, **sans pare-feu** (non appairé) :
on mesure ce que fait le poste seul. Simulateur `SimuRancon.exe` (C#, non signé, non destructif) : parcourt Documents,
XOR réversible **en place** puis renommage `*.locked`, journal horodaté fichier par fichier. 505 fichiers d'essai.
Comparaison : l'agent livré avec la 0.4.2 (identique à celui de la 0.4.1) et la 0.4.3.

### Rançongiciel simulé, appâts atteints en premier (ordre alphabétique)

| Version | Manches | Arrêté par l'agent | Appât touché → programme arrêté | Fichiers chiffrés avant l'arrêt | Alerte « renommages en série » |
|---|---|---|---|---|---|
| 0.4.2 | 4 | 4 / 4 (« SimuRancon.exe arrêté ») | 2,0 à 3,5 s | 43 à 59 | — (n'existe pas) |
| 0.4.3 | 5 | 5 / 5 (« SimuRancon.exe arrêté ») | 1,3 à 6,8 s | 39 à 84 | 0,2 à 0,6 s après le début |

L'écart de fichiers chiffrés entre les deux versions est dans la dispersion d'une manche à l'autre (charge de Defender
dans une VM de 1,5 Go) : **aucun gain ni recul mesuré** sur l'arrêt, qui reste la mesure des écritures de la 0.4.1.
Audit Windows (4663) **éteint** dans toutes les manches (réglage par défaut). Pour la 0.4.3 : 4 manches avec la construction
faite juste avant le passage du numéro de version à 0.4.3 (même code source), 1 manche avec le paquet 0.4.3 livré.

### Rançongiciel simulé, appâts atteints en dernier (sous-dossiers d'abord)

Une manche par version : les 505 documents sont chiffrés avant l'appât ; le programme a fini avant d'être identifié
(« non identifié ») dans les deux versions. La 0.4.3 envoie l'alerte « renommages en série » **21 s avant** que l'appât
soit touché ; elle n'agit pas sur le poste (c'est le pare-feu qui décide, et seulement si l'option d'isolement est cochée).

### Fausses alertes : charges légitimes dans Documents (0.4.3, puis 0.4.2 pour comparer)

| Charge | 0.4.3 : alertes « renommages en série » | 0.4.3 : incidents d'appât | 0.4.2 : alertes / incidents |
|---|---|---|---|
| Enregistrements façon Office (fichier temporaire puis permutation par renommages), 30 enregistrements docx/xlsx/pptx | 0 | 0 | 0 / 0 |
| Motif de synchronisation **simulé** (OneDrive réel impossible sans Internet) : 1 000 fichiers mixtes reçus via `.partial` puis renommés, 20 copies de conflit « nom-PC.ext » | 0 | 0 | 0 / 0 |
| **git réel** (Git pour Windows 2.54) : clone, checkout d'une autre étiquette et retour, `gc` | 0 | 0 | 0 / 0 |
| zip (Compress-Archive / Expand-Archive de Windows) : 2 compressions, 2 extractions de 250 fichiers | 0 | 0 | 0 / 0 |
| Sauvegarde qui versionne sur place (rotation `.1` / `.2` de 20 documents de types variés) | **1** | 0 | 0 / 0 |
| Renommage en lot (préfixe et numérotation) de 150 fichiers | 0 | 0 | 0 / 0 |
| Export daté : 10 fichiers de 5 types suffixés `.20261222` (passé seul) | **1** | 0 | 0 / 0 |

Les deux alertes sont des **limites connues** du signal (même suffixe ajouté à au moins 8 documents de types différents
en 5 s) : alerte seule, **aucune action sur le poste**, aucun isolement par défaut. Pendant toutes ces charges, aucun
programme n'a été arrêté et aucune règle de pare-feu Windows n'a été posée. Office, OneDrive et les logiciels de
sauvegarde réels ne sont **pas** éprouvés (VM sans licence ni Internet) : seuls leurs motifs de fichiers sont simulés.

### Consommation au repos (15 min par version, même VM 2 processeurs / 1,5 Go)

| Version | Processeur moyen | Pointe sur 10 s | Mémoire privée | Ensemble de travail (max) |
|---|---|---|---|---|
| 0.4.2 | 0,003 % | 0,08 % | 25 à 25,6 Mo | 14,9 Mo |
| 0.4.3 | 0,002 % | 0,08 % | 25,1 à 25,4 Mo | 14,9 Mo |

Pendant les charges légitimes ci-dessus (≈ 4 min), l'agent 0.4.3 a consommé 1,1 s de processeur au total (0,7 s pour la
0.4.2), mémoire privée 27,5 Mo, pointe de l'ensemble de travail 40,3 Mo (39,9 Mo). Ce n'est **pas** la mesure de 24 h sur
un Celeron avec disque dur demandée en W14 : celle-ci reste à faire sur un vrai petit poste.

### Installation sans certificat (commande de la console, paquet marqué « provenant d'Internet »)

| Cas | Résultat |
|---|---|
| Paquet intact | vérifié (« Agent sans signature Authenticode : intégrité vérifiée par la liste du paquet »), copié, puis attente du code d'appairage (pas de pare-feu dans cet essai) |
| Un octet changé dans `langues\fr.txt` | refusé (« Empreinte SHA-256 inattendue »), service non installé |
| Fichier en trop `langues\zz.txt` | refusé (« Fichier en trop dans le paquet »), service non installé |
| `installer-agent.ps1` modifié | refusé par la commande avant tout lancement |
| `IA-N-Agent.exe` modifié (dernier octet) | refusé (« Empreinte SHA-256 inattendue »), service non installé |
| Stratégie d'exécution de la machine | identique avant et après (`LocalMachine=RemoteSigned`, autres étendues non définies) |

Après un refus, la copie temporaire dans `Program Files\IA-N` est effacée. Un lancement **tué** pendant l'attente du code
(processus arrêté de force, pas Ctrl+C) laisse un dossier `installation-<identifiant>` vide de service : à retirer à la
main. Le message SmartScreen / « éditeur inconnu » n'apparaît que si l'exécutable est ouvert depuis l'Explorateur : il
n'est pas observable sans session graphique et n'a donc pas été vu ici ; la notice le signale.

### Non éprouvé en VM

Isolement par signaux convergents, levée à 4 h ou par « Libérer » et retrait de la règle SMB du poste : prouvés hors ligne
(`banc/essai-incident-windows.py`) et côté pare-feu par le banc Linux (`banc/preuve-postes.sh`), **pas** sur un poste
Windows client (la VM est un Windows Server, où l'agent ne pose pas de règle de pare-feu). Désinstallation après une
version d'essai qui aurait laissé une copie locale : essai hors ligne seulement. Windows 10/11, clé USB réelle, logiciels
réels de prise en main, Office, OneDrive et sauvegarde : non éprouvés.
