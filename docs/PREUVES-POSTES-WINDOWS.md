# Preuves sur de vrais Windows : agent IA-N pour postes Windows

Essais du 7 décembre 2026 (17 h 55 → 20 h), serveur 2, dans des VM Hyper-V **jetables** (supprimées à la fin).
Complète le § 10.3 de `AGENT-POSTES.md` (plan W1-W16).

## 1. Montage

| Élément | Valeur |
|---|---|
| Système des postes | **Windows Server 2022 Standard Évaluation**, version 10.0.20348 (21H2, révision 587), français, .NET Framework 4.8 (release 528449) |
| Licence d'évaluation | active, **123 jours restants** au démarrage (statut 1) : pas de blocage |
| Defender | moteur normal, temps réel actif, signatures de l'ISO (**2 322 jours**, aucune mise à jour hors ligne), protection contre la falsification **désactivée** |
| Origine | point de contrôle « systeme pret (sans Nx) » de la VM Nx-Test, **exporté** (`Export-VMSnapshot`) puis disques **différentiels** ; Nx-Test elle-même jamais démarrée ni modifiée |
| VM | `IANPF-PC1` (192.168.50.11) et `IANPF-PC2` (192.168.50.12) : génération 2, 2 processeurs virtuels, **1,5 Go statiques**, aucun GPU |
| Réseau | commutateur Hyper-V **privé** `IANPF-Essai-Prive` : ni LAN du bureau, ni hôte, ni Internet |
| « pare-feu » | récepteur + surveillant de `agent/ianpf_postes.py` lancés **sur PC2** (Python 3.12 embarqué de l'image), avec une doublure de nftables (`nft-simule.json`) et une présence lue par `Get-NetNeighbor` après un ping. `BOX_IP` déclaré = 192.168.50.250 (adresse fictive) pour que PC2 ne soit **pas** une adresse permise. `MODE=banc`, délai « poste muet » 120 s (60 s au début, voir W9) |
| « Clé USB » | petit disque VHDX de 128 Mo branché à chaud sur PC1 (lecteur E:) |
| Simulateurs | `simu_rancon.exe` (C#, non signé) : XOR + renommage `*.locked` par ordre alphabétique, non destructif ; `faux_outil.exe` (inerte) copié en `TeamViewer.exe`, `AnyDesk.exe`, `rustdesk.exe` |

**Limites du montage** (à garder en tête pour lire les résultats) :
- Hyper-V ne sait pas présenter un disque comme **amovible** : la « clé » est un lecteur **fixe**. Les appâts à la racine d'une clé (`DriveType.Removable`) et la règle ASR `b2b3f03d` (programme non signé lancé depuis une clé) **ne sont pas éprouvés**.
- Pas d'Internet : le cloud de Defender est **réglé** (MAPS = avancé) mais injoignable ; aucun logiciel de prise en main réel n'a pu fonctionner.
- La quarantaine du pare-feu est **simulée** (doublure de `nft`) : on prouve la **décision** du pare-feu, pas le blocage réseau du pont (prouvé par ailleurs sur le banc Linux).
- VM très chargées (1,5 Go, signatures Defender anciennes qui ré-analysent tout) : c'est un cas défavorable, proche d'un petit PC.

## 2. Résultats

| # | Essai | Attendu | Obtenu | Verdict |
|---|---|---|---|---|
| W1 | Installation `installer-agent.ps1` + appairage (code « déploiement » 2 postes ; PC1 par **défi**, PC2 avec `-Empreinte`) | 2 postes « sain », apprentissage J+7, aucune règle | 2 postes appairés et « sain » ; apprentissage jusqu'à J+7 ; **0** règle « IA-N Agent » ; service `IANAgent` en Système local, démarrage auto ; dossier de données réservé à SYSTEM + Administrateurs (héritage coupé) ; avertissement « non signé » affiché | ✅ |
| W1b | Relance du script sur un poste déjà appairé (mise à jour, GPO au démarrage) | pas de doublon | **avant correction** : le script exigeait un code et ré-appairait → 2e poste dans le pare-feu, l'ancien muet → PC isolé. **Après** : 1er passage = mise à jour, appairage conservé ; 2e passage = « rien à faire » (service non arrêté) | ✅ (corrigé) |
| D1 | Pilote Defender, apprentissage | temps réel/cloud rallumés ; dossiers protégés et ASR en audit | Avant : CFA arrêt, 0 règle ASR. Après : **CFA = audit, 18 règles ASR en audit**, temps réel et MAPS déjà actifs | ✅ |
| D2 | « Rien n'est affaibli » (PC2) : temps réel **coupé**, MAPS **0**, CFA **Bloquer**, règle `c1db55ab` **Bloquer** posés à la main | temps réel et cloud rallumés ; Bloquer conservés | Après passage : **temps réel rallumé, MAPS = 2, CFA reste 1 (Bloquer), c1db55ab reste 1**, 17 autres en audit | ✅ |
| D3 | Fin d'apprentissage (PC1) | CFA Bloquer, 16 ASR Bloquer, 2 en audit permanent | **CFA = 1, 16 Bloquer, `d1e49aac` et `01443614` en audit** | ✅ |
| D4 | Protection contre la falsification | signalée, jamais modifiée | désactivée dans l'image : signalée au journal du poste et au pare-feu (`falsification: false`), non modifiée | ✅ |
| W2 | Apprentissage : SMB monté + WinRM + RDP/RPC tenus depuis PC2 | propositions, aucun refus | Pare-feu : propositions **192.168.50.12 → SMB, RPC, RDP, WinRM** sur PC1 ; tout passe | ✅ |
| W3/W4 | Isolement des voisins (après « Terminer l'apprentissage ») | SMB, RDP, WinRM, RPC refusés depuis PC2 | Avant : partage `\\PC1\Essai` lu, WinRM OK, 445/139/3389/5985/135 ouverts. Après : **partage refusé, WinRM refusé, les 5 ports filtrés** ; 7 règles entrantes, **0 sortante, 0 autorisation** ; pare-feu : blocages listés (smb 24, netbios 3, winrm 7, rdp 2, rpc 2) avec PC2 | ✅ |
| W5 | PC2 déclaré « administrateur » dans le pare-feu | accès rétabli pour PC2 seulement | partage, WinRM et 5 ports de nouveau ouverts depuis PC2, **32 s** après le réglage (corrigé : c'était jusqu'à 10 min) ; le complément exclut 192.168.50.12 seulement | ✅ |
| W6 | Rançongiciel lancé depuis la « clé » E: (PC1, accès contrôlé en **audit**) | appât touché → processus arrêté → compromis → isolé | **Avant corrections** : détection et isolement OK, mais **processus jamais identifié** (64 fichiers chiffrés en 26 s). **Après** : identifié `simu_rancon.exe` et **arrêté** en ~6 s ; 5 fichiers touchés (3 appâts + 2) ; événement 100 ; pare-feu : incident puis isolement (voir ligne « Cœur ») ; « Libérer » → acquitté → sain | ✅ (corrigé) |
| W7 | Même rançongiciel, accès contrôlé en **Bloquer** (PC1 hors apprentissage) | Defender bloque l'écriture (1123) | **0 fichier chiffré dans Documents**, 3 appâts « accès refusé », événements 1123 ; pas d'incident (appâts intacts) ; les fichiers de la clé (non protégée) sont chiffrés | ✅ |
| W6b | Rançongiciel **non signé nommé `AnyDesk.exe`** (PC2) | ne doit pas profiter de la liste blanche | **Avant correction** : un nom du catalogue suffisait pour ne **jamais** être arrêté et pour entrer dans les applications autorisées de l'accès contrôlé. **Après** : identifié `AnyDesk.exe`, **arrêté** en 4 s ; les faux outils non signés ne sont plus ajoutés à l'accès contrôlé | ✅ (corrigé) |
| W8 | Prise en main : `TeamViewer.exe`, `AnyDesk.exe`, `rustdesk.exe` lancés après l'apprentissage | alerte « 1re fois », jamais arrêtés, aucune règle ne les vise | alertes **« premiere_fois »** ×3 ; « hors_liste » pour RustDesk retiré de la liste ; « hors_heures » (heures 7-8 h) ×3 **après correction** ; les 3 tournent encore à la fin ; **0 règle visant un programme, 0 règle sortante**, ports visés = 445, 139, 137, 138, 3389, 5985, 5986, 135, RPC seulement | ✅ (hors heures corrigé) |
| W8b | Fonctionnement réel de TeamViewer/AnyDesk/RustDesk par Internet | sessions OK | **non prouvable hors ligne** (aucun accès Internet) | ⏸ |
| W9a | `taskkill /F` de l'agent | relance auto, pas d'isolement | service relancé par Windows en **~10 s**, battement à +13 s, **aucun isolement** | ✅ |
| W9b | Service désactivé + `taskkill /F` | isolé après le délai | dernier battement 19:04:06 ; **isolé à 19:07:05** (délai 120 s + intervalle + 2 contrôles de présence) | ✅ |
| W9c | `Stop-Service` | annoncé « service » = **pas** un arrêt propre → isolé (conception, § 3.4) | Pare-feu : « agent arrêté (service) » à +8 s ; **isolé** après ~3 min 40 s | ✅ (conforme à la conception, voir § 4) |
| W9d | Libération d'un poste isolé pour silence et compromis **pendant** l'isolement | une seule libération suffit | **Avant correction (pare-feu)** : ré-isolé 5 s après « Libérer », il fallait libérer deux fois. **Après** : une libération, incident acquitté, poste sain | ✅ (corrigé) |
| W10 | Arrêt propre (arrêt de Windows par Hyper-V, 3 essais) | « extinction » annoncée, pas d'isolement | **aucun isolement** dans les 3 essais, mais l'annonce « extinction » **n'arrive jamais** : « Impossible de créer un canal sécurisé SSL/TLS » pendant l'arrêt de Windows (le journal disait à tort « certificat différent » : corrigé). Le pare-feu s'appuie alors sur la présence : poste muet **et absent** → « éteint ou parti : pas d'isolement » (vu sur PC2 à 18:19 et 18:21). Les 2 derniers essais ont été gênés par la doublure Windows du pare-feu (voir § 6) | ⚠️ voir § 5 |
| Cœur | Compromis → isolement | ≤ 10 s | incident remonté et quarantaine (simulée) posée **4 à 12 s** après l'événement 100 du poste ; **13 à 15 s** après le 1er appât touché (identification jusqu'à 5 s + arrêt confirmé avant le battement) | ⚠️ objectif de 10 s pas toujours tenu (§ 5) |
| W14 | Consommation (service au repos, 3 min) | < 30 Mo, processeur ≈ 0 | **avant correction : 46,5 Mo** de mémoire de travail (privée 33 Mo). **Après** : **23 à 24 Mo** (privée 29 Mo), processeur **0,017 %** | ✅ (corrigé ; 24 h non mesurées) |

## 3. Consommation mesurée

Service `IANAgent` sur PC2 (Server 2022, 2 processeurs virtuels, 1,5 Go), au repos, relevé toutes les 15 s par `Get-Process` :

| Construction | Mémoire de travail | Mémoire privée | Pic | Processeur | Fils / poignées |
|---|---|---|---|---|---|
| D'origine (allègement toutes les heures seulement) | **46,3 à 46,8 Mo** (2 min 30) | 32,6 à 32,9 Mo | 46,9 Mo | 0,016 % | 12-13 / ~610 |
| Corrigée (mémoire rendue après chaque entretien) | **22,9 à 24,3 Mo** (3 min) | 28,6 à 29,5 Mo | 37,8 Mo (entretien) | **0,017 %** | 13-15 / ~620 |

- La cible de **30 Mo** est tenue en mémoire de travail après correction ; elle remonte doucement (~0,4 Mo/min, pages rechargées par les battements) puis redescend à chaque entretien (10 min).
- La mémoire **privée** reste à ~29 Mo (moteur .NET + WMI + COM du pare-feu).
- Pendant un incident, l'identification du fautif mesure tous les processus jusqu'à 5 s : pointe brève, non chiffrée.
- **24 h non mesurées** (VM supprimées le jour même).

## 4. Bugs trouvés et corrigés

Sauvegardes avant modification : `src/*.cs.bak_20261207_*` et `installateur/installer-agent.ps1.bak_20261207_183054` (la 1re série `_183054` = état d'origine), `agent/ianpf_postes.py.bak_20261207_184405`, `docs/AGENT-POSTES.md.bak_*`. Constructions successives déployées dans les VM par le script d'installation corrigé (mise à jour sans ré-appairage). Recompilé par `construire.cmd` (aucun avertissement).

| # | Fichier | Bug constaté sur VM | Correction |
|---|---|---|---|
| 1 | `Appats.cs` (`Processus.Identifier`) | Le processus fautif n'était **jamais** identifié : une seule fenêtre d'une seconde, seuil 256 Ko, le simulateur ralenti par Defender écrivait 20-60 Ko/s ; et le plus gros écrivain pouvait être Defender lui-même, refusé ensuite à l'arrêt | Candidats filtrés **avant** la mesure (Windows, sécurité, critiques, agent) ; jusqu'à 5 fenêtres, seuil 8 Ko/s ; toutes les 250 ms, **gestionnaire de redémarrage sur les fichiers en cours d'écriture** dans les dossiers surveillés ; exécutables **signés** jamais désignés |
| 2 | `Appats.cs` | L'agent ouvrait **lsass.exe** pendant l'identification → règle ASR « vol d'identifiants LSASS » déclenchée par l'agent (1122), puis proposée comme exception dans le pare-feu | `lsass.exe` et processus protégés jamais ouverts ; l'agent ne se propose jamais lui-même comme exception (`Agent.cs`) |
| 3 | `Appats.cs`, `Observation.cs` | Un exécutable **quelconque nommé `anydesk.exe`** n'était jamais arrêté et entrait dans les applications autorisées de l'accès contrôlé | Exemption seulement si **signature Authenticode valide** (WinVerifyTrust, sans réseau) ou composant de Windows |
| 4 | `Appats.cs` (`Arreter`) | « Échec de l'arrêt » annoncé alors que le processus mourait 3-4 s plus tard | Attente portée à 8 s |
| 5 | `Appats.cs` (`EstAppat`) | Supprimer les **restes** chiffrés (`!xxxx0000-Scan.pdf.locked`) en nettoyant déclenchait un nouvel incident → ré-isolement | Seul le nom **exact** d'un appât compte |
| 6 | `Agent.cs` | Après une attaque, Documents restait **sans appât** jusqu'à 10 min | Appâts reposés dès l'incident acquitté |
| 7 | `Agent.cs` | Fin d'apprentissage / nouvelle adresse autorisée appliquées seulement au prochain entretien (jusqu'à 10 min) et le pare-feu affichait « appliquées » **sans aucune règle** | Entretien immédiat quand l'apprentissage se termine ou que la liste change ; « appliquées » seulement si les 7 règles existent |
| 8 | `Agent.cs`, `Defender.cs` | L'accès contrôlé en « Bloquer » interdisait à l'agent de **reposer ses appâts** (événement 1124 « IA-N-Agent.exe » vu en audit) | L'agent s'ajoute aux applications autorisées de l'accès contrôlé |
| 9 | `Agent.cs` | Compteur `seq` refusé (409) : le poste restait muet un intervalle de plus (vu isolé pour silence avec un délai court) | Nouvel essai immédiat avec le compteur du pare-feu |
| 10 | `Agent.cs` | État Defender remonté périmé après une correction (pare-feu : temps réel « coupé » 10 min après l'avoir rallumé) | Defender relu au battement suivant une correction |
| 11 | `Reseau.cs` (`Reglages.Depuis`) | Les **heures et jours** réglés dans le pare-feu n'étaient **jamais appliqués** (tableau JSON lu comme `ArrayList` au lieu de `object[]`) → aucune alerte « hors heures » | Lecture par `IList` |
| 12 | `Reseau.cs` | Une panne TLS était annoncée comme « certificat du pare-feu différent » (fausse alerte d'usurpation) | Message d'usurpation seulement si un certificat a été vu et ne correspond pas |
| 13 | `Defender.cs`, `Agent.cs` | Au démarrage de Windows, Defender « Not running » était pris pour **un autre antivirus** : Defender laissé sans réglage pendant 1 h | « inconnu » ; nouvel essai à l'entretien suivant |
| 14 | `installer-agent.ps1` | Relancé sur un poste appairé (mise à jour, GPO au démarrage) : ré-appairage obligatoire → doublon dans le pare-feu → **PC isolé** ; une sauvegarde de `Program Files\IA-N\Agent` à chaque passage | Poste appairé = mise à jour sans code ; déjà à jour = rien (service non arrêté) ; `-Reappairer` pour forcer |
| 15 | `Agent.cs` | Mémoire de travail 46 Mo au repos (WMI et COM chargés par l'entretien, rendus seulement toutes les heures) | Mémoire rendue après chaque entretien : 23-24 Mo |
| 16 | `agent/ianpf_postes.py` (pare-feu, surveillant) | Poste isolé pour silence, incident pendant l'isolement : « Libérer » ré-isolait 5 s plus tard | Tous les incidents connus à la libération sont acquittés |

## 5. Ce qui reste non prouvé

1. **Clé USB réelle** (lecteur amovible) : appâts à la racine de la clé, détection en ≤ 5 s, ASR `b2b3f03d` — impossible sous Hyper-V (VM sur un PC avec passage USB, ou poste réel).
2. **Annonce « extinction » / « veille »** : à l'extinction de Windows, la connexion TLS vers le pare-feu échoue (le service reçoit l'arrêt trop tard). Sans conséquence ici (PC éteint = « absent », jamais isolé), mais l'annonce n'est pas fiable. Piste : notification *preshutdown* (non exposée par `ServiceBase` de .NET 4.8). Veille non essayée (VM).
3. **Logiciels de prise en main réels** (sessions TeamViewer/AnyDesk/RustDesk, transfert vers Documents) : Internet indisponible. Prouvé seulement : aucune règle, aucun arrêt, alertes par nom.
4. **Message à l'écran** (`WTSSendMessage`) : personne n'était connecté à la console des VM ; non observé.
5. **Quarantaine réelle** du pont du pare-feu (doublure nft ici) et présence ARP sur un vrai commutateur.
6. ~~**MSI**~~ (prouvé au § 8), **Windows 10/11** (seule l'image Server 2022 existait), **Server 2016** (W15), **antivirus tiers / GPO** (W11), **désinstallation** (W13) et **24 h de consommation** (W14 complet).
7. ✅ **Corrigé en série 2 (§ 7) : 0,3 à 1,4 s.** Avant : **Délai compromis → isolé** : 13 à 15 s mesurés depuis le 1er appât touché (objectif 10 s) car l'agent identifie et arrête le fautif **avant** de prévenir le pare-feu. Piste : battement immédiat, puis second battement avec le nom du programme (le pare-feu devra alors mettre à jour un incident déjà connu au lieu de l'ignorer).
8. Correction n° 13 (Defender « Not running » au démarrage) : le cas vu une fois au redémarrage ne s'est pas reproduit au redémarrage suivant ; la correction est donc relue, compilée, mais **pas éprouvée**.
9. Identification du fautif : désormais trouvée dans 3 essais sur 3 après correction, mais reste une **heuristique** (un rançongiciel signé, ou qui écrit par un processus de Windows, n'est pas arrêté ; le pare-feu isole quand même le poste).
10. Défauts **non corrigés** (choix ou portée) :
   - ✅ corrigé en série 2 (§ 7) : une alerte « autoriser » de l'accès contrôlé était proposée dans le pare-feu **même pour un programme bloqué en mode Bloquer** (le rançongiciel de W7 y apparaît avec un bouton « Autoriser ») : à réserver à l'apprentissage ou à signaler comme « bloqué » ;
   - ✅ corrigé en série 2 (§ 7) : à chaque redémarrage de l'agent, les outils de prise en main déjà lancés ré-alertaient (« hors heures », « hors liste ») : les processus vus ne sont pas mémorisés ;
   - le battement dérive au-delà de 60 s (tâches dans la même boucle) et le pare-feu écrit `postes.json` au plus toutes les 5 s : avec le minimum « banc » de 20 s, un poste sain peut être isolé pour silence (vu à 60 s). En production le minimum est 120 s : sans effet.

## 6. Sécurité de l'essai et nettoyage

**Règles tenues** : aucune VM existante démarrée, arrêtée, modifiée ou restaurée (Nx-Test : seul son point de contrôle a été **lu** par `Export-VMSnapshot`) ; aucun point de contrôle supprimé ; pare-feu, Defender, services et réseau de l'hôte non touchés (les réglages de pare-feu et de Defender ont été faits **dans** les VM jetables) ; commutateur **privé** seulement ; aucun GPU ; aucun téléchargement ; mot de passe d'essai de l'image lu dans `C:\IA-N-NxBanc\secrets\vm_mdp.json` par les scripts, jamais affiché.

**Nettoyage fait le 07/12/2026 à 20 h 09** :
- VM `IANPF-PC1` et `IANPF-PC2` arrêtées et **supprimées** ; `D:\IANPF-VM` **supprimé** (disques différentiels, disque « clé », export du point de contrôle : **17,49 Go** libérés ; D: revenu à 59,4 Go libres comme avant) ; commutateur `IANPF-Essai-Prive` **supprimé** ; aucun adaptateur réseau « IANPF » restant.

**Comparaison avant / après** (inventaire `Get-VM`, `Get-VMSnapshot`, `Get-VMHardDiskDrive`, taille + date de chaque `.vhdx`, `.avhdx`, `.vmcx`, `.vmgs`, `.vmrs` des dossiers des VM) :

| Contrôle | Avant | Après |
|---|---|---|
| États des VM | IA-N Off, Nx-Meta Saved, Nx-Test Off, Nx-Test-Core Off, Nx-Test-Linux Off, Nx-Test-U24 Off, XProtect-Test **Running** | **identiques** |
| Points de contrôle (nom, identifiant, parent, date) | 23 | **23, identiques** |
| Disques attachés aux VM | 7 | **7, identiques** |
| Fichiers de disques et de configuration (hors XProtect-Test en marche) | 142 | **142, taille et date identiques** |
| Écarts | — | seulement 2 fichiers de types de ressources d'Hyper-V (`Resource Types\146C56A0…vmcx`, `Resource Types\72027ECE…vmcx`, réécrits par Hyper-V lors de la création puis de la suppression du commutateur) et le registre global `Hyper-V\data.vmcx` (40 960 → 45 056 octets, création/suppression de VM) |
| XProtect-Test (en marche, jamais touchée) | disque différentiel 7 923 040 256 octets | **même taille** ; date de modification avancée par son propre fonctionnement |

**Doublure du pare-feu sous Windows** (outil d'essai, hors dépôt, supprimé avec les VM) : `os.replace` échoue sous Windows quand un lecteur tient le fichier ouvert (jamais sous Linux) ; le surveillant s'est arrêté une fois (19 h 30) et le récepteur a répondu 500 à quelques battements vers 19 h 53. Les essais concernés (dernier isolement de W6, 2e et 3e essais de W10) sont signalés dans le tableau ; ce n'est pas un défaut du code livré (Linux).

---

## 7. Série 2 : points restants (07/12/2026, 20 h 25 → 21 h 16)

Corrections de l'agent et du pare-feu, puis nouvelle preuve en 2 VM Hyper-V **jetables**, même méthode qu'au § 1 (export du point de contrôle « systeme pret (sans Nx) » de Nx-Test, disques différentiels, commutateur **privé** `IANPF-Essai-Prive`, `IANPF-PC1` 192.168.50.11 et `IANPF-PC2` 192.168.50.12, 2 processeurs, **1,5 Go statiques, aucun GPU**, PowerShell Direct, mot de passe lu dans `C:\IA-N-NxBanc\secrets\vm_mdp.json` sans affichage). Récepteur + surveillant de `agent/ianpf_postes.py` (version corrigée) lancés sur PC2 avec Python 3.10 copié (l'image n'en a pas), quarantaine simulée (doublure de `ianpf_commun`), présence = ping + entrée ARP, délai « poste muet » 90 s (`MODE=banc`). « Clé » = VHDX de 128 Mo branché à chaud sur PC1 (E:, lecteur **fixe**, même limite qu'au § 1).

### 7.1 Corrections

| # | Fichier | Avant | Après |
|---|---|---|---|
| 17 | `Agent.cs` (`Incident`) | l'alerte partait **après** l'identification du fautif (jusqu'à 5 s) et son arrêt (jusqu'à 8 s) : isolé 13 à 15 s après le 1er appât | incident noté `arret = "en_cours"` et **battement immédiat** ; ensuite identification, arrêt, puis 2e battement qui **complète le même incident** (même `id`) ; le message à l'écran part en dernier |
| 18 | `ianpf_postes.py` (récepteur) | un incident déjà connu était ignoré | `ARRET_PROC` accepte `en_cours` ; un incident connu en `en_cours` est complété (programme, arrêt) et journalisé une 2e fois avec le nom du programme |
| 19 | `ianpf_postes.py` (surveillant) | boucle de 5 s : jusqu'à 5 s perdues | `attendre_message()` : réveil dès que `postes.json` est réécrit (le récepteur l'écrit tout de suite pour un poste compromis), contrôle `stat()` toutes les 0,2 s, 5 s au plus ; **aucun canal nouveau** du récepteur (sans droits) vers le surveillant (root) |
| 20 | `Defender.cs`, `Agent.cs` | tout événement 1121-1124 devenait une proposition « Autoriser », y compris un programme **bloqué** par Defender (1121, 1123) ou le rançongiciel d'un incident (1124 en apprentissage) | 1121/1123 (bloqué) : jamais proposés ; 1116/1117 (détection) et fautif d'un incident : **suspects** (empreintes de chemin, 50 au plus, persistantes), jamais proposés, propositions en attente retirées, et une autorisation venue du pare-feu **n'est jamais appliquée** à un suspect |
| 21 | `ianpf_postes.py` (interface, action) | — | `asr_autorisable()` : la page n'affiche pas « Autoriser » et l'action `autoriser_asr` est refusée pour un programme marqué bloqué ou portant le nom du fautif d'un incident de ce poste (défense en profondeur, aussi pour un agent plus ancien) |
| 22 | `Observation.cs` | à chaque redémarrage de l'agent, les outils de prise en main déjà lancés ré-alertaient (« hors heures », « hors liste ») | processus signalés mémorisés par **(pid, heure de création)** dans l'état de l'agent (`pem_vus`, 64 au plus, seulement les processus encore en cours, écrit seulement s'il change) ; un pid réutilisé par un autre processus n'est pas confondu |
| 23 | `ui/langues/postes/*.json` (24) | — | clé `postes.arret.en_cours` (« Identification du programme en cours. ») |

Coordination : `agent/ianpf_postes.py` relu sur le disque juste avant modification (inchangé depuis 18 h 44), remplacements ciblés seulement, fins de ligne CRLF conservées ; `banc/preuve-postes.sh` non touché. Sauvegardes `*.bak_20261207_201550`. `construire.cmd` : compilé sans avertissement.

Vocabulaire (décision client) : « box » remplacé par « pare-feu » (« firewall », et les termes de l'interface dans chaque langue) dans `postes/agent-windows/langues/*.txt` (5 clés + 1 phrase de `incident.texte`, 24 langues), dans `installer-agent.ps1`, `desinstaller-agent.ps1`, `IA-N-Agent.wxs` et `construire-msi.cmd`. Noms techniques inchangés (`-Box`, `-PosteRetireDeLaBox`, propriété `BOX`, clés).

### 7.2 Résultats

| # | Essai | Obtenu | Verdict |
|---|---|---|---|
| S1 | Appairage (code « déploiement » 2 postes ; PC1 par défi, PC2 avec `-Empreinte`) puis battement | 2 postes « sain », apprentissage J+7, défenses Defender en audit (CFA audit, 18 ASR audit) | ✅ |
| S2 | **Délai compromis → isolé**, rançongiciel lancé depuis la « clé » E:, PC1 en apprentissage (accès contrôlé en audit) | voir § 7.3 : **0,3 s et 1,4 s** après le 1er appât chiffré (objectif < 10 s) ; fautif identifié `simu_rancon.exe` et arrêté ; incident complété ~1 s plus tard ; libération → acquitté → sain, appâts reposés | ✅ |
| S3 | **« Autoriser » jamais proposé pour le rançongiciel** : (a) en apprentissage, 3 événements 1124 « aurait bloqué » `E:\simu_rancon.exe` ; (b) après l'apprentissage (accès contrôlé en **Bloquer**), même simulateur : 0 fichier chiffré, **1123** « bloqué » | (a) fautif devenu suspect, **aucune proposition** ; (b) **aucune proposition** ; seule proposition restante : `powershell.exe` (le script d'essai, audit légitime) | ✅ |
| S4 | **Outils déjà lancés + redémarrage de l'agent** (PC2, hors apprentissage, heures réglées 7-8 h, RustDesk retiré de la liste) | lancement : 3 alertes « 1re fois » ; `Restart-Service IANAgent` : **0 alerte** en 110 s (avant correction : 3 « hors heures » + 1 « hors liste ») ; témoin : AnyDesk relancé (nouveau processus) → **1 alerte « hors heures »** | ✅ |
| S5 | Agent tué de force : service désactivé + `taskkill /F` (PC1) | dernier battement 20:11:52 UTC, tué 20:12:17, **isolé à 20:13:43** (délai 90 s + contrôle de présence) ; remis en service et libéré : sain en 7 s | ✅ |
| S6 | TeamViewer/AnyDesk/RustDesk factices (non signés) | **jamais arrêtés** (3 en marche à la fin) ; sur chaque poste : 7 règles « IA-N Agent », **entrantes seulement, 0 sortante, 0 autorisation, 0 règle visant un programme**, ports 445, 139, 137, 138, 3389 (TCP/UDP), 5985, 5986, 135, RPC | ✅ |
| S7 | Mise à jour de l'agent par `installer-agent.ps1` (sans code) | « Poste déjà appairé : mise à jour », appairage conservé, nouveaux messages « pare-feu » en place | ✅ |

### 7.3 Délai mesuré (compromis → isolé)

Horloges des deux VM synchronisées sur l'hôte par Hyper-V (cohérence vérifiée : battement de complément reçu 0,14 s après l'événement 100 du poste). Heures UTC brutes du journal du simulateur (PC1) et du journal du pare-feu simulé (PC2).

| Essai | Début du simulateur | 1er appât chiffré | Incident reçu | Isolé | Délai depuis le 1er appât | Programme identifié (2e battement) |
|---|---|---|---|---|---|---|
| R2 | 19:54:38.926 | ~19:54:39.0 (écrit ; renommage refusé, restes de R1) | 19:54:39.238 | 19:54:39.269 | **≈ 0,3 s** | 19:54:40.722 |
| R3 | 19:57:30.498 | 19:57:30.621 | 19:57:31.939 | 19:57:32.000 | **1,38 s** | 19:57:32.938 |
| R1 | — | — | — | — | non retenu (voir ci-dessous) | — |

- Avant correction : 13 à 15 s (§ 2, ligne « Cœur »). L'agent prévient maintenant **dans la seconde** ; le pare-feu isole **< 0,1 s** après réception.
- R1 : l'agent a envoyé « compromis » dans la même seconde que l'événement 100, mais le récepteur de la doublure Windows ne répondait plus depuis 3 min et le surveillant était bloqué par la présence simulée (PowerShell lent) : doublure corrigée (présence par `ping` + `arp`, relance automatique des deux processus comme `Restart=always`), puis R2 et R3.
- Accès contrôlé en **Bloquer** (après l'apprentissage) : les appâts de Documents et Bureau sont protégés par Defender, le rançongiciel non autorisé ne les touche pas (R4 : aucun nouveau fichier chiffré, événement 1123, pas d'incident). Le délai mesuré vaut donc pour l'apprentissage et pour les appâts non protégés (clé USB réelle).

### 7.4 MSI

*(Situation à 21 h 16, dépassée : WiX 3.14.1 a ensuite été installé dans `D:\outils-tiers\wix314` et le MSI construit puis prouvé, voir § 8.)* WiX **absent** de cette machine : ni `candle.exe`/`light.exe`/`wix.exe` sur le disque, ni outil `dotnet` (pas de SDK .NET installé), ni WiX dans Program Files, ni extension Visual Studio (Build Tools 18 sans WiX). Présent mais insuffisant pour compiler un `.wxs` : Windows SDK 10.0.26100 (`MsiDb`, `MsiTran`, `MsiInfo`, `signtool`). Rien n'a été téléchargé. `.wxs` et `construire-msi.cmd` prêts ; ce qu'il faudra installer est au § 8 de `AGENT-POSTES.md`.

### 7.5 Ce qui reste non prouvé (série 2)

- Clé USB **amovible** réelle (appâts à la racine, ASR `b2b3f03d`), sessions réelles de prise en main, quarantaine réelle du pont, annonce « extinction » : inchangé (§ 5).
- Délai mesuré sur **2 essais** valides ; sur le vrai pare-feu (Linux), le surveillant n'a pas la lenteur de la doublure Windows : à confirmer par `banc/preuve-postes.sh`.
- Détections Defender 1116/1117 → suspects : code relu et compilé, **pas éprouvé** (pas de logiciel détectable dans les VM, aucun téléchargement).
- Le récepteur (bac à sable) n'a pas été lancé sous systemd : la version Linux du réveil (`stat` toutes les 0,2 s) n'est prouvée que sous Windows et en essai local.

### 7.6 Nettoyage (07/12/2026, 21 h 15)

- VM `IANPF-PC1` et `IANPF-PC2` arrêtées et **supprimées** ; `D:\IANPF-VM` supprimé (disques différentiels, « clé », export) : **17,37 Go** libérés, D: revenu à **59,38 Go** libres (valeur d'avant) ; commutateur `IANPF-Essai-Prive` supprimé ; aucun adaptateur « IANPF » restant.
- Inventaire avant / après (même script : `Get-VM`, `Get-VMSnapshot`, `Get-VMHardDiskDrive`, taille + date des `.vhdx`, `.avhdx`, `.vmcx`, `.vmgs`, `.vmrs`, `.vhd` des dossiers des VM, 1 029 lignes) :

| Contrôle | Avant | Après |
|---|---|---|
| VM et états (XProtect-Test **Running**, Nx-Meta Saved, 5 Off) | 7 | **7, identiques** |
| Points de contrôle (nom, id, parent, date) | 23 | **23, identiques** |
| Disques attachés | 7 | **7, identiques** |
| Commutateurs (IAN-LAN, WSL) | 2 | **2, identiques** |
| Fichiers | 1 029 | 1 029 ; seuls écarts : **date** (taille identique) de `Hyper-V\data.vmcx`, `Resource Types\72027ECE…vmcx` (réécrits par Hyper-V à la création/suppression des VM et du commutateur) et du disque différentiel de XProtect-Test en marche (7 923 040 256 octets, inchangé) |

Règles tenues : aucune VM existante démarrée, arrêtée, modifiée ou restaurée (Nx-Test : point de contrôle seulement **lu** par `Export-VMSnapshot`) ; pare-feu, Defender, services et réseau de l'hôte non touchés (réglages faits **dans** les VM jetables) ; aucun GPU ; aucun téléchargement.

---

## 8. MSI (07/12/2026, 21 h 25 → 22 h 17)

Paquet `postes/agent-windows/sortie/IA-N-Agent.msi`, construit par WiX Toolset **3.14.1** (`D:\outils-tiers\wix314\bin`, jamais le dossier `telechargement`). Même méthode qu'aux § 1 et § 7, **une seule VM** cette fois : `IANPF-MSI1` (export du point de contrôle « systeme pret (sans Nx) » de Nx-Test, disque **différentiel**, génération 2, 2 processeurs, **1,5 Go statiques, aucun GPU**, commutateur **privé** `IANPF-Essai-Prive`, 192.168.50.11, PowerShell Direct, mot de passe lu dans `C:\IA-N-NxBanc\secrets\vm_mdp.json` sans affichage). « pare-feu » simulé = récepteur de `agent/ianpf_postes.py` lancé **dans la même VM** (Python 3.11 embarqué copié, 29 Mo ; certificat d'essai EC P-256 de 3 jours, effacé à la fin), `MODE=banc`, apprentissage réglé à **0 jour** pour que les 7 règles « IA-N Agent » existent dès l'installation (et que leur retrait soit prouvé). Codes d'appairage créés par l'action `code` du pare-feu, jamais affichés (4 premiers caractères seulement).

### 8.1 Inspection statique (bibliothèque `Microsoft.Deployment.WindowsInstaller.dll` de WiX, lecture seule ; `dark.exe -x` vers un dossier temporaire supprimé)

| Point | Constaté |
|---|---|
| Identité | « IA-N Agent », éditeur **ElectroniSafe**, version **0.4.0**, langue 1036, x64, `ALLUSERS=1` (par ordinateur), `UpgradeCode` {6B0E2A51-3C7D-4F8E-9A12-5D4C3B2A1F09} fixe, code produit nouveau à chaque construction ; créé par « Windows Installer XML Toolset (3.14.1.8722) » |
| Conditions | .NET Framework 4.8 (release ≥ 528040), droits administrateur, pas de retour à une version plus ancienne |
| Fichiers | 26 : `IA-N-Agent.exe` (version 0.4.0.0), `LICENCE.txt`, 24 `langues\*.txt` → `C:\Program Files\IA-N\Agent` |
| Service | `IANAgent`, « IA-N Agent », processus propre, **démarrage automatique**, compte **LocalSystem**, sans argument ni mot de passe ; relance après 5 s aux 3 premiers échecs, remise à zéro après 1 jour (`ServiceConfig` de WixUtil) ; démarré à l'installation, arrêté et **supprimé** à la désinstallation |
| Propriétés publiques acceptées | `BOX`, `CODE` (cachée : `MsiHiddenProperties = Appairer;CODE`), `EMPREINTE`, `NOM`, `PORT` (défaut 8444), `LANGUE` ; ajoutées par la correction : `REAPPAIRER`, `PURGER` ; toutes « Secure » (transmises au serveur d'installation) |
| Actions | `Appairer` : `IA-N-Agent.exe --appairer …` différée, **sans emprunt d'identité** (SYSTEM), cible cachée, échec = installation annulée ; désinstallation : `--retirer-regles` (origine) puis `--nettoyer [--purger]` (corrigé), après l'arrêt du service, jamais pendant une mise à jour |
| Secrets embarqués | **aucun** : recherche de `PRIVATE KEY`, `password`, `mot de passe`, `secret`, codes d'exemple dans les 27 fichiers extraits et la table : rien ; pas de clé, pas de jeton, pas d'adresse figée |
| Signature | **non signé** (`Get-AuthenticodeSignature` : `NotSigned`, MSI et exe) |

### 8.2 Essais du MSI d'origine (avant correction)

| # | Essai | Attendu | Obtenu | Verdict |
|---|---|---|---|---|
| M1 | `msiexec /i IA-N-Agent.msi BOX=… CODE=… EMPREINTE=… NOM=MSI-PC1 /qn /l*v` | code 0, service démarré, appairé, battement reçu | **0** ; service `IANAgent` *Running / Auto / LocalSystem* ; 26 fichiers ; jeton et configuration ; **1 poste « sain »** dans le pare-feu, battement reçu il y a 1 s ; 7 règles ; 9 puis 12 appâts ; `sc qfailure` : 3 × RESTART 5000 ms, remise à zéro 86 400 s | ✅ |
| M2 | Code dans le journal `msiexec /l*v` | jamais en clair | `Command Line: … CODE=**********` ; propriété `CODE` et `Appairer` = `**********` ; action `Target=**********` ; code en clair : **0** occurrence (ni avec ni sans tirets) ; aucun jeton | ✅ |
| M3 | Même MSI relancé avec les mêmes propriétés (script GPO à chaque démarrage) | rien ne change | code 0, même jeton, **1 poste** | ✅ |
| M4 | Réparation `msiexec /fa /qn` | rien ne change | code 0, même jeton, 1 poste | ✅ |
| M5 | MSI **reconstruit, même version 0.4.0** (autre code produit), mêmes propriétés | remplace l'ancien | **❌ 2 programmes « IA-N Agent 0.4.0 » installés côte à côte** et **ré-appairage** : 2e poste dans le pare-feu, l'ancien muet avec « arrêt du service » → il serait **isolé** au bout du délai. (1er essai : le récepteur simulé figé, l'appairage a échoué → 1603, retour arrière propre) | ❌ défaut A + B |
| M6 | **Mise à jour 0.4.1** (même ligne `msiexec`, comme un script GPO) | une seule version, appairage gardé | une seule version 0.4.1 (les deux 0.4.0 retirées) mais **❌ ré-appairage : 3e poste**, 2 postes muets « arrêt du service » | ❌ défaut B |
| M7 | `msiexec /x {code produit} /qn` | service, fichiers, règles, appâts retirés | code 0 ; service absent ; `Program Files\IA-N` supprimé ; **0 règle** ; **❌ 12 appâts restés** (cachés) ; **❌ l'agent reste dans les applications autorisées de l'accès contrôlé** ; les appâts de Documents ne sont **même plus supprimables** par l'administrateur depuis PowerShell (accès refusé : l'accès contrôlé, resté en « Bloquer », protège Documents et l'agent n'est plus là) | ❌ défaut C |

### 8.3 Défauts corrigés

Sauvegardes `*.bak_20261207_214817` : `IA-N-Agent.wxs`, `construire-msi.cmd`, `desinstaller-agent.ps1`, `src/Programme.cs`, `src/Appats.cs`, `src/Defender.cs`, ce fichier et `AGENT-POSTES.md`. Reconstruit : `construire.cmd` (sans avertissement), puis `construire-msi.cmd` avec `WIX=D:\outils-tiers\wix314\` (seul avertissement : `ICE61`, attendu, voir A).

| # | Défaut | Correction |
|---|---|---|
| A | Une construction de **même version** s'installait **à côté** de l'autre (deux entrées dans « Applications installées », même service, même dossier) | `MajorUpgrade AllowSameVersionUpgrades="yes"` : une version supérieure **ou égale** remplace l'ancienne (avertissement ICE61 voulu) |
| B | **Ré-appairage à chaque mise à jour** passée avec `BOX`/`CODE` (cas normal d'un script GPO ou RMM) : doublon dans le pare-feu, l'ancien poste muet → **PC isolé** (même défaut que W1b pour le script PowerShell) | recherche `DEJA_APPAIRE` (`C:\ProgramData\IA-N\Agent\jeton.bin`) ; appairage seulement si `NOT DEJA_APPAIRE OR REAPPAIRER="1"` |
| C | Désinstallation : **appâts laissés** (cachés, et indélébiles depuis un script tant que l'accès contrôlé reste en « Bloquer ») et l'agent laissé dans les applications autorisées de l'accès contrôlé | nouvelle option `IA-N-Agent.exe --nettoyer [--purger]` (service déjà arrêté) : règles « IA-N Agent », **appâts** (seulement un fichier qui a toutes les marques : nom exact `!xxxxxxxx0000-…`, caché, 4 096 octets, dans Documents/Bureau des profils, OneDrive compris, et à la racine des lecteurs amovibles), puis retrait de l'agent des applications autorisées (les autres exceptions validées par l'administrateur restent) ; appelée par le MSI à la désinstallation (jamais pendant une mise à jour) et par `desinstaller-agent.ps1` |
| D | Pas de moyen d'effacer jeton, état et journal avec le MSI (le script avait `-Purger`) | propriété `PURGER=1` à la désinstallation |
| E | Version figée dans le `.wxs` : impossible de construire une version d'essai sans modifier le fichier | `<?ifndef Version?>` + `set VERSION_MSI=0.4.1` dans `construire-msi.cmd` |

### 8.4 Essais du MSI corrigé

`sortie/IA-N-Agent.msi` final (352 256 octets, SHA-256 `d482aecfb58c87bcf73091df5b263feae89fd894e66d7d5ea73f1df2934066c6`) = **exactement** le fichier essayé en C3 ; exe `12f56042…986ab`. La version 0.4.1 d'essai ne change que le numéro du MSI (l'exe reste 0.4.0).

| # | Essai | Attendu | Obtenu | Verdict |
|---|---|---|---|---|
| C1 | Installation silencieuse avec `BOX`, `CODE`, `EMPREINTE`, `NOM` | service démarré, appairé, battement | **0** ; *Running / Auto / LocalSystem* ; 26 fichiers ; 7 règles ; 1 poste ajouté, battement il y a 10 s ; code en clair dans le journal : **0** | ✅ |
| C2 | Même MSI relancé avec les propriétés | rien | 0 ; même jeton ; aucun poste ajouté | ✅ |
| C3 | Construction de **même version** (autre code produit), mêmes propriétés | remplace, pas de ré-appairage | 0 ; journal : `DEJA_APPAIRE = C:\ProgramData\IA-N\Agent\jeton.bin`, `Skipping action: Appairer (condition is false)` ; **1 seul** programme installé ; même jeton ; aucun poste ajouté ; battement il y a 11 s | ✅ |
| C4 | Mise à jour **0.4.1** avec `BOX`/`CODE` | une version, appairage gardé | 0 ; « IA-N Agent 0.4.1 » seul ; même jeton ; **postes ajoutés depuis C1 : 1** (celui de C1) | ✅ |
| C5 | `msiexec /x {…} PURGER=1 /qn` | tout retiré, données effacées, Defender laissé | 0 ; journal : « **7 règle(s) retirée(s)**, **18 appât(s) retiré(s)** (dont les 6 laissés par le MSI d'origine), données effacées » ; service absent (ni dans le registre) ; `Program Files\IA-N` supprimé ; `ProgramData\IA-N\Agent` supprimé ; agent autorisé dans l'accès contrôlé : **1 → 0** ; Defender laissé : accès contrôlé 1 (Bloquer), 16 règles ASR en Bloquer, temps réel actif | ✅ |
| C6 | Installation avec un **code faux** | refus, rien ne reste | **1603** (`box : 404 code`) ; retour arrière complet : service absent, 0 fichier, 0 programme, aucun dossier de données, 0 règle, 0 appât ; code faux absent du journal | ✅ |
| C7 | **« Comme par GPO »** : tâche planifiée **au démarrage**, compte **SYSTEM**, `msiexec /i … BOX= CODE= EMPREINTE= /qn` (code « déploiement ») ; 1er démarrage | installé et appairé | **1603** : le récepteur simulé, dans la même VM, démarrait en même temps (« Impossible de se connecter au serveur distant ») → installation annulée, **rien laissé**, retentée au démarrage suivant. Dans la réalité le pare-feu est une autre machine déjà allumée ; d'où la consigne « Toujours attendre le réseau au démarrage » (`AGENT-POSTES.md` § 8). Tâche retardée de 60 s ensuite | ✅ (comportement voulu, documenté) |
| C8 | 2e démarrage | installé, appairé, battement | tâche : **0** ; service *Running / Auto / LocalSystem* ; 26 fichiers ; 7 règles ; 12 appâts ; **1 poste ajouté**, battement il y a 59 s | ✅ |
| C8b | 3e démarrage (même MSI, même ligne) | rien | tâche 0 ; même jeton ; **toujours 1 poste** ajouté ; battement il y a 8 s | ✅ |
| C9 | 4e démarrage, MSI **0.4.1** posé à la place sur le « partage » (même ligne GPO) | mise à jour, appairage gardé | tâche 0 ; « IA-N Agent 0.4.1 » seul ; même jeton ; **toujours 1 poste** ; battement il y a 7 s | ✅ |
| C10 | **Installation logicielle GPO** simulée : transformation `.mst` (20 480 octets, `BOX`, `CODE`, `EMPREINTE`, `NOM=MSI-MST`, faite avec la DLL de WiX), `msiexec /i … TRANSFORMS=ian.mst /qn` en **SYSTEM** (après `/x PURGER=1`) | installé, appairé | tâche 0 ; service démarré ; 1 poste « MSI-MST » ajouté, battement reçu ; code en clair dans le journal : **0** | ✅ |
| C11 | Désinstallation finale **sans** `PURGER` | tout retiré sauf les données | 0 ; service absent, 0 fichier, 0 règle, **0 appât**, 0 programme ; `ProgramData\IA-N\Agent\jeton.bin` **gardé** (réinstallation sans nouveau code) | ✅ |
| C12 | Signature, SmartScreen | « éditeur inconnu » attendu | `NotSigned` (MSI 0.4.0 et 0.4.1) ; MSI copié par PowerShell Direct, donc **sans** marque « Internet » : la fenêtre SmartScreen / « Éditeur : inconnu » **n'a pas été observée** (aucune session graphique dans la VM). Attendue sur un MSI téléchargé ouvert à la main ; sans effet sur `msiexec /qn` (GPO, Intune, script) | ⚠️ attendu, non observé |

### 8.5 Ce qui reste non prouvé (MSI)

- **Vraie GPO de domaine** (pas de contrôleur de domaine) : simulée par une tâche SYSTEM au démarrage (script de démarrage) et par `TRANSFORMS=` en SYSTEM (installation logicielle). Ni le délai « attendre le réseau », ni la mise à niveau d'un package GPO, ni « Supprimer immédiatement » ne sont essayés.
- **Intune** (pas de locataire), **Windows 10/11**, **Server 2016**, installation **avec interface** (double clic, « Applications installées » > Désinstaller), fenêtre SmartScreen.
- `desinstaller-agent.ps1` modifié (`--nettoyer`) : même code que le MSI, relu et compilé, **pas rejoué** en VM.
- Appâts à la racine d'une **clé USB amovible** retirés par `--nettoyer` : code relu, pas éprouvé (Hyper-V : lecteurs fixes seulement).
- Les réglages Defender restent après désinstallation (choix de conception) : l'accès contrôlé en « Bloquer » peut gêner un logiciel métier non signé qui écrit dans Documents ; à remettre à la main si le client le souhaite (`AGENT-POSTES.md` § 8).
- **Doublure Windows du pare-feu** : le récepteur s'est figé une fois (21 h 43, connexions restées en `CLOSE_WAIT`, aucune réponse) pendant l'essai M5 ; relancé, puis surveillé par une sonde TLS toutes les 10 s (aucun autre blocage jusqu'à la fin). Cause non trouvée ; vu seulement avec la doublure sous Windows (comme au § 6), à surveiller sur le vrai pare-feu (Linux).

### 8.6 Sécurité de l'essai et nettoyage (22 h 17)

- VM `IANPF-MSI1` arrêtée et **supprimée** ; `D:\IANPF-VM` supprimé (disque différentiel + export : **14,23 Go** libérés, D: revenu à **59,23 Go** libres, valeur d'avant) ; commutateur `IANPF-Essai-Prive` supprimé ; **0** VM, commutateur ou adaptateur « IANPF » restant. Fichiers d'essai locaux (Python copié, certificat et clé d'essai, MSI d'essai) effacés.
- Inventaire avant / après (`Get-VM`, `Get-VMSnapshot`, `Get-VMHardDiskDrive`, `Get-VMSwitch`, taille + date des `.vhdx`, `.avhdx`, `.vmcx`, `.vmgs`, `.vmrs`, `.vhd`, `.vsv`, `.bin` des dossiers des VM et de leurs disques, 186 lignes) :

| Contrôle | Avant | Après |
|---|---|---|
| VM et états (IA-N Off, Nx-Meta Saved, Nx-Test Off, Nx-Test-Core Off, Nx-Test-Linux Off, Nx-Test-U24 Off, XProtect-Test **Running**) | 7 | **7, identiques** |
| Points de contrôle (nom, id, parent, date) | 23 | **23, identiques** |
| Disques attachés | 7 | **7, identiques** |
| Commutateurs (IAN-LAN, WSL) | 2 | **2, identiques** |
| Fichiers | 147 | **147** ; seuls écarts : **date** (taille identique) de `Hyper-V\data.vmcx`, `Resource Types\72027ECE…vmcx` (réécrits par Hyper-V à la création / suppression de la VM et du commutateur) et du disque différentiel de XProtect-Test en marche (7 923 040 256 octets, inchangé) |

Règles tenues : aucune VM existante démarrée, arrêtée, modifiée ou restaurée (Nx-Test : point de contrôle seulement **lu** par `Export-VMSnapshot`) ; pare-feu, Defender, services et réseau de l'hôte non touchés (tout s'est fait **dans** la VM jetable) ; aucun GPU ; aucun téléchargement ; rien publié.
