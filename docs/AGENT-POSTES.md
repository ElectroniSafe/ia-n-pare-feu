# Agent IA-N pour postes Windows

Module libre (GPL-3.0-or-later) d'IA-N Pare-feu 0.4.0. C'est l'équivalent libre d'Intercept X + Security Heartbeat pour une petite entreprise.

L'agent **ne remplace pas l'antivirus** : il pilote Microsoft Defender, isole les postes entre eux, pose des fichiers pièges et envoie un battement de cœur au pare-feu. Le pare-feu isole lui-même un poste attaqué, ou un poste dont l'agent a été coupé de force alors qu'il reste branché.

> **Statut : prototype.**
> - Le code Windows **compile**, ici, sans SDK.
> - Le dialogue agent C# ↔ pare-feu **est prouvé** en local.
> - La logique du pare-feu **est prouvée** hors pare-feu (25/25).
> - Le banc Linux (`banc/preuve-postes.sh`) est **écrit mais pas encore lancé**.
> - **Essais sur de vrais Windows (VM Server 2022, 07/12/2026)** : installation, Defender, isolement des voisins, rançongiciel simulé, prise en main, battement et isolement décidés par le pare-feu. 16 bugs corrigés ; détail et limites dans `PREUVES-POSTES-WINDOWS.md`.
> - **Série 2 (07/12/2026)** : isolement d'un poste attaqué en **0,3 à 1,4 s** (au lieu de 13 à 15 s), « Autoriser » jamais proposé pour un programme bloqué par Defender ou fautif d'un incident, outils de prise en main déjà signalés mémorisés ; appairage, battement, agent tué → isolé, outils jamais arrêtés revérifiés (`PREUVES-POSTES-WINDOWS.md` § 3 et § 5).

---

## 1. Choix : agent maison léger plutôt que Wazuh

| | Wazuh (GPL-2.0) | Agent maison (retenu) |
|---|---|---|
| Côté pare-feu | Gestionnaire + indexeur OpenSearch : **≥ 4 à 8 Go de mémoire** à lui seul | 2 petits processus Python (récepteur, surveillant), < 100 Mo |
| Côté poste | Agent généraliste (~35–60 Mo), active-response capable d'**exécuter des commandes envoyées par le serveur** | Service C# < 35 Mo, **n'exécute aucune commande reçue** |
| Ce qu'il faut ici | Il n'a ni pilote Defender, ni épinglage du pare-feu, ni « poste muet → isolé ». Tout serait à écrire en règles et scripts | Fait exactement le besoin, rien de plus |

**Justification (3 lignes).** Wazuh demanderait plus de mémoire au pare-feu que tout le pare-feu n'en utilise (8 Go suffisent aujourd'hui). Il ouvrirait un canal d'exécution de commandes vers chaque PC, la surface d'attaque même qu'on veut éviter. Il faudrait enfin écrire nous-mêmes le pilote Defender, l'isolement des voisins et la logique « poste muet ». L'agent maison est plus petit, se relit en une heure et n'accepte du pare-feu que des listes de réglages.

---

## 2. Architecture

```
 PC Windows (service « IANAgent », Système local)               Pare-feu IA-N
 ┌────────────────────────────────────────────┐   HTTPS   ┌──────────────────────────────────────────────┐
 │ Defender (WMI)   Pare-feu Windows (COM)    │  8444/tcp │ ianpf-postes-recepteur  (utilisateur         │
 │ appâts + FileSystemWatcher + clés USB      │──────────▶│   ianpf-postes, SANS droits root)            │
 │ outils de prise en main (noms, catalogue)  │  certif.  │   TLS, 16 Ko max, débit borné, validation    │
 │ connexions entrantes (apprentissage)       │  épinglé  │   → /var/lib/ianpf/postes/postes.json        │
 │ pfirewall.log (refus expliqués)            │◀──────────│   ← réponse = réglages seulement             │
 │ C:\ProgramData\IA-N\Agent (SYSTEM+Admins)  │           │ ianpf-postes-surveillant (root, bac à sable) │
 └────────────────────────────────────────────┘           │   compromis → C.isoler (force forte)         │
                                                          │   muet + toujours branché → C.isoler         │
       interface /postes (ianpf-ui) ──► ianpf-action ──►  │   libération (bouton existant) → acquitté    │
       (code à 6 chiffres pour tout changement)           └──────────────────────────────────────────────┘
```

Fichiers livrés :

| Fichier | Rôle |
|---|---|
| `postes/agent-windows/src/*.cs` | Agent C# (C# 5, .NET Framework 4.8) : `Programme`, `Agent` (moteur + service), `Defender`, `PareFeu`, `Appats` (+ `Processus`, `Rafale`), `Observation` (+ `Catalogue`), `Reseau` (+ `Reglages`), `Commun`, `Restes` (effacement à la désinstallation) |
| `postes/agent-windows/langues/<code>.txt` | Messages de l'agent, 24 langues de l'UE |
| `postes/agent-windows/construire.cmd` | Compilation sans SDK (`csc.exe` de .NET Framework), paquet et liste `paquet.sha256` |
| `postes/agent-windows/installateur/installer-agent.ps1`, `desinstaller-agent.ps1` | Installation et désinstallation (UTF-8 avec BOM), vérification de chaque fichier contre la liste |
| `postes/agent-windows/sortie/` | Paquet de la version (exécutable construit depuis les sources de la même version) |
| `etc/agent-windows-paquet.sha256`, `outils/paquet-agent-windows.py` | Liste signée du paquet, écrite et vérifiée à la construction |
| `agent/ianpf_postes.py` | Pare-feu : récepteur, surveillant, actions de l'interface, catalogue des outils de prise en main |
| `ui/modules/postes.py`, `ui/gabarits/postes.html`, `ui/langues/postes/<code>.json` | Page « Postes Windows » (24 langues) |
| `banc/preuve-postes.sh` | Preuves sur le banc Linux, avec un faux agent (même protocole) |

---

## 3. Ce que fait l'agent

### 3.1 Pilote Defender (pas de nouvel antivirus)

L'agent lit et règle Defender par WMI (`root\Microsoft\Windows\Defender`), sans PowerShell. Il passe toutes les 10 minutes. Il **n'affaiblit jamais** un réglage existant.

| Réglage | Pendant l'apprentissage | Ensuite |
|---|---|---|
| Protection en temps réel | rallumée si coupée | idem |
| Protection dans le cloud (MAPS) | mise à « avancé » si coupée | idem |
| Accès contrôlé aux dossiers | **Audit** | **Bloquer**. Les exécutables des outils de prise en main vus sur le poste sont ajoutés aux applications autorisées |
| 16 règles ASR anti-rançon | **Audit** | **Bloquer** |
| ASR `d1e49aac-…` (PSExec/WMI) et `01443614-…` (exécutables peu répandus) | Audit | **Audit permanent**. Les bloquer casserait les outils RMM (Kaseya, Datto, N-able, ManageEngine passent par WMI/PSExec) |
| Protection contre la falsification | **Lecture seule** | Windows ne permet pas de l'activer par script. Si elle est désactivée, c'est signalé dans le pare-feu et dans le journal du poste |

Les GUID sont les GUID officiels de Microsoft, listés dans `Defender.cs`.

L'agent ne touche à rien dans deux cas :
- **un autre antivirus est actif** (Defender passif) ;
- **Defender est piloté par GPO ou Intune** (clés `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`).

Dans ces deux cas, il remonte seulement l'état.

Sous **Windows Server 2016**, l'accès contrôlé aux dossiers et les règles ASR n'existent pas sans Defender for Endpoint. L'agent l'affiche comme « indisponible ».

Les événements Defender « aurait bloqué » (1121 à 1124) sont lus pendant l'apprentissage et **affichés** dans le pare-feu (nom de l'exécutable et règle), pour information. **Le pare-feu ne pousse plus aucune exclusion Defender**, ni aux agents 0.4.3 ni aux anciens agents (versions 0.4.0 à 0.4.2) (`asr_autorises` toujours vide) : une exclusion ASR de Windows vaut pour toutes les règles, elle se décide dans la politique Defender du client (GPO, Intune ou console locale), pas depuis le pare-feu.

La seule application que l'agent ajoute aux applications autorisées de l'accès contrôlé aux dossiers est **lui-même**, installé dans `Program Files\IA-N\Agent` (ni lien ni jonction), comme en 0.4.1 : il doit pouvoir reposer ses appâts dans Documents. Aucune signature n'est exigée pour cela. Aucune autre exclusion Defender n'est posée.

Un programme **bloqué** (1121, 1123) ou **détecté** par Defender (1116, 1117), ou désigné **fautif d'un incident**, devient « suspect » sur le poste (empreinte de son chemin, gardée **sur le poste** seulement, 50 au plus) : il n'est plus jamais remonté comme audit.

### 3.2 Isolement des postes voisins (Pare-feu Windows)

L'agent pose des règles **entrantes de blocage** dans le groupe « IA-N Agent » (noms `IANagent-…`). Elles visent :
- SMB (TCP 445, 139) ;
- NetBIOS (UDP 137, 138) ;
- RDP natif (TCP et UDP 3389) ;
- WinRM (TCP 5985, 5986) ;
- RPC (TCP 135 et le mot-clé Windows `RPC` = ports dynamiques réellement ouverts par le service RPC).

**Portée** : toute adresse **sauf** le pare-feu IA-N, les postes administrateurs, les serveurs et les exceptions. Le complément est calculé, car dans le Pare-feu Windows une règle de blocage l'emporte toujours sur une règle d'autorisation.

- L'agent **ne crée aucune règle d'autorisation**. Il ne rouvre jamais un service fermé : un RDP désactivé reste désactivé.
- **Aucune règle sortante** n'est posée. TeamViewer, AnyDesk, RustDesk et les autres outils joignent Internet en sortie : ils ne sont jamais concernés.
- VNC (5900) n'est pas visé. RDP et VNC internes restent permis depuis les postes administrateurs.
- Les règles sont posées **à la fin de l'apprentissage**, puis reposées toutes les 10 minutes si elles ont disparu ou si la liste a changé. Avant cela, rien n'est bloqué.
- Le journal des refus de Windows (`pfirewall.log`) est activé. Chaque refus venant du réseau local remonte au pare-feu (adresse, service, nombre) avec un bouton **« Autoriser »**.

**Cohérence avec `outils/isolement-postes.ps1`.** Ce script autonome n'est pas modifié ; il pose le groupe « IA-N isolement ».

| Point | Agent (« IA-N Agent ») | Script (« IA-N isolement ») |
|---|---|---|
| Services | SMB, NetBIOS, RDP (TCP + UDP), WinRM, RPC | identiques |
| RPC dynamique | mot-clé `RPC` (ports du service RPC seulement) | plage `49152-65535` |
| Règles d'autorisation | aucune | oui, pour la liste `-Autorises` |
| Journal des refus | activé | activé (et remis à l'état d'avant par `-Mode Retirer`) |
| Portée | tous les profils | profils choisis (Domaine, Privé par défaut) |

Les deux peuvent coexister : un blocage de l'un ou de l'autre l'emporte. La liste effective est donc l'**intersection** des deux listes autorisées.

L'agent détecte le groupe « IA-N isolement » et le signale au pare-feu (« doublon »). **Conseil** : sur un poste équipé de l'agent, retirer le script (`isolement-postes.ps1 -Mode Retirer`) et gérer la liste dans le pare-feu.

### 3.3 Fichiers appâts locaux

L'agent pose 3 fichiers cachés (pas en lecture seule) dans :
- **Documents** et **Bureau** de chaque profil, y compris les dossiers OneDrive ;
- la **racine de chaque lecteur amovible** : une clé branchée est vue en 5 secondes au plus.

Le préfixe commence par `!` (trié en tête par NTFS) et se termine par 8 caractères tirés au hasard par poste : un rançongiciel ne peut pas l'exclure d'avance.

La surveillance passe par `FileSystemWatcher`, sans balayage. Un appât **modifié, renommé ou supprimé** déclenche un incident (une rafale de 30 s compte pour un seul incident). L'agent ignore deux cas : un dossier ou un profil supprimé, et une clé retirée.

**Arrêt du processus fautif**, s'il est identifiable, **sans aucun réglage de Windows** (comportement de la 0.4.1, ne dépend pas de l'audit Windows) :
1. le gestionnaire de redémarrage Windows (`RmGetList`) dit qui tient l'appât, puis qui tient les fichiers écrits ou renommés dans les dernières secondes sous les dossiers surveillés (32 chemins au plus, 10 s, en mémoire seulement) ;
2. sinon, l'agent mesure les octets écrits par chaque processus (`GetProcessIoCounters`) sur 5 fenêtres d'une seconde et prend le plus gros écrivain au-delà de 8 Ko/s, en écartant les exécutables **signés** (OneDrive, sauvegarde, Office) : mieux vaut « non identifié » (le pare-feu isole quand même) qu'un innocent arrêté.

**Complément facultatif, éteint par défaut** : si l'administrateur a lui-même activé l'audit du système de fichiers et posé une liste d'audit sur les appâts, `"arret_audit": true` dans `C:\ProgramData\IA-N\Agent\config.json` fait d'abord lire la preuve d'écriture de l'événement Sécurité 4663 (1 024 événements au plus, trois lectures sur une seconde). Elle ne remplace jamais la mesure : sans preuve, la mesure est faite. L'agent ne modifie jamais la stratégie d'audit.

**Jamais arrêtés** : les processus critiques (`IsProcessCritical`), ceux de `C:\Windows`, Defender et les autres produits de sécurité, l'agent lui-même, et **tous les exécutables du catalogue des outils de prise en main**.

### 3.3 bis Renommages en série (alerte seule par défaut)

L'agent signale aussi l'ajout d'un **même suffixe** à des documents de **types différents** sous les dossiers surveillés (par défaut 8 fichiers en 5 secondes ; réglable depuis le pare-feu de 4 à 64 fichiers et de 2 à 60 s, bornes revérifiées par l'agent). Les suffixes usuels (`.bak`, `.tmp`, `.old`, `.zip`, `.part`…) et les fichiers temporaires d'Office (`~$`) sont ignorés ; seuls des noms relatifs, en mémoire, sont gardés quelques secondes.

- Incident de type `renommages_masse`, lieu `documents`, `bureau` ou `amovible`, **sans nom de fichier ni de processus**, 30 s d'anti-rebond.
- **Aucune fenêtre** à l'utilisateur, aucun message « rançongiciel », aucune action locale : une ligne au journal Application (événement 105) et une alerte dans le pare-feu.
- **Par défaut, jamais d'isolement.** Un export daté (`rapport.csv` → `rapport.csv.20261222`, plusieurs types) ou une rotation (`.1`) peut produire cette alerte : c'est le prix d'une détection sans lecture des fichiers. Le bouton **« Incident vu »** de la page « Postes Windows » l'acquitte.
- **Isolement facultatif** (case « Renommages en série : isoler aussi le poste… », décochée par défaut) : décidé **par le pare-feu seul** (`agent/ianpf_postes.py`, `decider`), jamais par le poste, si au moins N signaux (2 à 10, défaut 2) convergent en M minutes (1 à 120, défaut 10), **dont au moins une rafale et au moins un appât touché**. Des rafales seules, même répétées, n'isolent jamais. L'isolement est alors **limité à 4 h** (force « faible » de `C.isoler`, plafonds communs), levé plus tôt par « Libérer ». Un incident reçu avant que la case soit cochée n'isole jamais.

Le poste passe **« compromis »** et le pare-feu est prévenu **avant** l'identification et l'arrêt du fautif : l'incident part tout de suite avec `arret = "en_cours"`, puis un 2e battement complète **le même incident** (même `id` : programme, résultat de l'arrêt). Le journal Application reçoit l'événement 100, puis l'utilisateur voit un message à l'écran (`WTSSendMessage`). Mesuré en VM : isolé **0,3 à 1,4 s** après le 1er appât chiffré (avant : 13 à 15 s, l'alerte attendait l'arrêt du fautif).

### 3.4 Battement de cœur vers le pare-feu

- L'agent envoie `POST /v1/battement` toutes les 60 s, et immédiatement après un incident (puis une 2e fois quand le fautif est identifié).
- Le surveillant du pare-feu se **réveille dès qu'un message est rangé** (`postes.json` réécrit tout de suite par le récepteur pour un poste compromis ; contrôle `stat()` toutes les 0,2 s, 5 s au plus), au lieu d'une boucle de 5 s. Aucun canal nouveau du récepteur (sans droits) vers le surveillant (root).
- `POST /v1/arret` annonce un **arrêt propre** : `extinction` (OnShutdown) ou `veille` (mise en veille). Il évite les faux isolements.
- L'arrêt du **service** (`sc stop`, ce que ferait un attaquant) est annoncé `service` : il n'est **pas** considéré comme propre.

Côté pare-feu, le surveillant décide :

| Situation | Décision |
|---|---|
| Poste « compromis », appât touché, incident non acquitté (reçu après que « Isoler un poste attaqué » a été coché) | `C.isoler(ip, …, force="forte")` : jusqu'à « Libérer » |
| Renommages en série seuls | **alerte seule** ; bouton « Incident vu » |
| Renommages en série + appât touché dans la fenêtre, case « isoler aussi » cochée | `C.isoler(ip, …, force="faible")` : **4 h au plus**, ou « Libérer » |
| Poste muet au-delà du délai (défaut 5 min), **vu sain auparavant**, sans arrêt propre annoncé **et toujours branché** (réponse ARP fraîche, deux contrôles de suite) | `C.isoler(…, force="forte")` |
| Poste muet mais absent du réseau (portable parti, PC éteint) | rien, une ligne « absent » au journal |
| Portable en VPN (10.98.0.0/24) | jamais isolé pour silence (présence non vérifiable) |
| ≥ 3 postes muets d'un coup (et ≥ 30 % des postes) | **disjoncteur** : panne réseau ou pare-feu supposée, alerte, aucun isolement |
| Pare-feu qui redémarre | délai de grâce : le délai repart du démarrage du surveillant |
| Libération par le bouton existant (`liberer`) ou échéance d'un isolement limité | les incidents en cours sont **acquittés** ; le pare-feu renvoie `acquitte` et l'agent repasse sain. Après une libération pour silence, le poste doit redevenir sain avant d'être de nouveau surveillé |

**Règle SMB locale.** Pendant un isolement décidé par le pare-feu pour un incident que le poste connaît, l'agent bloque aussi en sortie SMB (TCP 139/445) sur le poste. Il la retire dès que le pare-feu ne confirme plus l'isolement, **et au plus tard 1 h après la dernière réponse valide du pare-feu** : un poste qui ne joint plus son pare-feu ne reste pas coupé indéfiniment.

Les garde-fous existants de `ianpf_commun.isoler` s'appliquent aussi :
- Pare-feu, passerelle, DNS et liste blanche jamais isolés ;
- contrôle de l'adresse matérielle ;
- plafond « fort » de 10 isolements par 10 min ;
- réglage « me prévenir seulement ».

### 3.5 Prise en main à distance : exigence absolue

La liste blanche par défaut est modifiable dans le pare-feu : TeamViewer, AnyDesk, RustDesk, Splashtop, ConnectWise ScreenConnect, LogMeIn, Chrome Remote Desktop, Assistance rapide / Remote Help, NinjaOne, Datto RMM, Kaseya, Atera, N-able, ManageEngine, RealVNC, TightVNC, UltraVNC, Supremo, DWService.

Le catalogue (noms d'exécutables) se trouve dans `ianpf_postes.py` (`OUTILS`) et `Observation.cs` (`Catalogue`). Il est **à revérifier sur VM**.

**Sur le poste, rien ne les bloque :**
- aucune règle sortante ;
- leurs ports d'écoute locaux (5938, 7070, 21118, 5900…) ne sont pas visés ;
- jamais arrêtés lors d'un incident ;
- leurs exécutables sont ajoutés aux applications autorisées de l'accès contrôlé aux dossiers ;
- les deux règles ASR qui gênent les RMM restent en audit.

**Alerte sans couper :**
- quand un de ces logiciels apparaît pour la 1re fois sur un poste (après l'apprentissage) ;
- quand il démarre hors des heures et jours habituels (réglage + heures apprises pendant l'apprentissage) ;
- quand il n'est pas coché dans la liste blanche (« hors liste », alerte seulement).

Un même processus n'alerte qu'**une fois**, même si l'agent redémarre : les processus déjà vus sont mémorisés par (pid, heure de création) dans l'état de l'agent (`pem_vus`, 64 au plus, seulement ceux encore en cours). Un outil relancé (nouveau processus) alerte de nouveau.

**Sur le pare-feu** : voir le § 7, « Cohérence avec le pare-feu ». Trois points de friction possibles ont été trouvés dans le code existant. Les corrections sont décrites là-bas mais **pas appliquées**, car ces fichiers n'appartiennent pas à ce module.

> ⚠️ **Décision à prendre par le client.** Un poste **isolé** par le pare-feu perd tout le réseau, prise en main comprise. C'est la nature de l'isolement : un attaquant utilise souvent AnyDesk ou ScreenConnect. Pour dépanner : bouton « Libérer », ou réglage « Isoler un poste attaqué » décoché (alerte seulement). Rien d'autre ne coupe la prise en main.

### 3.6 Mode apprentissage (7 jours, réglable de 0 à 60)

Pendant l'apprentissage, **rien n'est bloqué**. L'agent observe :
- **les connexions entrantes établies** vers SMB, RDP, RPC, WinRM et VNC depuis le réseau local (relevé toutes les 20 s). Ce sont les connexions qui *auraient été refusées* ;
- **les outils de prise en main vus** et leurs heures ;
- **les audits Defender** (ASR et accès contrôlé aux dossiers).

Le pare-feu en fait des **propositions avec un bouton « Autoriser »** pour les exceptions d'adresse de ce poste. Les audits Defender sont affichés pour information, sans bouton (voir § 3.1). Dans le pare-feu, on peut aussi **terminer** l'apprentissage ou le **prolonger de 7 jours**.

---

## 4. Protocole et « Ce qui est envoyé » (RGPD)

Tout reste **sur le réseau local**, chiffré, et vers le pare-feu seulement. Rien ne sort de l'entreprise.

### Appairage

1. L'administrateur crée un code dans le pare-feu, page « Postes Windows » :
   - « un poste », ou « déploiement » : N postes pendant H heures, au plus 500 postes et 72 h ;
   - format `XXXX-XXXX-XXXX-XXXX`, dont 12 caractères secrets (≈ 59 bits) ;
   - le pare-feu ne garde que `SHA-256("ianpf-postes-v1|" + code)` ;
   - après 10 essais faux, le code est grillé.
2. `POST /v1/defi {code_id, nonce}` : le pare-feu répond `HMAC-SHA256(clé du code, "defi|" + nonce + "|" + empreinte de SON certificat)`.
3. L'agent vérifie la preuve avec son code **avant de l'envoyer**. Un faux intermédiaire, qui ne connaît pas le code, ne peut ni répondre ni le recevoir. Si l'empreinte est fournie (`-Empreinte`, `EMPREINTE=`), elle est exigée dès le défi.
4. `POST /v1/appairer {code, nom?, agent}` → `{poste, jeton}`.
   - L'empreinte vue est **épinglée** : toute connexion suivante avec un autre certificat est refusée.
   - Le jeton (32 octets aléatoires) est chiffré par DPAPI, portée machine, dans `C:\ProgramData\IA-N\Agent`, dossier réservé à SYSTEM et aux Administrateurs. Le pare-feu n'en garde que l'empreinte SHA-256.

### Champs envoyés à chaque battement (liste exacte)

| Champ | Contenu |
|---|---|
| `v` | 1 (version du protocole) |
| `poste` | identifiant tiré au hasard à l'appairage (`p` + 10 hex). **Pas le nom de la machine** : le nom affiché est celui que choisit l'administrateur |
| `seq` | compteur de messages (anti-rejeu) |
| `etat` | `sain` ou `compromis` |
| `agent`, `systeme` | version de l'agent, version de Windows (ex. `10.0.22631`) |
| `defender` | `temps_reel`, `cloud`, `cfa`, `asr {bloque, audit, arret}` (nombres), `falsification`, `mode`, `signatures_jours`, `strategie` |
| `pare_feu` | `regles` (apprentissage, appliquees, erreur, serveur), `profils_actifs`, `doublon_script` |
| `appats` | `poses`, `surveilles` (nombres) |
| `incidents` | `id`, `type` (`appat_modifie`, `appat_renomme`, `appat_supprime`, `renommages_masse`), `lieu` (documents, bureau, amovible), **`processus` = nom de l'exécutable fautif** (vide pour `renommages_masse`), `arret` (`en_cours` au 1er envoi, puis `fait`, `echec`, `systeme`, `inconnu`, `non_tente`), `heure` |
| `prises_en_main` | `outil` (identifiant du catalogue fixe), `evt` (premiere_fois, hors_heures, hors_liste), `heure` |
| `apprentissage` | `entrants` [adresse **locale** du PC qui se connecte, service, nombre], `asr_audit` [règle, **nom de l'exécutable**], `outils_vus` [catalogue] |
| `blocages` | adresse locale, service, nombre |

**Jamais envoyés :**
- liste de fichiers, liste de processus, chemins ;
- nom d'utilisateur, nom de la machine ;
- historique, contenu.

Les seules exceptions sont le **nom du processus fautif** (incident d'appât, ou audit Defender, pour information) et l'**adresse locale** d'un PC qui se connecte (pour proposer de l'autoriser). L'**empreinte de chemin** qu'envoyaient les agents des versions 0.4.0 à 0.4.2 dans `asr_audit` n'est plus envoyée par l'agent 0.4.3 et n'est plus gardée par le pare-feu : elle ne servait qu'aux exclusions Defender, retirées.

Le pare-feu garde :
- les 20 derniers incidents par poste, **90 jours au plus** (purge horaire, y compris pour un poste qui ne bat plus ; un incident purgé n'est jamais repris d'un battement ultérieur). Le poste applique la même durée à ses propres incidents ;
- 100 propositions et 50 blocages au plus ;
- les **50 derniers messages reçus**, sans jeton ni code, visibles sur la page « Postes Windows » > « Ce qui est envoyé par les postes ».

Le récepteur ne tient **aucun journal d'accès**. Les événements vont au journal du pare-feu, purgé à 30 jours (`purger_evenements`).

### Réponse du pare-feu (réglages seulement, revalidés par l'agent)

`apprentissage_fin`, `outils_autorises` (catalogue), `admins`, `serveurs`, `exceptions` (IPv4 **privées** seulement), `box`, `heures`, `jours`, `asr_autorises` (**toujours vide**, gardé pour les anciens agents), `rafale` (`seuil` 4 à 64, `fenetre_s` 2 à 60), `incident_isole` (incident pour lequel le pare-feu a isolé le poste, sinon 0), `acquitte`, `intervalle` (30 à 600 s).

**Aucune commande, aucun code, aucun chemin.** Un champ inattendu est ignoré.

### Points RGPD à reporter dans les documents de conformité

- **Nouveau traitement** à ajouter au **registre** (art. 30) et à l'**AIPD** : « sécurité des postes ».
  - **Finalité** : protection contre les rançongiciels.
  - **Base légale** : intérêt légitime (sécurité, art. 32).
  - **Données** : celles du tableau ci-dessus.
  - **Durées** : journal du pare-feu 30 jours ; incidents 90 jours au plus (pare-feu et poste) ; isolement venu d'un appât touché jusqu'à « Libérer », isolement venu des renommages en série 4 h au plus ; règle SMB locale 1 h au plus sans réponse du pare-feu ; état des postes tant que le poste est appairé (effacé par « Retirer ce poste »).
  - **Destinataire** : l'administrateur du pare-feu seulement.
- **Pas de sous-traitant** : rien ne quitte le pare-feu.
- **Protection cloud de Defender (MAPS)** : elle envoie des métadonnées à Microsoft. Elle est active par défaut dans Windows ; l'agent la rallume si elle a été coupée. C'est un transfert vers Microsoft (Data Boundary UE disponible) à mentionner dans l'information des salariés. Si le client le refuse, il peut piloter Defender par GPO : l'agent passe alors en lecture seule.
- **Information des salariés** : charte informatique ou note. Sont concernés la surveillance des fichiers pièges, la détection des outils de prise en main et les heures d'usage.

---

## 5. Sécurité du pare-feu (récepteur)

- **Écoute** sur `BOX_IP:8444` seulement. Les adresses hors réseau privé et VPN sont refusées (403). Le port reste fermé côté Internet (chaîne `box`).
- **Utilisateur `ianpf-postes`**, sans aucune capacité :
  - le certificat et la clé TLS sont **les siens** (`/etc/ianpf/tls-postes/`, root 0700, distincts de ceux de l'interface
    et du portail VPN depuis le 07/12/2026, `bin/ianpf-certificats`), fournis par `LoadCredential` ; les dossiers `tls/`
    et `tls-vpn/` lui restent illisibles. **L'empreinte affichée à l'appairage (page Postes Windows, `-Empreinte`,
    `EMPREINTE=`) est celle de CE certificat** ; l'empreinte affichée à l'écran de la box reste celle de l'interface.
    Box mise à jour avec des postes déjà appairés : la paire des postes est d'abord une copie de l'ancienne clé unique
    (aucun poste ne perd sa liaison) ; pour la séparer, `ianpf-certificats --separer-postes` puis ré-appairer ;
  - il ne lit ni `admin.json`, ni `ia.json`, ni `portail.json`, ni le VPN ;
  - il ne peut **ni isoler, ni écrire le journal du pare-feu** : il dépose des événements que le surveillant (root) **revalide** par liste fermée de clés.
- **TLS 1.2+**, sans compression ni renégociation.
- **Limites** :
  - 32 connexions simultanées ;
  - poignée de main et lecture limitées à 5 s ;
  - message de **16 Ko** au plus (413) ;
  - JSON objet seulement ;
  - **30 requêtes par minute et par adresse** (429), 10 appairages par heure et par adresse ;
  - 2 000 postes au plus.
- Seuls `POST` et les 4 chemins `/v1/…` sont servis (404 sinon, 405 pour `GET`). En cas d'erreur, aucun détail interne n'est renvoyé.
- **Rien n'est exécuté** à partir d'un message reçu : le récepteur écrit un état, le surveillant le relit comme une donnée **non fiable**.
- **Interface** : toute modification (code, réglages, retrait, autorisation, libération) est une action **sensible**. Elle exige le code à 6 chiffres, vérifié par `ianpf-action` (root).

---

## 6. Lignes à ajouter (décrites, **non appliquées**)

### 6.1 `install.sh`

Après la création de `ianpf-ui`, avant « == 5/7 Services » :

```bash
# Agent IA-N pour postes Windows : récepteur sans droits root (port 8444), surveillant root
id ianpf-postes >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-postes
install -d -m 750 -o root -g ianpf-postes /etc/ianpf/postes
install -d -m 750 -o ianpf-postes -g ianpf-postes /var/lib/ianpf/postes
chmod o+x /var/lib/ianpf   # traversée seulement : le récepteur lit /var/lib/ianpf/postes-surveillant.json (0644)
grep -q '^POSTES_PORT=' /etc/ianpf/ianpf.conf || echo 'POSTES_PORT="8444"' >> /etc/ianpf/ianpf.conf
```

Dans « == 5/7 Services », après `ianpf-portail.service` :

```bash
cat > $UNITS/ianpf-postes-recepteur.service <<EOF
[Unit]
Description=IA-N Pare-feu - postes Windows : recepteur des battements (HTTPS 8444, sans droits root)
After=network-online.target ianpf-pare-feu.service
$DEP
[Service]
$NSOPT
User=ianpf-postes
Group=ianpf-postes
EnvironmentFile=-/etc/ianpf/ianpf.conf
LoadCredential=cert:/etc/ianpf/tls/cert.pem
LoadCredential=cle:/etc/ianpf/tls/cle.pem
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_postes.py recepteur
Restart=always
RestartSec=3
MemoryMax=96M
CPUQuota=20%
TasksMax=48
UMask=0027
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/var/lib/ianpf/postes
ReadOnlyPaths=/etc/ianpf/postes
InaccessiblePaths=-/etc/ianpf/admin.json -/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/vpn -/var/lib/ianpf/portail -/var/lib/ianpf/smb-sauvegardes -/srv/ianpf-sauvegardes
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-postes-surveillant.service <<EOF
[Unit]
Description=IA-N Pare-feu - postes Windows : surveillant (isole un poste attaque ou muet)
After=ianpf-pare-feu.service ianpf-postes-recepteur.service
[Service]
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_postes.py surveillant
Restart=always
RestartSec=3
MemoryMax=96M
TasksMax=32
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
[Install]
WantedBy=multi-user.target
EOF
```

Notes sur ces unités :
- Le **surveillant** reprend le durcissement de `ianpf-agent`, qui fait les mêmes appels : `nft`, `ip netns exec` sur le banc, `ping`, `sendmail`.
- Il n'a **pas** de `NetworkNamespacePath` : `ianpf_commun.dans_netns()` s'en charge.
- Il n'a pas non plus de `NoNewPrivileges` : `sendmail` (postdrop) en a besoin, comme pour `ianpf-agent`.

Ajouter les deux services à la liste de démarrage :

```bash
LISTE="$LISTE ianpf-postes-recepteur ianpf-postes-surveillant"
```

Dans `bin/ianpf-desinstaller`, ajouter :
- l'arrêt et la suppression des deux unités ;
- `userdel ianpf-postes` ;
- `rm -rf /etc/ianpf/postes /var/lib/ianpf/postes /var/lib/ianpf/postes-surveillant.json`.

Facultatif, dans l'unité `ianpf-ui`, ajouter à `InaccessiblePaths` : `-/etc/ianpf/postes -/var/lib/ianpf/postes`. L'interface passe par `ianpf-action`.

### 6.2 `agent/ianpf_action.py`

```python
# ------------------------------------------------------------------ postes Windows (agent IA-N)
def a_postes(p):
    """Opérations revalidées dans ianpf_postes.action (liste fermée : etat, code, code_revoquer, reglages, poste)."""
    import ianpf_postes as P
    try:
        return P.action({k: v for k, v in p.items() if k != "session"})
    except P.Refus as e:
        raise Refus(e.code)
```

Dans `ACTIONS`, section réseau :

```python
"postes": a_postes,
```

Dans `SENSIBLES` (seule la lecture de l'état se fait sans code à 6 chiffres) :

```python
"postes": lambda p: p.get("op") != "etat",
```

Facultatif, dans `reparer_droits()` :

```python
_ajuster(os.path.join(ETC, "postes"), 0, grp.getgrnam("ianpf-postes").gr_gid, exact=0o750, dossier=True)
```

Cette ligne est à protéger par un `try/except KeyError` si l'utilisateur est absent.

### 6.3 `bin/ianpf-pare-feu` (port 8444 sur le pare-feu)

Près des autres appels `liste` :

```bash
POSTES_PORT=$(liste POSTES_PORT '^[0-9]{4,5}$'); POSTES_PORT=${POSTES_PORT%%,*}; POSTES_PORT=${POSTES_PORT:-8444}
```

Dans `table inet ianpf { … }`, avec les autres ensembles :

```
  # débit des battements des postes Windows : nouvelles connexions par adresse
  set postes_debit { type ipv4_addr; size 4096; flags dynamic,timeout; timeout 1m; }
```

Dans `chain box`, **juste après** `tcp dport { 22, 8443 } accept comment "administration depuis l'intérieur"`. La règle se trouve donc *après* `meta mark & 0xf0 == 0x10 counter drop`, ce qui laisse le port **fermé côté Internet** :

```
    tcp dport $POSTES_PORT ct state new add @postes_debit { ip saddr limit rate over 60/minute burst 30 packets } counter drop comment "postes Windows : débit borné"
    tcp dport $POSTES_PORT accept comment "battements des postes Windows (agent IA-N)"
```

**Recommandé** : un poste isolé continue de signaler son état (le pare-feu ne le libère **jamais** seul). Dans `chain entree` (bridge), à côté des lignes `tcp dport 8443` de la quarantaine :

```
    ether saddr @quarantaine_mac ip daddr $BOX_IP tcp dport $POSTES_PORT accept
    ip saddr @quarantaine ip daddr $BOX_IP tcp dport $POSTES_PORT accept
```

Dans `chain box`, à côté de `ip saddr @quarantaine_vpn tcp dport 8443 accept` :

```
    ip saddr @quarantaine_vpn tcp dport $POSTES_PORT accept
```

Si on n'ajoute pas ces 3 lignes, un poste isolé ne peut plus joindre le pare-feu. Ce n'est pas grave : le bouton « Libérer » rétablit tout.

---

## 7. Cohérence avec le pare-feu : rien ne doit bloquer la prise en main

Les règles et agents existants ont été relus côté pare-feu. Résultat de la relecture :

| Mécanisme | Risque pour TeamViewer, AnyDesk… | Verdict |
|---|---|---|
| Zones nftables (PC → Internet) | aucun : les PC sortent librement | ✅ |
| `PROTOCOLES_PERMIS` (TCP, UDP, ICMP, IGMP) | ces outils utilisent TCP et UDP | ✅ |
| DoT 853 / DoH par adresse (`doh4`, `doh6`) | vise des résolveurs DNS publics, pas les relais de ces outils | ✅ |
| Suricata (NFQUEUE, `bypass` si arrêté ; plus de `fail-open` depuis le 08/12) | règles ET Open en **alerte** seulement, aucune `drop` configurée | ✅ |
| Listes Feodo et DROP (réseaux détournés) | serveurs de commande, pas ces éditeurs | ✅ |
| **`ianpf_agent.py`** : alerte de gravité 1, source externe, flux dans les deux sens → `bannir(src)` 1 h | Les règles ET POLICY / ET INFO qui nomment TeamViewer, AnyDesk ou ScreenConnect sont souvent de classe `policy-violation` (gravité 1). Une alerte dont la **source** est un relais de l'éditeur **bannirait ce relais** | ⚠️ à corriger |
| **`ianpf_agent.py`** : signature « trojan / malware / C2 » → isolement du PC | Certaines signatures ET MALWARE nomment l'abus d'un outil RMM : le PC serait isolé 4 h | ⚠️ à corriger (alerte seulement) |
| **CrowdSec**, `crowdsecurity/suricata` (alertes majeures) | il bannit la **source** d'une alerte de gravité 1 sans regarder le sens. Les adresses privées sont exclues par défaut, les relais externes non | ⚠️ à corriger |
| **Filtrage DNS** (HaGeZi TIF mini) | une liste empoisonnée ou trop large pourrait contenir un domaine d'éditeur | ⚠️ protéger |
| Quarantaine (isolement) | coupe tout, prise en main comprise | décision client (§ 3.5) |

Corrections proposées, **non appliquées** car ces fichiers n'appartiennent pas à ce module.

**`agent/ianpf_agent.py`** : ne jamais bannir ni isoler sur une signature qui nomme un outil de prise en main ; laisser une alerte seulement.

```python
PRISE_EN_MAIN = re.compile(r"(teamviewer|anydesk|rustdesk|splashtop|screenconnect|connectwise|logmein|chrome remote|"
                           r"remote desktop|quick ?assist|ninja|datto|kaseya|atera|n-able|manageengine|vnc|supremo|dwservice)", re.I)
# dans traiter_eve(), branche « elif re.search(r"(command and control|trojan|…" : ajouter en tête
#     if PRISE_EN_MAIN.search(sig): evenement("important", "alerte", src, "msg.alerte", sig=sig, ds=...) ; return
# dans la branche finale :
#     if a.get("severity", 3) == 1 and not interne(src) and flux_double_sens(ev) and not PRISE_EN_MAIN.search(sig):
```

**`bin/ianpf-listes`** : compléter `PROTEGES`. Ces domaines ne pourront jamais être coupés par une liste publique :

```
|teamviewer\.com|anydesk\.com|rustdesk\.com|splashtop\.com|screenconnect\.com|connectwise\.com|logmein\.com|logme\.in|remotedesktop\.google\.com|ninjarmm\.com|ninjaone\.com|centrastage\.net|datto\.com|kaseya\.com|kaseya\.net|atera\.com|n-able\.com|systemmonitor\.eu\.com|manageengine\.com|realvnc\.com|supremocontrol\.com|nanosystems\.it|dwservice\.net
```

La liste exacte est générée depuis `OUTILS` dans `ianpf_postes.py`.

**CrowdSec** : ajouter le fichier `/etc/crowdsec/parsers/s02-enrich/ianpf-prise-en-main.yaml`, posé par `install.sh` :

```yaml
name: ianpf/prise-en-main
description: "IA-N : jamais de bannissement sur une alerte Suricata qui nomme un logiciel de prise en main à distance"
whitelist:
  reason: "logiciel de prise en main à distance (exigence client)"
  expression:
    - "evt.Unmarshaled.suricata.alert.signature matches '(?i)(teamviewer|anydesk|rustdesk|splashtop|screenconnect|connectwise|logmein|chrome remote|ninja|datto|kaseya|atera|n-able|manageengine|vnc|supremo|dwservice)'"
```

Le **nom exact du champ** produit par le parseur `crowdsecurity/suricata-logs` est **à vérifier sur le banc**, avec `cscli explain`.

---

## 8. Installation et déploiement

### Construire

- **Paquet** : `postes\agent-windows\construire.cmd`. Il ne demande **aucun SDK** : `csc.exe` est livré avec .NET Framework 4.8, présent sur Windows 10/11 et Server 2016+. Il produit dans `sortie\` le paquet complet :
  `IA-N-Agent.exe`, `installer-agent.ps1`, `desinstaller-agent.ps1`, `langues\*.txt` (24 langues), `LICENCE.txt`, `COPYING.txt`,
  et la **liste du paquet** `paquet.sha256` : le SHA-256 de **chaque** fichier, une ligne par fichier, triée, ASCII, fins de ligne LF.
- La même liste est écrite dans `etc/agent-windows-paquet.sha256`. Elle part dans l'archive de la version du pare-feu, **couverte par la signature Ed25519 des versions** (`etc/cle-versions.pem`). La construction d'une version (`outils/construire-version.sh`) refuse une liste qui ne correspond pas exactement au paquet (`outils/paquet-agent-windows.py verifier`, `banc/essai-agent-windows-integrite.py`).
- L'exécutable de `sortie\` est toujours celui des sources de la même version (GPL) : `construire.cmd` est relancé après toute modification des sources, puis la liste est recalculée.
- **Plus de MSI** dans cette version : l'ancien paquet MSI passait le code d'appairage en ligne de commande (visible dans les processus et les scripts de démarrage). Il est retiré du paquet et des sources.

### Installer un poste (sans certificat payant)

La page « Postes Windows » du pare-feu affiche, à la création d'un code, **une seule commande** à coller dans PowerShell **ouvert en administrateur**, depuis le dossier du paquet (les fichiers de la version, rien d'ajouté). La commande :
1. copie `installer-agent.ps1` dans `Program Files` (écriture réservée aux administrateurs), sous un nom tiré au hasard ;
2. vérifie le **SHA-256 de cette copie** contre la valeur tirée de la liste signée du pare-feu ; refus sinon ;
3. la lance avec `powershell.exe -NoProfile -ExecutionPolicy Bypass -File …` : la dérogation ne vaut que pour **ce seul processus**. La stratégie d'exécution de la machine n'est **jamais** modifiée ;
4. passe `-Sha256Liste` (SHA-256 de la liste), l'adresse, le port et l'empreinte TLS du pare-feu. **Le code d'appairage n'est jamais sur la ligne de commande** : le script le demande masqué (ou accepte un `SecureString` venu d'un coffre).

Le script :
- lit `paquet.sha256` une seule fois, vérifie son SHA-256 contre `-Sha256Liste`, puis vérifie son propre SHA-256 contre la ligne `installer-agent.ps1` ;
- **refuse tout fichier en trop** dans le dossier du paquet (ou tout autre dossier que `langues`, tout lien) ;
- copie chaque fichier dans un dossier de préparation sous `Program Files\IA-N` et **vérifie le SHA-256 de chaque copie** : un fichier modifié est refusé, rien n'est installé ;
- installe dans `Program Files\IA-N\Agent` (exe, désinstalleur, langues, licences, `paquet.sha256`), crée le service `IANAgent` (Système local, démarrage automatique, relance après échec), appaire le poste s'il ne l'est pas encore, et démarre le service. Une erreur remet l'installation précédente en place.

**Authenticode est facultatif.** Si l'exécutable porte une signature valide, le script le signale ; avec `-Sha256Editeur <sha256 du certificat>`, la signature devient obligatoire (pour un client qui l'exige). Sans signature, l'intégrité repose sur la liste signée par la version du pare-feu.

**« Éditeur inconnu » / SmartScreen.** Le paquet n'est pas signé par un certificat de signature de code (achat non fait). Si les fichiers ont été téléchargés, Windows peut afficher « éditeur non reconnu », un avertissement SmartScreen ou bloquer l'ouverture par double-clic : c'est attendu, Windows ne connaît pas encore l'éditeur. La commande de la console n'ouvre rien par double-clic et ne change aucun réglage de Windows. **Vérifier l'empreinte** à la main si besoin :
```
Get-FileHash .\paquet.sha256 -Algorithm SHA256      (doit être égal à -Sha256Liste de la commande)
Get-FileHash .\IA-N-Agent.exe -Algorithm SHA256     (doit être égal à la ligne IA-N-Agent.exe de paquet.sha256)
```
Les politiques AppLocker ou WDAC d'un client peuvent exiger une signature : dans ce cas, autoriser le paquet par son empreinte (règle de hachage) ou attendre un paquet signé.

**Mettre à jour** : même commande avec le paquet de la nouvelle version. Un poste déjà appairé garde son appairage (`-Reappairer` force un nouvel appairage). Un retour à une version antérieure est refusé.

**Plusieurs postes** (GPO, Intune, RMM) : pousser le dossier du paquet et lancer la même commande en SYSTEM avec `-Code` fourni par un `SecureString` (coffre de l'outil de déploiement), et un code « déploiement ».

**Code de déploiement : ce qu'un utilisateur du domaine peut en faire**. Un code lu sur un partage ou dans un script permet d'appairer de **faux postes** tant qu'il est valable. Ce qui borne ce risque :
- **Codes courts** : nombre de postes = parc exact, durée de quelques heures, puis **annulés**. Au-delà de 20 appairages en
  une heure par le même code, le pare-feu prévient l'administrateur (« appairages nombreux »).
- Un poste appairé par un code de déploiement est **« à approuver »** : tant qu'il n'est pas approuvé (page « Postes
  Windows », bouton « Approuver ») et qu'il est en apprentissage, il ne reçoit **pas** la liste des adresses de confiance
  (administrateurs, serveurs, exceptions), et ses déclarations « compromis » ont leur **propre plafond** (2 isolements par
  10 min) : un lot de faux postes ne peut ni faire isoler des machines en série ni épuiser le plafond commun des isolements.
  Les postes appairés par un code « un poste » sont approuvés d'office.

**Dossier de données**. L'installation crée `C:\ProgramData\IA-N\Agent`
**fermé** : propriétaire Administrateurs, héritage coupé, SYSTEM et Administrateurs seuls. S'il existe déjà, il est
**contrôlé** (propriétaire, liste d'accès du dossier, de `IA-N` et de chaque fichier, ni lien ni jonction, aucun sous-dossier) ;
un dossier douteux **annule l'installation** au lieu d'être « réparé » en silence. Le service refait le même contrôle à chaque
démarrage et refuse de démarrer (événement 20 du journal Application). Remède : un administrateur supprime le dossier et relance
l'installation (le poste est à appairer de nouveau). Contrôle à la main : `IA-N-Agent.exe --verifier-dossier` (code 0 = sûr, 3 = refusé).

**Désinstaller** : d'abord **« Retirer ce poste »** dans le pare-feu. Sinon le pare-feu voit l'agent s'arrêter alors que le poste est branché, et l'isole. C'est voulu : un rançongiciel qui couperait l'agent serait traité de la même façon. Puis, en administrateur, la copie installée :

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\IA-N\Agent\desinstaller-agent.ps1" -PosteRetireDeLaBox            (garde C:\ProgramData\IA-N\Agent)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\IA-N\Agent\desinstaller-agent.ps1" -PosteRetireDeLaBox -Purger    (efface aussi jeton, état, journal)
```

Le désinstalleur vérifie l'exécutable contre la liste installée avec lui, retire le service, les règles « IA-N Agent », les appâts et l'agent des applications autorisées de l'accès contrôlé aux dossiers. Il efface **toujours** les copies de documents qu'une version d'essai de l'agent aurait pu laisser (`copie-locale.bin`, ses fichiers temporaires, et les dossiers de restauration reconnus à leur forme exacte sous `C:\ProgramData\IA-N`). Les réglages Defender posés par l'agent (temps réel, cloud, règles anti-rançon, dossiers protégés) **restent** : ce sont de bons réglages ; à remettre à la main si le client le souhaite. Un agent 0.4.0 ou 0.4.1 installé par MSI se désinstalle par `msiexec /x {code produit} /qn` ou « Applications installées ».

### Signature de code

Facultative. Un certificat **OV** (≈ 200–400 € par an) ou **EV** (≈ 300–600 € par an, clé sur jeton matériel) donnerait une réputation SmartScreen à l'éditeur. **Achat non fait.** Si un certificat est acheté : signer `IA-N-Agent.exe` et les deux scripts **avant** de recalculer la liste (`construire.cmd --liste`), puis livrer l'empreinte du certificat aux clients qui veulent l'exiger (`-Sha256Editeur`).

---

## 9. Matériel et consommation

**Poste :**
- service .NET Framework 4.8, un seul fil de travail réveillé chaque seconde ;
- travail réel : clés USB toutes les 5 s, connexions toutes les 20 s (apprentissage), outils de prise en main toutes les 30 s, battement toutes les 60 s, entretien toutes les 10 min ;
- appâts surveillés par notifications du système (aucun balayage du disque) ;
- l'agent libère sa mémoire de travail toutes les heures.

**Mesuré ici** (lecture seule, `--etat` : Defender par WMI + Pare-feu par COM + liste des processus) : **32 Mo de mémoire de travail, pic 33 Mo, 0,5 s**. C'est un peu au-dessus de la cible de 30 Mo, à cause du chargement de WMI ; en service, la mémoire est rendue à Windows entre deux entretiens. **La consommation du service en continu n'a pas été mesurée** : cela demande une VM.

**Matériel modeste** (Celeron, 4 Go, sans GPU) : aucun calcul lourd. La seule pointe est la seconde d'identification d'un processus lors d'un incident.

**Pare-feu** : 2 processus Python, < 100 Mo plafonnés par systemd. Un message par minute et par poste ; écriture disque au plus toutes les 5 s, ou tout de suite sur un changement d'état.

---

## 10. Preuves

### 10.1 Déjà faites (sur un Windows de développement, sans rien installer ni modifier)

| Preuve | Résultat |
|---|---|
| Compilation `construire.cmd` (csc .NET 4.8, C# 5, `/warn:4`) | ✅ sans erreur ni avertissement |
| `IA-N-Agent.exe --version`, `--etat` (lecture seule : WMI Defender, COM Pare-feu, processus) | ✅ état lu ; TeamViewer et AnyDesk en cours d'exécution reconnus |
| Agent C# ↔ récepteur Python (127.0.0.1, certificat d'essai) : défi avec un code faux | ✅ refusé **avant** l'envoi du code |
| … empreinte fournie fausse | ✅ connexion refusée |
| … appairage, puis battement avec l'état réel lu | ✅ accepté, état visible côté pare-feu |
| … poste retiré dans le pare-feu | ✅ 401, message « refaire l'appairage » |
| Essai local du récepteur et du surveillant avec le faux agent du banc, nftables remplacé par des doublures (`essai_local.py`, hors dépôt) | ✅ **25/25** : défi, code faux, code unique réutilisé, jeton faux, empreinte, 20 Ko → 413, chemin → 404, GET → 405, compromis → isolé, libération → acquitté, même incident → pas de ré-isolement, nouvel incident → isolé, arrêt propre → rien, muet présent → isolé, libéré muet → rien, absent → rien, revenu muet → isolé, `sc stop` → isolé, disjoncteur, transparence sans secret, vue interface sans secret, rafale → 429, IP publique refusée |
| Page `/postes` rendue par l'aperçu de l'interface (fr, de, ga) | ✅ aucune clé de traduction manquante |
| 24 langues : mêmes clés et mêmes paramètres `{…}` que le français, JSON valide, sans BOM | ✅ 45 fichiers contrôlés |
| Scripts PowerShell (analyseur PowerShell) | ✅ syntaxe valide ; liste du paquet, fichier en trop ou modifié : `banc/essai-installation-agent.ps1` (hors ligne, sans élévation). Le MSI des versions 0.4.0 et 0.4.1 avait été prouvé en VM (`PREUVES-POSTES-WINDOWS.md` § 6) ; il est retiré de la 0.4.3 |

### 10.2 Sur le banc Linux : `sudo banc/preuve-postes.sh`

Le script se lance sur le serveur de test, banc monté. Il tient en 21 essais, environ 4 minutes, et écrit `/var/lib/ianpf/preuve-postes.md`.

Le faux agent (python, même protocole que l'agent C#) tourne dans `rp-pc`. Le récepteur tourne dans `rp-box` **sous `nobody`** ; le surveillant tourne en root.

Le script vérifie :
- l'appairage et le défi ;
- le refus d'un code faux, d'un jeton faux, d'une empreinte différente, d'un message de 20 Ko, d'un chemin ou d'une méthode inconnus ;
- **compromis → adresse dans `nft list set bridge ianpf quarantaine`** ;
- libération → acquitté, sans ré-isolement ;
- arrêt propre → pas d'isolement ;
- **poste muet mais branché → quarantaine** ;
- `sc stop` simulé → quarantaine ;
- transparence sans secret ;
- événements relayés ;
- rafale → 429.

Le port 8444 étant fermé tant que le § 6.3 n'est pas appliqué, le script ajoute une **règle temporaire**, retirée à la fin. **Pas encore exécuté** : il faut le serveur de test.

### 10.3 Plan d'essais Windows (dès qu'une VM Windows est disponible)

**Montage :**
- 3 VM Windows 11 Pro et 1 VM Windows Server 2022 (serveur de fichiers) derrière le pare-feu du banc, ou sur le port PC d'un pare-feu de démonstration ;
- les VM doivent être jetables : instantané avant chaque essai.

Installer l'agent par la commande de la console sur les 3 PC. Noter `IA-N-Agent.exe --etat` avant et après chaque étape.

| # | Essai | Mode opératoire | Attendu |
|---|---|---|---|
| W1 | Installation, appairage | code « un poste », puis code « déploiement » sur 2 PC | 3 postes « sain » dans le pare-feu, apprentissage jusqu'à J+7, aucune règle « IA-N Agent » |
| W2 | Apprentissage | depuis PC2 : `dir \\PC1\c$`, `mstsc /v:PC1`, `Enter-PSSession PC1` | propositions « PC2 a utilisé SMB, RDP, WinRM » sur PC1 ; **aucun refus** |
| W3 | Fin d'apprentissage | « Terminer l'apprentissage » sur PC1 ; attendre ≤ 10 min | 7 règles `IANagent-*` ; Defender : ASR 16 « Bloquer », 2 en audit, dossiers protégés « bloque » |
| W4 | **Propagation SMB bloquée** | depuis PC2 : `net use \\PC1\c$`, `psexec \\PC1 cmd`, `wmic /node:PC1`, `Enter-PSSession`, `mstsc` | tout refusé ; refus listés dans le pare-feu avec « Autoriser » ; depuis le poste admin déclaré : tout passe |
| W5 | Autoriser | « Autoriser » sur le refus PC2 → SMB | ≤ 10 min : `\\PC1\c$` accessible depuis PC2 seulement |
| W6 | **Rançongiciel simulé depuis une « clé USB »** | brancher une clé, ou un VHD monté en amovible, avec un script de simulation non destructif qui chiffre (XOR) puis renomme `*.locked` les fichiers d'un dossier d'essai **et** de la racine de la clé, comme `banc/simu-rancon.sh`, mais en PowerShell compilé en `.exe` non signé | appât de la clé renommé → processus arrêté (si l'exécution n'est pas déjà bloquée par l'ASR USB `b2b3f03d`, à noter) → message à l'écran → poste **isolé** par le pare-feu en ≤ 10 s (ping du pare-feu seul OK) → « Libérer » → poste de nouveau sain |
| W7 | Rançongiciel lancé depuis Documents | même simulateur copié dans Documents | appât de Documents touché → mêmes effets ; l'accès contrôlé aux dossiers bloque l'écriture si l'exe n'est pas autorisé (événement 1123) |
| W8 | **Prise en main toujours fonctionnelle** | sur chaque PC, avant et après W3, W4 et W6 (libéré) : session entrante et sortante **TeamViewer, AnyDesk, RustDesk**, puis Quick Assist, ScreenConnect (essai), Splashtop si licence ; transfert de fichiers vers Documents | **toutes les sessions passent**, transfert vers Documents OK (dossiers protégés) ; alerte « 1re fois » après l'apprentissage seulement ; alerte « hors heures » en lançant à 22 h (horloge de la VM) ; **jamais** de blocage ni d'arrêt |
| W9 | **Agent tué de force** | `taskkill /F /IM IA-N-Agent.exe` puis `sc config IANAgent start= disabled` ; ensuite `sc stop IANAgent` | relance automatique après le `taskkill` (pas d'isolement si le battement reprend avant le délai) ; service désactivé et PC branché : **isolé** au bout du délai + 10 s ; `sc stop` : idem |
| W10 | Arrêt propre, veille | `shutdown /s /t 0` ; mise en veille (portable) ; débrancher le câble d'un PC allumé | **aucun isolement** ; câble débranché = « absent » |
| W11 | Antivirus tiers ou stratégie | installer un antivirus d'essai, ou une GPO Defender | agent en lecture seule ; le pare-feu l'affiche |
| W12 | Falsification | protection contre la falsification désactivée à la main | signalée ; non modifiable par l'agent |
| W13 | Désinstallation | « Retirer ce poste », puis `desinstaller-agent.ps1 -PosteRetireDeLaBox` (copie installée) | règles et appâts retirés, service supprimé, pas d'isolement ; copie de documents d'une version d'essai effacée si présente |
| W14 | Consommation | `Get-Process IA-N-Agent` toutes les 10 min pendant 24 h, avec Performance Monitor | mémoire de travail < 30 Mo au repos, processeur ≈ 0 |
| W15 | Windows Server 2016 | installation et état | « indisponible » pour les dossiers protégés et l'ASR ; le reste fonctionne |
| W16 | Pare-feu : prise en main avec Suricata et CrowdSec actifs | 1 h de sessions AnyDesk et TeamViewer à travers le pare-feu ; `cscli decisions list` ; journal du pare-feu | **aucun bannissement** d'un relais d'éditeur (sinon : appliquer le § 7) |

---

## 11. Ce qui reste non prouvé ou à faire

1. **Essais sur VM Windows Server 2022 faits le 07/12/2026** (`PREUVES-POSTES-WINDOWS.md`), **MSI compris** (§ 6 de ce fichier de preuves). Restent : clé USB réelle (lecteur amovible), `WTSSendMessage` observé, annonce « extinction » (échec TLS pendant l'arrêt de Windows), veille, Windows 10/11, Server 2016, vraie GPO de domaine (simulée par une tâche SYSTEM au démarrage), Intune, 24 h de consommation.
2. **`banc/preuve-postes.sh` pas encore exécuté** sur le serveur de test ; la présence ARP (`REACHABLE`) n'est pas éprouvée sur de vrais commutateurs.
3. **MSI retiré en 0.4.3** (il passait le code d'appairage en ligne de commande). Installation par la commande de la console et la liste signée du paquet : essayée en VM le 22/12/2026 (paquet marqué « provenant d'Internet » accepté, fichier modifié ou en trop refusé, stratégie d'exécution inchangée ; `PREUVES-POSTES-WINDOWS.md` § 9). Paquet non signé : SmartScreen / « éditeur inconnu » attendus (point 8), non observés en VM faute de session graphique.
4. Lignes de **`install.sh`, `ianpf_action.py` et `ianpf-pare-feu`** : décrites (§ 6), **non appliquées**. Corrections « prise en main » dans `ianpf_agent.py`, `ianpf-listes` et CrowdSec : décrites (§ 7), non appliquées. Le champ CrowdSec est à vérifier.
5. **Catalogue des outils de prise en main** (noms d'exécutables) à confirmer sur VM, en particulier N-able, ManageEngine, Datto, Kaseya et Splashtop.
6. **Mémoire** : 32 à 33 Mo mesurés en ponctuel, cible de 30 Mo non démontrée en service.
7. Un rançongiciel qui chiffre **sans toucher aux appâts** ni aux partages n'est vu que par Defender. Un rançongiciel qui tourne en **noyau** ou sous un **compte Système** pourrait arrêter l'agent : c'est alors le silence qui le trahit, à condition que le poste reste branché.
8. **Certificat de signature de code** : facultatif (§ 8), non acheté.
9. **Documents de conformité** à mettre à jour : registre des traitements et AIPD (nouveau traitement, § 4), information des salariés.
10. **Portables en VPN** : les battements passent par le tunnel vers la seule adresse du pare-feu, port 8444,
    débit borné (la configuration WireGuard générée inclut l'adresse de la box même en tunnel partiel). Un portable VPN isolé
    est mis dans la quarantaine du VPN **et ses connexions ouvertes sont coupées**. Les postes VPN sortent vers le réseau
    local sous l'adresse de la box (traduction d'adresse) : les règles de l'agent qui permettent « la box »
    permettent donc aussi les utilisateurs VPN autorisés par leurs droits. C'est voulu ; les droits du VPN restent la barrière.
11. **Arrêt annoncé** : un arrêt « veille » ou « extinction » annoncé avec le jeton n'est cru que si le poste
    ne répond plus aux sondes **et** que le pare-feu ne voit plus aucun paquet de son adresse et de son adresse matérielle
    (2 min de marge). Limite qui reste : un logiciel qui a les droits administrateur du poste peut arrêter les protections
    et continuer d'envoyer des battements « sain » avec le jeton ; seul Defender, les appâts et la détection réseau le voient.
12. **Récepteur saturé** : si le récepteur refuse des connexions faute de place (ou que sa boucle est figée),
    les postes muets depuis ce refus ne sont **pas** isolés : le pare-feu prévient (« récepteur des battements saturé »)
    une fois par heure. Les postes muets alors que le récepteur répond restent isolés.
13. **Machine à plusieurs adresses** : chaque minute, le surveillant vérifie que les machines isolées le sont
    vraiment (adresse IP et adresse matérielle dans les quarantaines, IPv6 compris). Si l'isolement n'a pu être posé que
    sur l'adresse IP, il le complète par l'adresse matérielle quand c'est sûr (un seul port, aucune adresse protégée) ;
    sinon il prévient (« isolement PARTIEL ») et conseille de couper le port du switch. Le correctif de fond (isolement par
    adresse matérielle et par port dans `ianpf_commun.py` et les règles nft) reste à faire.
14. **Renommages en série et arrêt par la mesure des écritures (0.4.3)** : mesurés en VM le 22/12/2026 (`PREUVES-POSTES-WINDOWS.md` § 9). Arrêt du programme comme en 0.4.2 ; alerte « renommages en série » sur la sauvegarde qui versionne sur place et sur l'export daté (alerte seule, aucune action sur le poste) ; aucune alerte sur git, zip, renommage en lot et les motifs Office et synchronisation simulés. Office, OneDrive et logiciels de sauvegarde réels non éprouvés.

