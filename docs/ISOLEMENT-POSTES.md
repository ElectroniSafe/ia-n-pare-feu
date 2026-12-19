# Isolement des postes Windows entre eux

> IA-N Pare-feu — licence GPL-3.0-or-later

## Pourquoi

Le pare-feu IA-N est un pont transparent : il voit tout ce qui passe **entre ses ports**
(PC ↔ Internet, PC ↔ serveurs branchés sur un autre port, PC ↔ caméras). En revanche, deux PC
branchés sur **le même switch** se parlent directement, sans passer par le pare-feu : un rançongiciel
qui a pris un PC peut sauter sur le voisin par le partage de fichiers (SMB), le bureau à distance,
WinRM ou RPC/DCOM, et le pare-feu ne le verra qu'au moment où il touchera un serveur ou Internet.

Deux parades, complémentaires :

1. **Sur chaque PC** : le Pare-feu Windows refuse ces entrées, sauf depuis une liste d'adresses
   (serveurs, poste d'administration, pare-feu). C'est l'objet de ce document.
2. **Sur le switch** : le mode « postes isolés » coupe physiquement le trafic PC ↔ PC
   (voir [POSTES-ISOLES-SWITCH.md](POSTES-ISOLES-SWITCH.md)).

Ports fermés aux autres postes (en entrée seulement, le poste peut toujours aller vers les serveurs) :

| Service | Protocole | Ports |
|---|---|---|
| Partage de fichiers SMB | TCP | 445, 139 |
| NetBIOS (noms, datagrammes) | UDP | 137, 138 |
| Bureau à distance | TCP et UDP | 3389 |
| Gestion à distance WinRM | TCP | 5985, 5986 |
| RPC/DCOM | TCP | 135 + plage dynamique 49152-65535 |

**Ce qui change pour les utilisateurs** : un PC ne peut plus ouvrir un dossier partagé ni une
imprimante partagée **sur un autre PC**, ni prendre la main à distance sur un autre PC, sauf depuis
une adresse autorisée. Les partages sur les serveurs, les imprimantes réseau, Internet et la
messagerie ne changent pas.

**À ne pas faire** : appliquer ces règles à un contrôleur de domaine ou à un serveur de fichiers
(tous les postes doivent pouvoir les joindre). Le script refuse un contrôleur de domaine.

## Méthode 1 — script sur le poste (`outils/isolement-postes.ps1`)

Pour un parc sans domaine, ou pour essayer sur quelques postes.

1. Copier `isolement-postes.ps1` sur le poste (clé USB, partage du serveur).
2. Ouvrir **Windows PowerShell en tant qu'administrateur**.
3. Si l'exécution de scripts est bloquée, pour cette fenêtre seulement :
   `Set-ExecutionPolicy -Scope Process Bypass`
4. **Simuler** (ne change rien, affiche les règles et les plages calculées) :

   ```powershell
   .\isolement-postes.ps1 -Autorises "10.0.0.5,10.0.0.0/28" -Mode Simuler
   ```

5. Vérifier la ligne « Autorisés » : elle doit contenir **le poste d'administration**, les serveurs,
   le pare-feu, et l'outil de prise en main à distance s'il entre par RDP.
6. **Appliquer** :

   ```powershell
   .\isolement-postes.ps1 -Autorises "10.0.0.5,10.0.0.0/28" -Mode Appliquer -Profil Domaine,Prive
   ```

7. Contrôle :

   ```powershell
   Get-NetFirewallRule -Group "IA-N isolement" | Format-Table DisplayName,Action,Enabled
   ```

8. **Retirer** (enlève uniquement les règles « IA-N isolement » et remet la journalisation d'avant) :

   ```powershell
   .\isolement-postes.ps1 -Mode Retirer
   ```

Paramètres :

| Paramètre | Rôle | Défaut |
|---|---|---|
| `-Autorises` | adresses, réseaux CIDR (`10.0.0.0/28`) ou plages (`10.0.0.20-10.0.0.25`), séparés par des virgules ; IPv4 et IPv6 | (obligatoire pour Appliquer) |
| `-Mode` | `Simuler`, `Appliquer`, `Retirer` | `Simuler` |
| `-Profil` | `Domaine`, `Prive`, `Public` | `Domaine,Prive` |
| `-PlageRpc` | plage dynamique RPC si elle a été restreinte | `49152-65535` |
| `-Force` | autorise un contrôleur de domaine (déconseillé) | — |

Garanties du script :

- refuse de tourner sans droits administrateur ;
- n'altère aucune règle existante : il ne crée, ne met à jour et ne retire que les règles du groupe
  **« IA-N isolement »** dont le nom commence par `IANisolement-` ;
- idempotent : relancé avec les mêmes paramètres, il ne touche à rien (« déjà à jour ») ; avec
  une nouvelle liste, il remplace seulement les règles concernées ;
- `Simuler` n'appelle aucune commande qui modifie le pare-feu ;
- refuse un `/0`, une plage à l'envers, une adresse mal écrite ;
- active la journalisation des connexions refusées (`%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log`,
  16 Mo) et mémorise l'état d'origine dans `%ProgramData%\IA-N\isolement-postes.json` pour `Retirer`.

### Pourquoi deux règles par service

Le Pare-feu Windows fait **toujours** primer une règle de blocage sur une règle d'autorisation, et
une règle ne sait pas dire « tout sauf ces adresses ». Le script calcule donc le **complément** de la
liste autorisée (par exemple `0.0.0.0-10.0.0.4, 10.0.0.6-126.255.255.255, …`) et pose :

- une règle **Bloquer** dont les « adresses distantes » sont ce complément ;
- une règle **Autoriser** dont les « adresses distantes » sont la liste autorisée.

Ainsi, une règle d'autorisation déjà présente (par exemple « Partage de fichiers et d'imprimantes »
ouverte au « sous-réseau local ») ne rouvre pas la porte aux autres postes : le blocage prime.

## Méthode 2 — stratégie de groupe (domaine Active Directory)

Recommandée dès qu'il y a un domaine : les règles s'appliquent à tous les postes d'une unité
d'organisation, y compris les nouveaux, et un utilisateur ne peut pas les retirer.

### Préparer les plages

Sur n'importe quel poste, lancer le script en **simulation** avec la liste voulue : il affiche les
deux listes à recopier, « Autorisés » et « Bloqués (complément calculé) ».

### Créer la stratégie

1. Sur un contrôleur de domaine : **Gestion des stratégies de groupe** (`gpmc.msc`).
2. Clic droit sur l'unité d'organisation qui contient **les postes** (pas les serveurs ni les
   contrôleurs) → **Créer un objet GPO dans ce domaine, et le lier ici…** → nom :
   `IA-N isolement des postes`.
3. Clic droit sur la GPO → **Modifier**.
4. Aller dans **Configuration ordinateur → Stratégies → Paramètres Windows → Paramètres de sécurité →
   Pare-feu Windows Defender avec fonctions avancées de sécurité → Pare-feu Windows Defender avec
   fonctions avancées de sécurité – LDAP://… → Règles de trafic entrant**.

### Règle « Bloquer » (une par ligne du tableau des ports)

1. Clic droit **Règles de trafic entrant → Nouvelle règle…**
2. Type : **Personnalisée**.
3. Programme : **Tous les programmes**.
4. Protocole et ports : type **TCP** (ou **UDP** selon le tableau) ; **Port local : Ports spécifiques**,
   par exemple `445, 139` ; port distant : tous les ports.
5. Étendue : **Adresses IP locales** : toute adresse. **Adresses IP distantes : Ces adresses IP** →
   **Ajouter…** → **Cette plage d'adresses IP** pour chaque plage de la liste « Bloqués ».
6. Action : **Bloquer la connexion**.
7. Profil : cocher **Domaine** et **Privé**.
8. Nom : `IA-N isolement - SMB - bloquer les autres postes`.

Recommencer pour : NetBIOS (UDP 137, 138), RDP (TCP 3389), RDP (UDP 3389), WinRM (TCP 5985, 5986),
RPC (TCP `135, 49152-65535`).

### Règle « Autoriser » (une par ligne du tableau des ports)

Mêmes étapes, avec dans **Étendue → Adresses IP distantes** les adresses de la liste « Autorisés »
(serveurs, poste d'administration, pare-feu) et l'action **Autoriser la connexion**.
Nom : `IA-N isolement - SMB - autoriser la liste`.

> Astuce : on peut créer les 12 règles une fois sur un poste avec le script, puis, dans la console
> de la GPO, **clic droit sur « Pare-feu Windows Defender avec fonctions avancées de sécurité » →
> Importer la stratégie…** depuis un fichier exporté sur ce poste par
> `netsh advfirewall export C:\ianpf-isolement.wfw`. Attention : l'import remplace **toute** la
> politique pare-feu de la GPO ; ne le faire que dans une GPO dédiée et vide, puis supprimer les
> règles importées qui ne commencent pas par « IA-N isolement ».

### Journalisation des refus

Dans la même console : clic droit **Pare-feu Windows Defender avec fonctions avancées de sécurité –
LDAP://…** → **Propriétés** → onglets **Profil de domaine** puis **Profil privé** → **Enregistrement
→ Personnaliser…** → **Enregistrer les paquets abandonnés : Oui**, taille 16 384 Ko.

### Appliquer et vérifier

1. Sur un poste : `gpupdate /force`.
2. `Get-NetFirewallRule -PolicyStore RSOP | Where-Object DisplayName -like "IA-N isolement*" | Format-Table DisplayName,Action`
3. Depuis un **autre poste** : `Test-NetConnection <poste> -Port 445` doit échouer ;
   depuis le **poste d'administration** : il doit réussir.

Pour revenir en arrière : délier ou supprimer la GPO, puis `gpupdate /force` sur les postes.

## Méthode 3 — Intune (Microsoft Endpoint Manager)

Pour des postes gérés par Intune sans domaine local :

1. **Sécurité du point de terminaison → Pare-feu → Créer une stratégie** → plateforme **Windows**,
   profil **Règles du Pare-feu Windows**.
2. Ajouter une règle par ligne du tableau, deux fois (Bloquer, Autoriser) :
   - **Direction** : entrant ; **Action** : bloquer / autoriser ;
   - **Protocole** : 6 (TCP) ou 17 (UDP) ; **Ports locaux** : `445,139` etc. ;
   - **Plages d'adresses distantes** : les plages « Bloqués » ou « Autorisés » données par la simulation ;
   - **Types de profil réseau** : Domaine, Privé ;
   - **Nom** commençant par `IA-N isolement`.
3. Affecter la stratégie au **groupe des postes** (jamais à celui des serveurs).
4. Dans le profil **Pare-feu Microsoft Defender** de la même rubrique : journalisation des paquets
   abandonnés activée pour les profils Domaine et Privé.

## Limites, à dire au client

- Ces règles protègent les **entrées** du poste. Elles n'empêchent pas un PC infecté de chiffrer les
  partages des **serveurs** : c'est le rôle du pare-feu (agent anti-rançon, appâts, isolement), à
  condition que les serveurs soient sur un autre port du pare-feu que les PC.
- Un utilisateur **administrateur local** de son poste peut désactiver le pare-feu : la GPO ou
  Intune l'empêchent, pas le script seul.
- Si un logiciel métier a besoin d'une connexion entrante d'un PC à l'autre (rare : certaines
  caisses, logiciels de prise de main), ajouter l'adresse concernée à la liste autorisée.
- Le blocage RPC sur la plage dynamique peut gêner un logiciel qui écoute sur un port élevé et
  attend des connexions d'autres PC : le journal `pfirewall.log` montre alors les refus (action `DROP`).
