# Module « Sauvegardes intouchables » — intégration

Le pare-feu sert un partage SMB `\\<BOX_IP>\sauvegardes`, posé sur un sous-volume btrfs
`/srv/ianpf-sauvegardes/donnees`. Toutes les 15 minutes, un instantané **en lecture seule**
`@GMT-AAAA.MM.JJ-HH.MM.SS` (UTC) est rangé dans `/srv/ianpf-sauvegardes/.instantanes`,
**hors du partage**. Samba (`vfs_shadow_copy2`) les présente dans « Versions précédentes »
de Windows. Aucun client SMB ne peut les modifier ni les effacer : ils sont hors du chemin
partagé (`wide links = no`, `follow symlinks = no`), en lecture seule au niveau du noyau
(propriété btrfs `ro`), et seul root peut supprimer un sous-volume.

## Fichiers du module

| Fichier | Rôle |
|---|---|
| `bin/ianpf-sauvegardes` | `init [--formater] \| monter \| instantane [--manuel] \| purger \| degeler \| liste \| etat \| restaurer <nom> \| mdp \| smb demarrer\|arreter \| reserve liberer\|creer` |
| `etc/smb-sauvegardes.conf` | gabarit Samba, rendu dans `/etc/ianpf/smb-sauvegardes.conf` par `init` |
| `ui/modules/sauvegardes.py` | page `/sauvegardes` (liste, espace, restauration en un clic, instantané immédiat, mot de passe) |
| `ui/gabarits/sauvegardes.html` | gabarit (hérite de `base.html`, ni script ni style en ligne) |
| `ui/langues/sauvegardes/<code>.json` | 24 langues de l'UE, 58 clés identiques partout |
| `banc/preuve-sauvegardes.sh` | preuve sur le banc (tableau Markdown dans `/var/lib/ianpf/preuve-sauvegardes.md`) |

Aucun fichier existant n'est modifié par le module. Les lignes ci-dessous sont à reporter à la main.

## 1. `install.sh`

### 1a. Paquets (étape 1/7, juste après le premier `apt-get install`, AVANT la boucle qui désactive `smbd nmbd`)

```bash
DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends btrfs-progs samba >/dev/null
# selon la version de la distribution, shadow_copy2 peut être dans un paquet séparé
apt-cache show samba-vfs-modules >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends samba-vfs-modules >/dev/null || true
```

`smbclient` reste installé en mode banc seulement (déjà dans la liste du banc). Le `smbd` de la
distribution reste désactivé : le module lance **sa propre instance** (pid, verrous, ncalrpc,
comptes séparés : `/run/ianpf-smb-sauvegardes`, `/var/lib/ianpf/smb-sauvegardes`).

### 1b. Réglages par défaut (étape 2/7, juste après `sed -i 's/\r$//' /etc/ianpf/ianpf.conf`)

```bash
grep -q '^SAUVEGARDE_GARDER_JOUR_J=' /etc/ianpf/ianpf.conf || cat >> /etc/ianpf/ianpf.conf <<'EOF'

# Sauvegardes intouchables (partage SMB de la box + instantanés btrfs en lecture seule)
# Production : disque DÉDIÉ (ex. /dev/disk/by-id/ata-XXXX) ; vide = module en attente.
SAUVEGARDE_DISQUE=
# Banc : taille de l'image /var/lib/ianpf/sauvegardes.img (Go, fichier creux)
SAUVEGARDE_IMAGE_GO=8
# Conservation (RGPD : durées bornées, à reporter au registre des traitements)
SAUVEGARDE_GARDER_TOUT_H=24      # tous les instantanés (15 min) pendant N heures  [1..168]
SAUVEGARDE_GARDER_HEURE_J=7      # puis 1 par heure jusqu'à N jours                 [1..90]
SAUVEGARDE_GARDER_JOUR_J=30      # puis 1 par jour jusqu'à N jours                  [1..365]
SAUVEGARDE_GARDER_MOIS=0         # puis 1 par mois civil jusqu'à N×30 jours (0 = aucun) [0..24]
# Alerte « disque presque plein » au-delà de N % (une fois par 24 h au plus)
SAUVEGARDE_SEUIL_PLEIN=85
# Rançongiciel patient : GEL de la purge si, en 15 min, plus de N % des fichiers (dès 20 fichiers)
# OU plus de N fichiers ont été modifiés ou renommés
SAUVEGARDE_GEL_POURCENT=30       # [5..100]
SAUVEGARDE_GEL_FICHIERS=500      # [10..999999]
# Réserve de place hors partage, libérée automatiquement si le disque se remplit (0 = aucune)
SAUVEGARDE_RESERVE_GO=1          # [0..100]
# Banc SEULEMENT : date simulée (epoch) pour les essais d'horloge ; ignorée en production. Laisser vide.
SAUVEGARDE_TEST_MAINTENANT=
EOF
```

Le script lit ces clés lui-même (même lecture sûre que `ianpf-conf.sh`, liste fermée, jamais
de `. fichier`, valeurs numériques bornées) : **`ianpf-conf.sh` n'a pas besoin d'être modifié**.
Si les lignes 1b sont déjà en place, ajouter seulement les nouvelles clés (`SAUVEGARDE_GARDER_MOIS`,
`SAUVEGARDE_GEL_POURCENT`, `SAUVEGARDE_GEL_FICHIERS`, `SAUVEGARDE_RESERVE_GO`, `SAUVEGARDE_TEST_MAINTENANT`) :
absentes, elles prennent leur valeur par défaut.

### 1c. Unités systemd (étape 5/7, après `ianpf-listes.timer`)

```bash
cat > $UNITS/ianpf-sauvegardes-montage.service <<EOF
[Unit]
Description=IA-N Pare-feu - montage du volume de sauvegarde (btrfs)
After=local-fs.target
$DEP
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/ianpf/bin/ianpf-sauvegardes monter
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-sauvegardes-smb.service <<EOF
[Unit]
Description=IA-N Pare-feu - partage SMB des sauvegardes (Samba, adresse de la box seulement)
After=ianpf-sauvegardes-montage.service ianpf-pare-feu.service
Requires=ianpf-sauvegardes-montage.service
ConditionPathIsMountPoint=/srv/ianpf-sauvegardes
$DEP
[Service]
$NSOPT
ExecStartPre=/bin/mkdir -p /run/ianpf-smb-sauvegardes/lock /run/ianpf-smb-sauvegardes/ncalrpc /var/lib/ianpf/smb-sauvegardes/state /var/lib/ianpf/smb-sauvegardes/cache /var/lib/ianpf/smb-sauvegardes/private
ExecStart=/usr/sbin/smbd --foreground --no-process-group -s /etc/ianpf/smb-sauvegardes.conf
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-sauvegardes.service <<EOF
[Unit]
Description=IA-N Pare-feu - instantane des sauvegardes + purge (conservation)
After=ianpf-sauvegardes-montage.service
[Service]
Type=oneshot
Nice=10
IOSchedulingClass=idle
ExecStart=/opt/ianpf/bin/ianpf-sauvegardes instantane
ExecStart=/opt/ianpf/bin/ianpf-sauvegardes purger
SuccessExitStatus=3
EOF
cat > $UNITS/ianpf-sauvegardes.timer <<EOF
[Unit]
Description=IA-N Pare-feu - instantane des sauvegardes toutes les 15 minutes
[Timer]
OnCalendar=*:0/15
AccuracySec=30s
[Install]
WantedBy=timers.target
EOF
```

En banc, `$NSOPT` place smbd dans l'espace réseau `rp-box` (équivalent de
`ip netns exec rp-box smbd -s <conf>`) et `$DEP` le lie à `ianpf-banc.service`.
En production, `$NSOPT` et `$DEP` sont vides. `interfaces = <BOX_IP>` + `bind interfaces only = yes` :
smbd n'écoute que sur l'adresse du pare-feu côté réseau local.

### 1d. Bac à sable de l'interface (unité `ianpf-ui.service`, PAS dans `DURCI` partagé avec l'IA)

Ajouter, dans le `cat > $UNITS/ianpf-ui.service`, sous `[Unit]` :

```ini
After=network.target ianpf-pare-feu.service ianpf-sauvegardes-montage.service
```

et sous `[Service]`, après `$DURCI` :

```ini
ReadWritePaths=-/srv/ianpf-sauvegardes
```

- Le `-` évite l'échec de démarrage de l'interface tant que le volume n'existe pas (production sans disque).
- L'interface appelle **uniquement** `/opt/ianpf/bin/ianpf-sauvegardes` (jamais btrfs) ; le script
  hérite du bac à sable : écriture dans `/srv/ianpf-sauvegardes` (instantanés, permutation),
  `/var/lib/ianpf` (journal, notes, comptes Samba) et `/run` (verrou) — tous couverts.
- Pas de sudoers : l'interface tourne déjà en root (`NoNewPrivileges=yes` interdirait sudo de toute façon).
- L'assistant IA (`ianpf-ia.service`) ne reçoit **pas** ce chemin : il ne peut pas toucher aux sauvegardes.

### 1e. Démarrage (étape 7/7)

Juste après `systemctl daemon-reload` :

```bash
/opt/ianpf/bin/ianpf-sauvegardes init || echo "  !! sauvegardes : init ratée (voir SAUVEGARDE_DISQUE)"
```

et compléter la liste des services :

```bash
LISTE="$LISTE ianpf-sauvegardes-montage ianpf-sauvegardes-smb ianpf-sauvegardes.timer"
```

(à placer juste après la ligne `LISTE="ianpf-pare-feu …"`, avant le test `[ -n "${NETNS:-}" ]`).

- **Banc** : `init` crée l'image creuse de 8 Go `/var/lib/ianpf/sauvegardes.img`, la formate en btrfs,
  la monte en boucle sur `/srv/ianpf-sauvegardes`, crée le sous-volume, l'utilisateur système
  `ianpf-sauvegarde`, rend la configuration Samba et démarre le partage.
- **Production** : sans `SAUVEGARDE_DISQUE`, `init` ne fait rien (module en attente, aucune alerte).
  Pour un disque neuf : renseigner `SAUVEGARDE_DISQUE` puis `ianpf-sauvegardes init --formater`.
  Le formatage est **refusé** si le disque porte déjà un système de fichiers, une table de
  partitions, ou s'il est monté (jamais le disque système par erreur).
- Le mot de passe du partage se pose depuis la page **Sauvegardes** (aucun mot de passe par défaut :
  le partage est inutilisable tant qu'il n'est pas posé).

## 2. Pare-feu (`bin/ianpf-pare-feu`, chaîne `box` de `table inet ianpf`)

Ajouter, **juste après** la ligne `meta mark & 0xf0 == 0x10 counter drop comment "rien d'autre depuis Internet"` :

```
    meta mark & 0xf0 == 0x20 tcp dport 445 accept comment "partage de sauvegarde (PC)"
    meta mark & 0xf0 == 0x40 tcp dport 445 accept comment "partage de sauvegarde (serveurs)"
```

- Internet (0x10) est déjà refusé par la ligne précédente ; les caméras (0x30) et le VPN ne sont pas ouverts.
- Une machine **isolée** ne joint plus que 8443 (table `bridge`) : un PC infecté et isolé ne peut plus écrire sur le partage.
- Pour autoriser les sauvegardes d'un portable en VPN : `iifname "wg-ianpf" tcp dport 445 accept` (non activé par défaut).

## 2b. Sécurité du partage SMB

- `server smb encrypt = required` : tout client doit chiffrer (SMB 3, AES-GCM/CCM) ; un client en clair est refusé
  (essai 0b). `server signing = mandatory` reste en place. Exige Samba ≥ 4.15 (nom du paramètre).
- `log level = 1 auth_audit:2` : chaque échec d'authentification est écrit dans `/var/log/ianpf/smb-sauvegardes.log`
  (lignes `Auth:` avec l'adresse du client et `NT_STATUS_WRONG_PASSWORD`). Branchement CrowdSec possible plus tard (non fait).
- « Instantané maintenant » : au plus 1 par minute (contrôle dans l'interface ET dans le script, sous verrou) ;
  la minuterie, elle, n'est jamais bloquée.

## 2c. Rançongiciel patient : gel de la purge

Un rançongiciel « patient » chiffre doucement puis attend que la conservation efface les bonnes versions.
À chaque instantané, le script mesure ce qui a changé depuis le précédent :

- fichiers **modifiés** : `btrfs subvolume find-new <nouveau> <génération du précédent>` (métadonnées seulement) ;
- fichiers **renommés / déplacés** : même inode, autre chemin (index `inode → chemin` du dernier instantané,
  gardé dans `/var/lib/ianpf/sauvegardes-index` : un seul `find` par instantané).

Au-delà de `SAUVEGARDE_GEL_POURCENT` % des fichiers (à partir de 20 fichiers) **ou** de `SAUVEGARDE_GEL_FICHIERS` fichiers :
témoin `/var/lib/ianpf/sauvegardes-gel`, événement critique `msg.sauvegarde_gel` (courriel / ntfy). Tant que le gel est posé,
`purger` sort **sans rien effacer** (rappel quotidien `msg.sauvegarde_gel_rappel`). Le gel se lève par le bouton
« J'ai vérifié, reprendre la purge » de la page (formulaire POST, jeton CSRF, case de confirmation) = `ianpf-sauvegardes degeler`.
Juste après une restauration, la comparaison suivante est ignorée (le retour en arrière n'est pas un chiffrement).

Faux positifs attendus : un logiciel de sauvegarde qui réécrit tous ses fichiers d'un coup (sauvegarde complète
hebdomadaire…) pose aussi le gel. C'est voulu (sans danger : on garde plus, rien n'est perdu) ; relever le seuil si gênant.

## 2d. Horloge faussée

- La date de la dernière purge est gardée dans `/var/lib/ianpf/sauvegardes-derniere-purge`.
- Purge **refusée** (code 3, gel de type `recul` ou `saut`, alerte critique) si l'heure a reculé de plus de 2 min
  (`msg.sauvegarde_horloge_recul`) ou si plus de 2 h se sont écoulées depuis la dernière purge (`msg.sauvegarde_horloge_saut`).
- Conséquence assumée : après une **coupure de plus de 2 h**, la purge attend le même bouton « J'ai vérifié » (rien n'est perdu ;
  le disque se remplit seulement plus vite).
- Quel que soit l'âge, les **7 derniers instantanés journaliers** sont toujours gardés (une horloge avancée d'un an ne vide pas
  les sauvegardes).
- `SAUVEGARDE_TEST_MAINTENANT` (date simulée) n'est lu qu'en `MODE=banc`.

## 2e. Place disque et quota (honnêtement)

- **Il n'y a pas de quota** : les quotas btrfs (qgroups) sont trop coûteux pour un petit processeur, et un quota sur
  `donnees` ne compterait de toute façon pas les blocs gardés par les instantanés. Un PC (ou un rançongiciel) peut remplir le partage.
- Ce qui est garanti : les instantanés existants ne sont jamais touchés par un client ; le pare-feu garde une **réserve**
  (`/srv/ianpf-sauvegardes/.reserve`, `SAUVEGARDE_RESERVE_GO`, 1 Go par défaut, hors partage, `fallocate`). Elle est libérée
  automatiquement (alerte `msg.sauvegarde_reserve`) si l'occupation atteint 97 % avant un instantané, si un instantané échoue,
  ou à 95 % avant une restauration : l'instantané « avant restauration » et la permutation restent possibles. Libération à la main :
  `ianpf-sauvegardes reserve liberer` ; recréée automatiquement sous 80 %.
- Alerte `msg.sauvegarde_disque_plein` au-delà de `SAUVEGARDE_SEUIL_PLEIN`.

## 3. Preuve sur le banc

```bash
sudo /opt/ianpf/banc/preuve-sauvegardes.sh          # refuse de tourner si MODE != banc
cat /var/lib/ianpf/preuve-sauvegardes.md
```

Essais : 0 partage joignable · 1 écriture de 50 fichiers · 2 instantané en lecture seule ·
3 « chiffrement » des 50 fichiers par SMB depuis le PC (`ISOLEMENT_AUTO=non` pendant l'essai, remis
à `oui` à la fin, même en cas d'arrêt) · 4a instantanés invisibles · 4b écriture / renommage /
effacement dans l'instantané refusés, contenu intact (SHA-256) · 4c « Versions précédentes » visibles
en lecture · 5 restauration en une commande, 50 fichiers identiques côté pare-feu ET relus par le PC ·
6 état chiffré gardé dans l'instantané « avant restauration » · 7 restauration journalisée ·
0b client SMB non chiffré refusé · 8 chiffrement massif (50 réécrits, 10 renommés) ⇒ gel + alerte, purge datée à +1 an
sans aucun effacement · 8b dégel par `degeler` · 9 horloge reculée d'1 h (`SAUVEGARDE_TEST_MAINTENANT`) ⇒ purge refusée,
rien effacé · 10 deux « instantané maintenant » dans la minute ⇒ le 2e refusé. La date simulée est remise à vide en fin
d'essai (même en cas d'arrêt).

## 4. Restauration

`ianpf-sauvegardes restaurer @GMT-…` (ou le bouton de la page) :

1. instantané en lecture seule de l'état ACTUEL (marqué « avant restauration », gardé jusqu'à `SAUVEGARDE_GARDER_JOUR_J`) ;
2. copie inscriptible de l'instantané choisi (`btrfs subvolume snapshot`, aucune donnée copiée) ;
3. partage arrêté, **échange atomique** des deux sous-volumes (`renameat2(RENAME_EXCHANGE)`), partage relancé (quelques secondes) ;
4. l'ancien contenu (déjà gardé à l'étape 1) est retiré ; événement `msg.sauvegarde_restauree`.

Si l'étape 1 échoue, rien n'est touché. Fichier par fichier : « Versions précédentes » dans Windows.

## 5. Journal (clés de traduction, type `sauvegarde`)

| Clé | Gravité | Quand | Courriel / ntfy |
|---|---|---|---|
| `msg.sauvegarde_instantane_rate` | critique | instantané impossible ou volume non monté | 1 fois par 6 h au plus |
| `msg.sauvegarde_disque_plein` | important | occupation > `SAUVEGARDE_SEUIL_PLEIN` (85 %) | 1 fois par 24 h au plus |
| `msg.sauvegarde_restauree` | important | restauration faite | oui |
| `msg.sauvegarde_restauration_ratee` | critique | restauration impossible | oui |
| `msg.sauvegarde_mdp` | info | mot de passe du partage changé | non |
| `msg.sauvegarde_gel` | critique | changement massif : purge gelée | oui |
| `msg.sauvegarde_gel_rappel` | important | gel toujours posé | 1 fois par 24 h |
| `msg.sauvegarde_degel` | info | purge reprise par l'administrateur | non |
| `msg.sauvegarde_horloge_recul` / `_saut` | critique | purge refusée : horloge suspecte | oui |
| `msg.sauvegarde_reserve` | critique | réserve de place libérée (disque plein) | oui |

Aucun nom de fichier, aucune donnée du partage n'est journalisé.

## 6. RGPD

- **Finalité** : continuité d'activité et protection contre les rançongiciels (art. 32 RGPD, intégrité et disponibilité).
- **Données** : le contenu déposé par les PC du client (peut contenir des données personnelles) ; le pare-feu n'analyse pas ce contenu.
- **Durées (défaut)** : tous les instantanés 24 h, puis 1 par heure jusqu'à 7 jours, puis 1 par jour jusqu'à **30 jours**, puis
  effacement automatique (purge toutes les 15 min). Palier mensuel facultatif (`SAUVEGARDE_GARDER_MOIS`, 0 par défaut, 24 mois
  maximum). Bornes imposées par le script : 168 h / 90 j / 365 j / 24 mois. Au-delà de 30 jours, la justification doit être
  écrite au registre des traitements (art. 30).
- **Exceptions de durée, bornées et tracées** : (1) les 7 derniers instantanés journaliers restent gardés si l'horloge ou la
  minuterie déraille (7 copies au plus) ; (2) pendant un **gel** (suspicion de rançongiciel ou horloge suspecte), aucune
  purge : la conservation s'allonge jusqu'à la vérification humaine, avec rappel quotidien. Base : sécurité (art. 32) ;
  à mentionner au registre et dans l'AIPD.
- **Droit à l'effacement (art. 17)** : un fichier effacé du partage reste dans les instantanés jusqu'à la fin de la durée
  de conservation ; à indiquer dans l'information des personnes et au registre. Effacement anticipé possible par
  l'administrateur (`btrfs subvolume delete` d'un instantané).
- **Garde-fou** : la purge n'efface jamais le dernier instantané restant (horloge déréglée, minuterie arrêtée).
- **Sécurité** : partage authentifié (compte unique, mot de passe ≥ 12 caractères, haché par Samba), SMB 3 avec
  chiffrement ET signature obligatoires, échecs d'authentification journalisés (adresse du client, 30 j via la rotation du journal), écoute sur l'adresse locale du pare-feu seulement, port 445 fermé depuis Internet et les caméras.
- **Aucun sous-traitant, aucun transfert** : tout reste sur le pare-feu.
- **AIPD** : ajouter ce traitement (sauvegardes, durées ci-dessus) à l'analyse d'impact existante.

## 7. Matériel modeste (Celeron, 8 Go)

- Instantané btrfs = copie sur écriture : coût quasi nul en temps et en espace tant que les fichiers ne changent pas.
- **Pas** de déduplication, **pas** de quotas btrfs (qgroups, coûteux), **pas** de compression par défaut.
  L'espace affiché est celui du volume entier (`df`).
- Instantané + purge en `Nice=10` et E/S en classe `idle` ; purge par paquets de 50.
- Mesure des changements : `find-new` (métadonnées des extents récents) + un seul `find` du nouvel instantané ;
  aucun contenu lu. Quelques secondes pour 100 000 fichiers sur un Celeron.
- Chiffrement SMB obligatoire : AES rapide avec AES-NI (présent sur les Celeron récents) ; sans AES-NI, débit réduit.
- Signature SMB 3 : AES-GMAC, rapide avec AES-NI ; sans AES-NI les sauvegardes restent possibles, plus lentes.

## 8. Points d'attention à vérifier lors de l'essai réel

- **Versions précédentes** : la configuration utilise `shadow:mountpoint = /srv/ianpf-sauvegardes/donnees` +
  `shadow:snapdir` absolu. Si l'essai 4c ne liste aucune version, essayer `shadow:basedir = /srv/ianpf-sauvegardes/donnees`
  avec `shadow:mountpoint = /srv/ianpf-sauvegardes`.
- `smb3 unix extensions` n'existe qu'à partir de Samba 4.16 ; sur une version plus ancienne, retirer la ligne si `testparm` la refuse.
- `server smb encrypt` : Samba ≥ 4.15 (avant : `smb encrypt = required`). L'essai 0b vérifie qu'un client non chiffré est refusé.
- `find-new` : format de sortie analysé `inode … flags X chemin` (btrfs-progs) ; un chemin contenant un retour à la ligne est
  compté deux fois (sans effet sur la sécurité : le gel n'en est que plus prudent).
- `SuccessExitStatus=3` dans `ianpf-sauvegardes.service` : une purge refusée (horloge) n'apparaît pas en échec systemd ;
  l'alerte part quand même par le journal.
- Le module `shadow_copy2.so` doit exister (`init` prévient sinon : installer `samba-vfs-modules`).
- Les instantanés sont nommés en UTC (`shadow:localtime = no`) ; Windows les affiche à l'heure locale.
