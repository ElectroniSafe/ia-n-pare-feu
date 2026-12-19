# Adresses IP — gérer les adresses depuis le pare-feu (notice et intégration)

> Demande d'un client : « On ne peut pas administrer les IP depuis le pare-feu, comme sur Sophos ? »
> Réponse : la page **Réseau › Adresses IP** de l'interface.

**Statut : codé et essayé hors banc** (compilation, rendu des gabarits dans les deux modes, 49 vérifications unitaires locales). **Pas encore prouvé sur le banc** : `banc/preuve-adresses.sh` est prêt, mais il n'a pas encore été lancé.

## 1. Ce que fait la page

| Bloc | Contenu |
|---|---|
| **Machines vues** | Toutes les machines vues, en direct : nom, fabricant, adresse IP, adresse matérielle (en mode avancé), zone, port du pare-feu, port du switch s'il est connu (`switch-ports.json`), dernière vue, état (bail, réservée, conflit, isolée). Recherche par nom, IP ou adresse matérielle. Menu de chaque ligne : **Renommer**, **Réserver**, **Isoler** ou **Libérer**. |
| **Serveur DHCP** | Mode pont : un assistant en 3 étapes pour passer le DHCP sur le pare-feu, sans coupure. Mode routeur : une plage par zone. |
| **Réservations** | Une adresse fixe par adresse matérielle, avec un nom lisible. Tant que le DHCP du pare-feu n'est pas actif (mode pont), une réservation n'est qu'un **conseil**, à reporter dans la box Internet. |
| **Zones et ports** | Pour chaque port physique : sa zone, l'état du câble, le nombre de machines. Les zones se renomment. En mode avancé, on choisit quel port va dans quelle zone. |
| **Noms locaux** | Chaque machine nommée ou réservée est joignable par `nom.lan`, servi par Unbound. Le pare-feu lui-même répond à `pare-feu.lan`. |
| **Import / export** | Réservations et noms au format CSV (`;`). Validation stricte, tout ou rien. Aucune formule de tableur exécutable. |
| **À regarder** | Alertes en clair, avec le nom lisible des machines : conflit d'adresse, serveur DHCP pirate, deux serveurs DHCP en même temps, adresse fixe dans ou hors de la plage. |

La page suit les **deux modes** de `docs/SCHEMA-RESEAU.md` :

- **Pont** (défaut, fichier `/etc/ianpf/reseau.json` absent ou `"mode": "pont"`) : il y a **une seule plage, sur le pont**. La passerelle donnée aux machines est la box Internet (`PASSERELLE`), le DNS est le pare-feu (le filtrage est conservé).
- **Routeur** : il y a **une plage par zone** (interface ou VLAN), réglée dans `zones[].dhcp`. La passerelle et le DNS sont l'adresse du pare-feu dans la zone (`zones[].adresse`).

Dans les deux modes, les réservations sont rangées par adresse matérielle, avec leur zone (déduite de l'adresse en mode routeur). Les noms restent dans `/var/lib/ianpf/noms.json`, la source commune lue par `nom_machine()`.

## 2. Moteur DHCP : dnsmasq, en DHCP seul

**Choix : dnsmasq** (paquet `dnsmasq-base`, qui n'installe pas de service automatique), lancé avec `port=0` : il ne répond à **aucune** question DNS, qui reste à Unbound.

| | dnsmasq (`port=0`) | Kea |
|---|---|---|
| Programmes | 1 binaire | `kea-dhcp4` + agent de contrôle + bibliothèques |
| Mémoire | quelques Mo | plusieurs dizaines de Mo |
| Configuration | quelques lignes de texte, générées | JSON volumineux, API REST pour les changements à chaud |
| Réservations à chaud | fichier relu sur SIGHUP (`systemctl reload`) | API ou redémarrage |
| Surface exposée ici | DHCP seulement (DNS coupé, aucun script, aucun TFTP) | DHCP |

Kea serait justifié pour plusieurs milliers de baux ou une base partagée entre deux pare-feu. Ce n'est pas le cas d'une petite entreprise. dnsmasq est **plus simple, plus léger** (il convient au matériel modeste) et sa surface est réduite au DHCP.

Garde-fous :

- dnsmasq **quitte root** aussitôt ses sockets ouvertes (utilisateur `ianpf-dhcp`). L'unité systemd est durcie.
- Le fichier en service, `/etc/ianpf/dnsmasq-ianpf.conf`, est **généré** depuis le modèle `etc/dnsmasq-ianpf.conf`. Le générateur refuse tout modèle sans `port=0`, ou qui ajouterait un script, un autre fichier de configuration ou un serveur amont.
- `quiet-dhcp` (RGPD) : aucun bail n'est écrit dans le journal système.
- **Il ne démarre jamais si un autre serveur DHCP répond déjà.** `ExecStartPre=ianpf_adresses.py --avant-demarrage` envoie un DHCPDISCOVER et écoute **tous** les ports, avant le pare-feu (un serveur interne bloqué est donc vu aussi). Si quelqu'un répond, le démarrage est refusé et une alerte critique est écrite. Cela vaut aussi au redémarrage et pour un `systemctl start` à la main.
- Le service ne démarre au boot que si le marqueur `/var/lib/ianpf-dhcp/actif` existe (`ConditionPathExists`). Un DHCP désactivé ne laisse donc pas d'unité « en échec ».

## 3. Passer le DHCP sur IA-N Pare-feu, sans coupure (mode pont)

Par défaut, **la box Internet garde le DHCP**. La page montre quand même toutes les machines, et permet de les nommer et de leur réserver une adresse (à titre de conseil).

L'assistant tient en 3 étapes :

1. **Vérifier.** Le bouton « Chercher les serveurs DHCP » envoie une demande d'adresse. Normalement, seule la box Internet répond, et sur le **port Internet**. Si un serveur répond sur un port interne (contrôleur de domaine, ancien routeur, appareil pirate), il faut le régler d'abord.
2. **Activer sur le pare-feu.** La plage proposée est l'enveloppe des adresses vues, sans le pare-feu ni la passerelle : c'est en pratique la plage de la box Internet. Avec « Reprendre les adresses déjà données », les adresses vues depuis moins de 24 h dans la plage sont recopiées comme baux, et chaque machine garde la sienne au renouvellement.
   - Si la box Internet répond encore, le pare-feu ne démarre pas : il passe **« en attente »**. Le démon de veille refait la sonde toutes les 20 s et démarre le DHCP dès que **plus personne** ne répond. L'attente est abandonnée au bout de 24 h, avec une alerte.
   - Si un serveur **interne** ou déclaré (`SERVEURS_DHCP`) répond : **refus**, jamais d'attente.
3. **Couper le DHCP de la box Internet** (procédures ci-dessous). Les machines gardent leur adresse pendant la bascule : un bail dure en général plusieurs heures. Les machines qui arrivent pendant les 20 secondes au plus de l'intervalle attendent simplement. Ensuite, « Chercher les serveurs DHCP » doit répondre « aucun autre serveur ».

Pour revenir en arrière : réactiver le DHCP de la box Internet, **puis** « Couper le DHCP » sur la page. La case de confirmation le rappelle.

Si la box Internet se remet à distribuer des adresses (remise à zéro, mise à jour du fournisseur), la veille le voit et lève l'alerte critique « deux serveurs DHCP ». Le DHCP du pare-feu **n'est pas arrêté** automatiquement : c'est à l'administrateur de couper celui de la box Internet.

### Procédures par box (les menus changent selon le modèle et la version)

- **Freebox** (Freebox OS, `mafreebox.freebox.fr`) : Paramètres de la Freebox › mode avancé › **DHCP** › décocher « Activer le serveur DHCP ». Sur Freebox Delta / Pop / Ultra, l'emplacement est le même, mais le libellé peut différer selon le modèle.
- **Livebox** (`192.168.1.1`, mot de passe administrateur au dos ou dans l'application) : Paramètres avancés › Réseau › **DHCP** › désactiver le serveur DHCP. Sur certaines Livebox, ce choix est caché ou demande l'application « Ma Livebox » : selon le modèle.
- **Bbox** (`192.168.1.254` ou `mabbox.bytel.fr`) : Ma Bbox › Réseau local (ou Services de la Box) › **DHCP** › désactiver. Selon le modèle.
- **SFR Box** (`192.168.1.1`) : Réseau › **DHCP** › désactiver le serveur DHCP. Selon le modèle et le firmware.
- **Box ou routeur générique** : rubrique « Réseau local », « LAN » ou « DHCP » › option « Serveur DHCP » › désactivé. **Ne pas** changer l'adresse de la box elle-même : elle reste la passerelle (`PASSERELLE`).

Prudence générale :

- Noter la plage de la box Internet **avant** de la couper.
- Garder une machine à adresse fixe connue (ou le câble de la box Internet à portée) pour revenir en arrière.
- Certaines box (TV, téléphonie) ont besoin de leur propre DHCP pour leurs décodeurs. Si le décodeur TV ne marche plus, réactiver le DHCP de la box Internet et couper celui du pare-feu.

## 4. Détections (démon de veille `ianpf-adresses`)

La veille est passive : un filtre noyau ne fait monter que l'ARP et les réponses DHCP, et jamais le flux vidéo.

- **Conflit d'adresse** : deux adresses matérielles annoncent la même IP en ARP, à moins de 120 s d'écart. Alerte critique : « 10.99.0.23 est utilisée en même temps par PC-COMPTA-02 (Dell) et Imprimante Accueil (HP) ». Limite : un équipement en VRRP/CARP ou un proxy ARP légitime peut la déclencher.
- **Serveur DHCP pirate** : une réponse DHCP (offre, accusé ou refus) arrive par un port **interne** d'un appareil qui n'est ni le pare-feu ni déclaré dans `SERVEURS_DHCP`. Le pare-feu bloque déjà ces réponses (`ianpf-pare-feu`, « faux serveur DHCP ») ; l'alerte en clair donne le nom, l'adresse matérielle et le port. Elle est envoyée aussi par courriel ou ntfy si c'est réglé.
- **Deux serveurs DHCP** : le DHCP du pare-feu est actif et la box Internet répond encore sur le port Internet.
- **Adresses fixes** (DHCP du pare-feu actif) : une machine vue depuis moins d'une heure, sans bail ni réservation. Hors de la plage, c'est un simple conseil (« réservez-la pour la retrouver par son nom »). **Dans** la plage, c'est « important » (risque de conflit). dnsmasq vérifie aussi par ping qu'une adresse est libre avant de la donner.
- Anti-avalanche : une même alerte au plus une fois par heure, et 20 alertes au plus en 10 min. La table ARP de la veille est plafonnée (8192 adresses).

## 5. Zones, ports et VLAN

En mode pont, chaque port physique (`PORT_LAN`, `PORT_CAM`, `PORT_SRV`) est une zone :

- **Renommer une zone** : le nom est un simple libellé. Il est écrit dans `reseau.json` si la zone y existe, sinon dans `adresses.json`.
- **Changer l'affectation** (mode avancé, code à 6 chiffres) : le pare-feu écrit les clés `PORT_*` par `ecrire_conf`, puis recharge `ianpf-pare-feu`. **En cas d'échec, l'ancienne affectation est remise** et le pare-feu rechargé. Le port Internet ne se change **jamais** ici (risque de couper l'accès). La page du pare-feu reste joignable depuis tous les ports internes.
- En mode routeur, les zones (port, VLAN, réseau) se règlent dans la page du routeur. Ici, elles sont seulement affichées, avec leur DHCP.

**VLAN 802.1Q (évaluation honnête).** Le pont rejette aujourd'hui toute trame étiquetée (`ether type { 0x8100, 0x88a8 } drop`), sinon elle contournerait tout le filtrage par port. Les gérer en mode pont demanderait :

1. un pont « VLAN-aware » (`vlan_filtering 1`) avec des ports trunk et des ports d'accès ;
2. le repère de zone posé par VLAN et non plus par port (`meta mark` selon `vlan id`), dans **toutes** les règles nftables (zones, anti-usurpation, `src_lien`) ;
3. l'apprentissage anti-usurpation et l'inventaire par couple (port, VLAN) ;
4. une interface du pare-feu par VLAN pour le DHCP et le DNS, donc une adresse par VLAN, donc… un routeur.

C'est un changement profond du pont, **pas bricolé ici**. Il est prévu avec le **mode routeur** (`zones[].vlan` dans `reseau.json`). Côté DHCP, c'est déjà prêt : l'interface d'une zone VLAN est `port.vlan`, avec une plage par zone (convention à garder alignée avec le cœur routeur, dans `interface_zone()` de `agent/ianpf_adresses.py`).

## 6. Import / export CSV

- **Format** : `adresse_materielle;adresse_ip;nom;zone`, en UTF-8 avec BOM (Excel). La virgule est acceptée à l'import, ainsi que les en-têtes `mac`, `ip` et `name`.
- **Tout ou rien.** Rien n'est appliqué si une seule ligne a un défaut : adresse matérielle invalide, IP hors réseau, déjà réservée ou utilisée, nom refusé, doublon, caractère de contrôle, mauvais nombre de colonnes. Plus de 1024 lignes refusées. Les erreurs sont rendues ligne par ligne.
- **Aucune formule exécutable.** Un nom ne peut pas commencer par `= + - @`. À l'export, toute cellule commençant par `= + - @`, une tabulation ou un retour est préfixée d'une apostrophe, retirée à l'import (l'aller-retour reste identique).
- Le formulaire de l'interface est limité à 20 ko (environ 300 lignes). Le choix d'un fichier recopie son contenu dans la zone de texte (`ui/statique/adresses.js`) ; sans script, on colle le texte.
- Chaque export est journalisé (il contient des adresses matérielles et des noms).

## 7. RGPD et matériel

**RGPD :**

- Les noms et réservations sont des **décisions de l'administrateur**, gardées jusqu'à leur suppression.
- Un nom sans réservation d'un appareil absent depuis `NOMS_JOURS` jours (365 par défaut, de 30 à 3650) est effacé.
- Les détections sont gardées 7 jours, le journal des événements 30 jours (purge existante).
- dnsmasq est en `quiet-dhcp`.
- Conseil affiché : nommer les machines par leur rôle (« PC-COMPTA-02 ») plutôt que par le nom d'une personne.
- Aucune donnée ne sort du pare-feu. Le CSV est téléchargé par l'administrateur seul.

**Matériel modeste :**

- dnsmasq : quelques Mo de mémoire, aucun calcul notable.
- Veille : 1 processus Python. Elle reçoit seulement l'ARP et les réponses DHCP, grâce à un filtre noyau (BPF). Elle fait un tour par minute et, uniquement quand le relais est armé, une sonde de 5 s toutes les 20 s.
- Aucune carte graphique n'est nécessaire.

## 8. Intégration : lignes exactes (fichiers que ce chantier n'a PAS modifiés)

### 8.1 `install.sh`

**Paquet** (ligne `apt-get install` des paquets requis) : ajouter `dnsmasq-base`. **Ne pas** installer le paquet `dnsmasq`, qui lance un service DNS sur le port 53.

**Section « 2/7 Fichiers »**, après la création de l'utilisateur `ianpf-ui` :

```bash
# DHCP de la box (désactivé par défaut) : utilisateur sans droit, dossier des baux à lui seul
id ianpf-dhcp >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-dhcp
install -d -o ianpf-dhcp -g ianpf-dhcp -m 0750 /var/lib/ianpf-dhcp
```

**AppArmor d'Unbound** : dans le bloc `/etc/apparmor.d/local/usr.sbin.unbound` (vers la ligne 171), ajouter :

```
  /etc/ianpf/unbound-noms-locaux.conf r,
```

**Unités** (après `ianpf-inventaire.service`) :

```bash
cat > $UNITS/ianpf-dhcp.service <<EOF
[Unit]
Description=IA-N Pare-feu - serveur DHCP de la box (dnsmasq, DHCP seul, desactive par defaut)
After=ianpf-pare-feu.service ianpf-unbound.service
$DEP
ConditionPathExists=/var/lib/ianpf-dhcp/actif
[Service]
$NSOPT
ExecStartPre=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_adresses.py --avant-demarrage
ExecStartPre=/usr/sbin/dnsmasq --test --conf-file=/etc/ianpf/dnsmasq-ianpf.conf
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/ianpf/dnsmasq-ianpf.conf
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=5
RuntimeDirectory=ianpf-dhcp
MemoryMax=64M
TasksMax=8
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/ianpf-dhcp /var/lib/ianpf /etc/ianpf
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
# CAP_DAC_OVERRIDE / CAP_CHOWN : ExecStartPre (root) régénère la configuration et écrit dans /var/lib/ianpf-dhcp
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_OVERRIDE
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX AF_PACKET
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-adresses.service <<EOF
[Unit]
Description=IA-N Pare-feu - veille des adresses (conflits, DHCP pirate, relais DHCP, noms locaux)
After=ianpf-pare-feu.service ianpf-inventaire.service
$DEP
[Service]
$NSOPT
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_adresses.py --veille
Restart=always
RestartSec=5
Nice=10
MemoryMax=96M
CPUQuota=20%
TasksMax=16
$DURCI
ReadWritePaths=/var/lib/ianpf-dhcp
PrivateDevices=yes
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_ADMIN CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
RestrictAddressFamilies=AF_PACKET AF_NETLINK AF_UNIX AF_INET AF_INET6
[Install]
WantedBy=multi-user.target
EOF
```

**Unité `ianpf-action`** : ajouter `ReadWritePaths=-/var/lib/ianpf-dhcp`. Elle écrit les réservations pour dnsmasq et le marqueur ; `/etc/ianpf` et `/var/lib/ianpf` sont déjà accessibles.

**Démarrage** : dans `LISTE=…` (ligne « 7/7 »), ajouter `ianpf-adresses ianpf-dhcp`. Sans le marqueur `actif`, `ianpf-dhcp` est simplement ignoré (condition non remplie, pas d'échec).

**`bin/ianpf-desinstaller`** : retirer `ianpf-dhcp` et `ianpf-adresses`, `/var/lib/ianpf-dhcp`, `/etc/ianpf/dnsmasq-ianpf.conf`, `/etc/ianpf/unbound-noms-locaux.conf` et l'utilisateur `ianpf-dhcp`. **Rappeler de réactiver le DHCP de la box Internet** si celui du pare-feu était actif.

### 8.2 `etc/unbound-ianpf.conf`

Juste **avant** la ligne `rpz:`, encore dans la section `server:` :

```
  # noms locaux <nom>.lan (générés par agent/ianpf_adresses.py) ; motif : aucun échec si le fichier n'existe pas encore
  include: "/etc/ianpf/unbound-noms-locaux*.conf"
```

Le fichier généré commence lui-même par `server:`, il est donc correct à cet endroit. Les changements sont pris en compte par `systemctl try-restart ianpf-unbound`, comme `ianpf-listes` : immédiat pour une action de l'administrateur, au plus une fois par minute pour la veille.

### 8.3 `agent/ianpf_action.py`

Après la section « réseau : isoler, libérer… » :

```python
# ------------------------------------------------------------------ adresses IP (agent/ianpf_adresses.py)
_ADR = {}


def adresses_mod():
    with VERROU_INV:
        if "m" not in _ADR:
            import ianpf_adresses
            ianpf_adresses.charger_textes()
            _ADR["m"] = ianpf_adresses
        return _ADR["m"]


def a_adresses(p):
    """Opérations de la page « Adresses IP » : liste fermée OPS de ianpf_adresses, chaque paramètre revalidé là-bas."""
    op = texte(p, "op", 24)
    m = adresses_mod()
    if op not in m.OPS:
        raise Refus("parametre")
    try:
        return m.action(op, {k: v for k, v in p.items() if k not in ("op", "session")})
    except m.Refus as e:
        raise Refus(e.code)


def a_renommer(p):
    """Nom lisible d'une machine (noms.json) : même code que la page Adresses IP (noms DNS régénérés)."""
    m = adresses_mod()
    try:
        return m.action("renommer", {"mac": p.get("mac", ""), "nom": p.get("nom", "")})
    except m.Refus as e:
        raise Refus(e.code)
```

Dans `ACTIONS`, ligne « réseau » :

```python
    "adresses": a_adresses, "renommer": a_renommer,
```

Dans `SENSIBLES` (code à 6 chiffres) :

```python
    "adresses": lambda p: p.get("op") in ("reserver", "supprimer", "importer", "zone_ports",
                                          "dhcp_regler", "dhcp_activer", "dhcp_desactiver"),
    "renommer": None,
```

Dans `SILENCIEUSES` : ajouter `"adresses"`. Chaque changement écrit déjà sa propre ligne au journal ; sans cela, chaque affichage de la page produirait une ligne.

Dans `LECTURES` (lecture de `noms.json` par l'interface refondue, `_json_box("noms")`), si elle n'y est pas déjà :

```python
    "noms": ("/var/lib/ianpf/noms.json", 1_000_000, False),
```

**Sensibilité des opérations :**

- **Sans code** : lecture (`etat`), recherche des serveurs (`sonder`), export, renommer une zone.
- **Avec code** : tout ce qui change l'attribution des adresses ou le pare-feu (`reserver`, `supprimer`, `importer`, `zone_ports`, `dhcp_*`), ainsi que `renommer`, comme dans l'interface refondue (`/machine/renommer`).

Isoler et Libérer réutilisent les actions existantes (`liberer` est déjà sensible).

### 8.4 `ui/ianpf_ui.py` (refonte)

- `GROUPES_MENU` : groupe `"reseau"`, ajouter `"/adresses"`, par exemple `("reseau", ("/appareils", "/adresses", "/postes", "/vpn"))`. Les modules ne déclarent pas encore leur groupe. `ui/modules/adresses.py` porte `GROUPE = "reseau"` et `ICONE = "reseau"`, prêts si la refonte les lit.
- `ICONES_MENU` : `"/adresses": "reseau"`.
- `PAGES_RETOUR` : ajouter `"adresses"`, pour que « Annuler » sur `/confirmer` ramène à la page.

### 8.5 `outils/construire-version.sh` (SBOM)

Dans la liste des dépendances (bloc `EOF`, avant `samba`) :

```
dnsmasq-base	GPL-2.0-only OR GPL-3.0-only	requis	serveur DHCP de la box (DHCP seul, port=0), désactivé par défaut
```

### 8.6 `bin/ianpf-pare-feu` : machine isolée (en place depuis le durcissement du 07/12)

Une machine **isolée** (quarantaine par adresse matérielle `quarantaine_mac`, ou par IP seule `quarantaine`)
n'atteint **plus** l'interface d'administration 8443 ni SSH 22 : elle est présumée compromise. Ce qu'elle peut
encore joindre, et seulement sur l'adresse du pare-feu :

- la **page d'information** : `http://BOX_IP/` est redirigé (chaîne `inet ianpf page_isolee`, repère `0x200`)
  vers `PAGE_ISOLEE_PORT` (**8090** par défaut, réglage `PAGE_ISOLEE_PORT` de `ianpf.conf`), servie par le
  service sans droits `ianpf-blocage`. Texte générique (ni motif, ni adresse), dans la langue du navigateur
  (`Accept-Language`) parmi les 24 langues de l'UE, sinon celle de l'interface (`LANGUE`), sinon l'anglais ;
- le ping, l'ARP pour **sa propre** adresse, les battements d'un poste Windows (`POSTES_PORT`) ;
- le **renouvellement de son bail DHCP** auprès du pare-feu (s'il tient le DHCP), dans la chaîne `entree` :

```
    ether saddr @quarantaine_mac ip daddr { 255.255.255.255, $BOX_IP } udp sport 68 udp dport 67 accept
```

En mode routeur, `ianpf-reseau nft` produit les mêmes règles (adresses du pare-feu dans chaque zone). Côté
pare-feu, rien d'autre :

- la chaîne `box` accepte `udp dport { 67, 68 }` depuis les ports internes ; le repère `0x200` n'y ouvre que
  `PAGE_ISOLEE_PORT` (tout le reste vers la box est refusé pour une machine isolée) ;
- sa demande DHCP n'est **jamais relayée** vers les autres ports (chaîne `sortie`) : si le DHCP est tenu par la
  box Internet (mode pont, défaut), la machine isolée garde son adresse jusqu'à la fin de son bail, sans plus ;
- les réponses du pare-feu ne passent pas par les gardes « faux serveur DHCP » (elles sont émises par le
  pare-feu) ; les réponses DHCP venant d'un port interne restent bloquées.

## 9. Preuve sur le banc : `banc/preuve-adresses.sh`

```
sudo /opt/ianpf/banc/preuve-adresses.sh      # résultats : /var/lib/ianpf/preuve-adresses.md
```

| # | Essai |
|---|---|
| D0 | Prérequis : `dnsmasq-base`, utilisateur et unité d'essai si l'installation ne les a pas encore. |
| D1 | Sonde sur le banc : aucun autre serveur ne répond. |
| D2, D2b | Activation : service actif, rien n'écoute sur le port 53. |
| D3, D3b | Un client neuf (espace de noms relié au commutateur des PC) obtient un bail **dans la plage**, avec la passerelle 10.99.0.254 et le DNS 10.99.0.1. |
| D4 | Réservation respectée deux fois de suite. |
| D5, D6, D6b | `dig poste-essai.lan @10.99.0.1`, nom donné à une machine en bail, résolution inverse. |
| D7, D7b | dnsmasq pirate lancé sur `rp-pc2`, nommé « PC2 Banc » : alerte critique **avec ce nom**, listé dans les détections. |
| D8, D8b | Activation **refusée** tant que le pirate répond (jamais armée, car il est interne) ; un `systemctl start` forcé est refusé par `ExecStartPre`. |
| D9 | Deux espaces de noms prennent 10.99.0.77 : alerte « conflit » avec le nom lisible. |
| D10 | Export, effacement, import, export : fichiers **identiques**. |
| D11, D11b | Une formule `=HYPERLINK` est refusée, et aucune cellule exportée ne commence par `= + - @`. |

À la fin, tout est remis en état : DHCP coupé, fichiers rendus, espaces de noms d'essai, unité, utilisateur, modèle Unbound et règle AppArmor d'essai retirés.

## 10. Ce qui reste NON prouvé

- **Rien n'a encore tourné sur le banc.** Le serveur de test n'est pas accessible depuis ce chantier. Ont été vérifiés : `py_compile`, `bash -n`, 49 vérifications unitaires locales (validation, plages, réservations, génération dnsmasq et Unbound, aller-retour CSV, analyse de trames DHCP hostiles, détections pirate et conflit) et le rendu de la page en français, allemand et irlandais, dans les deux modes.
- Le **filtre BPF** de la veille n'a jamais été chargé dans un noyau.
- La **sonde** n'a jamais été émise : `AF_PACKET`, réponses en diffusion, vue des ports avant le pare-feu.
- dnsmasq sous **utilisateur dédié et unité durcie** (capacités suffisantes, écriture des baux après abandon de root).
- La **relance d'Unbound** avec l'`include` en motif et la règle AppArmor.
- Le **mode routeur** n'est vérifié que par la génération de configuration (une plage par zone, `port.vlan`). Le cœur routeur n'existe pas encore : la convention `port.vlan` est à confirmer avec lui.
- Le **relais armé** face à une vraie box Internet : le banc n'a pas de DHCP côté « Freebox » simulée. On pourrait l'essayer en lançant un dnsmasq dans `rp-fai`.
- La **sonde** contre la box Internet réelle d'un client : on suppose que la box honore le drapeau « réponse en diffusion » ; sinon, la réponse vers l'adresse du pont est vue quand même.
- Les **procédures** Freebox, Livebox, Bbox et SFR : non essayées sur chaque modèle (« selon le modèle »).
- L'**affectation des ports** (`zone_ports`) avec rechargement réel du pare-feu et retour arrière.
- L'**affichage** de la page dans un navigateur : le rendu HTML a été vérifié, mais pas la mise en page visuelle.
