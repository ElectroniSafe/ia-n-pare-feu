# Intégration — inventaire automatique du réseau

Fichiers livrés (aucun fichier existant modifié) :

| Fichier | Rôle |
|---|---|
| `agent/ianpf_inventaire.py` | démon passif + actions (zone objets, vérification du mot de passe d'usine) |
| `ui/modules/appareils.py` | page `/appareils` (chargée toute seule par la section « modules » de l'interface) |
| `ui/gabarits/appareils.html` | gabarit (hérite de `base.html`, sans script ni style en ligne) |
| `ui/langues/appareils/<code>.json` | 24 langues de l'UE, 76 clés identiques partout |
| `banc/preuve-inventaire.sh` | preuves sur le banc (tableau Markdown, 23 essais) |

Les trois blocs ci-dessous sont à appliquer **dans cet ordre**, puis `sudo ./install.sh --banc` (sur le banc) et `sudo /opt/ianpf/banc/preuve-inventaire.sh`.

---

## 1. `install.sh`

**a) Paquet** — ajouter `ieee-data` (base IEEE des fabricants, hors ligne) à la liste de l'étape 1/7 :

```bash
  python3-jinja2 jq curl qrencode openssl wireguard-tools inotify-tools tcpdump bridge-utils dnsutils ieee-data >/dev/null
```

Rien d'autre pour les fichiers : `cp -r agent ui banc`, `chmod 644 agent/*.py` et `chmod +x banc/*.sh` les couvrent déjà.

**b) Unité systemd durcie** — à placer **après** la création de `ianpf-ia.service` (la variable `$DURCI` doit déjà exister) :

```bash
cat > $UNITS/ianpf-inventaire.service <<EOF
[Unit]
Description=IA-N Pare-feu - inventaire passif du reseau (ARP, DHCP, table du pont)
After=ianpf-pare-feu.service
$DEP
[Service]
$NSOPT
ExecStart=/usr/bin/python3 /opt/ianpf/agent/ianpf_inventaire.py
Restart=always
RestartSec=5
Nice=10
MemoryMax=96M
CPUQuota=25%
TasksMax=16
$DURCI
PrivateDevices=yes
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_ADMIN
RestrictAddressFamilies=AF_PACKET AF_NETLINK AF_UNIX AF_INET AF_INET6
[Install]
WantedBy=multi-user.target
EOF
```

- `CAP_NET_RAW` : écoute AF_PACKET ; `CAP_NET_ADMIN` : `nft`, `conntrack` ; `CAP_SYS_ADMIN` : `ip netns exec` sur le banc (inutile en production, mais sans effet de bord).
- `$DURCI` donne `ProtectSystem=strict` + `ReadWritePaths=/etc/ianpf /var/lib/ianpf /run` : le démon n'écrit que `/var/lib/ianpf/inventaire.json`.

**c) Démarrage** — ajouter `ianpf-inventaire` à `LISTE`, juste après `ianpf-agent` :

```bash
LISTE="ianpf-pare-feu ianpf-vpn ianpf-unbound ianpf-suricata ianpf-agent ianpf-inventaire ianpf-ui ianpf-ia clamav-daemon redis-server rspamd postfix crowdsec ianpf-listes.timer"
```

**d) Réglage facultatif** — `etc/ianpf.conf` (lu seulement par Python, le chargeur bash l'ignore sans erreur) :

```bash
# Inventaire : un appareil absent depuis N jours est effacé (RGPD, 1 à 365, 30 par défaut)
INVENTAIRE_JOURS=30
```

---

## 2. Pare-feu (`bin/ianpf-pare-feu`)

Repère choisi : **bit 0x100** (« émis par un objet »). Il ne touche pas aux repères de port 0x10-0x4f : les règles `meta mark & 0xf0` existantes restent justes.

**a) Table `bridge ianpf`, liste des ensembles** (après `set ip_port …`) :

```nft
  # zone « objets » : objets connectés privés d'Internet (adresses matérielles, posées par l'inventaire)
  set objets { type ether_addr; }
```

**b) Chaîne `entree`, juste APRÈS les 4 lignes `iifname "$PORT_…" meta mark set 0x…`** (elles écrasent le repère, la nôtre doit venir après) :

```nft
    ether saddr @objets meta mark set meta mark or 0x100
```

**c) Chaîne `sortie`, juste après `ether daddr @quarantaine_mac ether type != arp counter drop`** (filtrage au niveau 2 : couvre aussi IPv6 et n'importe quel protocole) :

```nft
    # zone « objets » : pas d'Internet ; seuls ARP et le DHCP de la box opérateur passent
    ether saddr @objets oifname "$PORT_WAN" ether type arp accept
    ether saddr @objets oifname "$PORT_WAN" meta l4proto udp th sport 68 th dport 67 accept
    ether saddr @objets oifname "$PORT_WAN" counter drop
    ether daddr @objets iifname "$PORT_WAN" ether type arp accept
    ether daddr @objets iifname "$PORT_WAN" meta l4proto udp th sport 67 th dport 68 accept
    ether daddr @objets iifname "$PORT_WAN" counter drop
```

Le DNS reste permis **vers le pare-feu** : il est intercepté par `dns_redir` (prérouting) et ne passe jamais par `sortie`.

**d) Table `inet ianpf`, chaîne `filtre`, juste APRÈS `ct state established,related accept`** :

```nft
    # zone « objets » : aucune connexion NOUVELLE vers les PC (les PC et les serveurs peuvent le joindre)
    meta mark & 0x10f == 0x102 counter drop
```

**e) Fin du script, après la ligne `IANPF_REAPPLIQUER=1 python3 … ianpf_commun.py` :**

```bash
# zone « objets » (l'ensemble vient d'être recréé vide)
python3 /opt/ianpf/agent/ianpf_inventaire.py --reappliquer >/dev/null || true
```

Le démon vérifie aussi l'ensemble toutes les 60 s et remet les éléments manquants.

**f) Heure (facultatif, à décider)** — le pare-feu accepte déjà `udp 123` en entrée, mais **aucun serveur NTP n'est installé** par `install.sh`. Pour que « l'heure vers le pare-feu » fonctionne : installer `chrony` avec `allow $BOX_RESEAU` (et, sur le banc, le placer dans l'espace réseau comme `rspamd`). Pour servir aussi les objets réglés sur `pool.ntp.org`, ajouter dans `entree` (avant `jump dns_redir`) et dans `inet ianpf` :

```nft
    ether saddr @objets meta l4proto udp th dport 123 meta pkttype set host ether daddr set $BRMAC
```
```nft
  chain dnat_ntp {
    type nat hook prerouting priority dstnat; policy accept;
    meta mark & 0x100 == 0x100 meta l4proto udp th dport 123 redirect to :123
  }
```

---

## 3. Interface

- **Rien à brancher** : `ui/modules/appareils.py` est chargé par la boucle « modules » ; le menu « Appareils » apparaît ; les traductions de `ui/langues/appareils/` sont fusionnées par `langues()`.
- **Compteur du tableau de bord** (`ui/ianpf_ui.py`, fonction `tableau`) : les nouveaux types d'événements ne sont pas des menaces bloquées. Remplacer
  ```python
  e["type"] not in ("demarrage", "liberation", "admin")
  ```
  par
  ```python
  e["type"] not in ("demarrage", "liberation", "admin", "inventaire", "inventaire-conseil", "inventaire-etat", "objets", "mot-de-passe-verif")
  ```
  Sans ce changement, un nouvel appareil (gravité « important ») gonfle « bloquées 24 h » et passe le feu à l'orange pendant 24 h.
  `inventaire-saturation` (critique) et `mot-de-passe` (critique, mot de passe d'usine trouvé) restent volontairement comptés.
- **Types d'événements écrits** :

  | Type | Gravité | Clé | Sens |
  |---|---|---|---|
  | `inventaire` | important | `inv.msg.nouveau` | nouvel appareil, et RIEN d'autre |
  | `inventaire-conseil` | info | `inv.msg.conseil` | caméra hors du port caméras |
  | `inventaire-etat` | info | `inv.msg.initial`, `inv.msg.purge` | démarrage, purge RGPD |
  | `inventaire-saturation` | important / critique | `inv.msg.trop`, `inv.msg.saturation` | trop de signalements / avalanche d'adresses sur un port |
  | `objets` | info | `inv.msg.objets_mis`, `inv.msg.objets_retire` | décision de l'administrateur |
  | `mot-de-passe` | critique | `inv.msg.mdp_trouve` | mot de passe d'usine trouvé, et RIEN d'autre |
  | `mot-de-passe-verif` | info | `inv.msg.mdp_lance`, `mdp_aucun`, `mdp_impossible` | vérification demandée / sans résultat |
- **Pastille orange (facultatif)** : la feuille n'a que `.pastille.vert` / `.rouge` ; la page utilise donc l'étiquette ambre `.etiquette.g-important`. Pour une pastille : `.pastille.orange{background:var(--ambre)}` dans `style.css`.
- La vérification du mot de passe est lancée par l'interface en tâche de fond : `ip netns exec <NETNS> python3 /opt/ianpf/agent/ianpf_inventaire.py --verifier-mdp IP MAC` (même mécanisme que `C.nft`, déjà autorisé par le bac à sable de `ianpf-ui`).

---

## 4. Points d'attention

- **Zone objets et commutateur partagé** : un objet branché sur le **même commutateur** que les PC (derrière `PORT_LAN`) parle aux PC sans passer par le pare-feu. La zone objets lui coupe Internet, pas ce trafic local. Le conseil à donner : brancher les objets sur un port distinct.
- **Premier démarrage** : ce qui est déjà dans la table du pont est « connu » (un seul événement résumé) ; tout appareil vu ensuite produit un événement « important » et reste orange 7 jours.
- **Port non déclaré** (comme `rp-nouv` du banc) : zone « Port non classé ».
- **Adresses aléatoires** (téléphones) : pas de fabricant, affichées « Adresse masquée » ; un téléphone qui change d'adresse apparaît comme nouvel appareil.
- **Avalanche de fausses adresses** : au-delà de **64 adresses nouvelles en 10 min sur un même port**, les suivantes sont comptées sans être enregistrées et un événement **critique** `inventaire-saturation` est écrit (au plus un par port et par 10 min) ; un vrai appareil sur un autre port reste vu. Plafond global : 2048 appareils, 20 signalements « nouvel appareil » par 10 min.
- **Entrées fantômes** : une adresse vue **une seule fois** et jamais confirmée (ni par DHCP, ni présente dans la table du pont au-delà de son délai d'oubli de 300 s) est effacée au bout d'**1 h**.
- **Usure du disque** : `inventaire.json` est écrit **au plus toutes les 30 s** ; seul un vrai nouvel appareil déclenche une écriture rapide (au plus toutes les 2 s, bornée par le plafond par port).
- **Format du fichier (version 2)** : `appareils` = données d'observation (purgées) ; `objets` = décisions de l'administrateur (adresse matérielle, date, auteur), **gardées indéfiniment**. Un objet absent 30 jours perd ses données mais **reste dans la zone** ; la page l'affiche « Appareil absent » avec le bouton « Retirer ». L'ancien format (drapeau `objets` dans l'appareil) est relu et converti.
- **Vérification du mot de passe** : HTTP **port 80 seulement**, Basic ou Digest (MD5 / SHA-256) ; une page de connexion par formulaire ou en HTTPS seul donne « vérification impossible ». Les micrologiciels vulnérables ne sont **pas** recherchés (dit sur la page). Refus si l'adresse n'est pas dans `BOX_RESEAU`, est dans le VPN `10.98.0.0/24`, ou est protégée (pare-feu, passerelle, liste blanche, DNS internes) ; refus aussi (résultat « refusée ») si la **table des voisins** du pare-feu ne confirme pas le couple IP / adresse matérielle.
- **Banc** : `preuve-inventaire.sh` laisse dans l'inventaire les appareils d'essai (`44:19:b6:…`) ; ils sont purgés après 30 jours ou en effaçant `/var/lib/ianpf/inventaire.json`.

## 5. RGPD

- **Données** : adresse matérielle, IP, nom d'hôte DHCP (peut contenir un prénom, ex. « iPhone-de-Marie » : donnée personnelle), fabricant, port, dates de vue. **Finalité** : sécurité du système d'information (art. 6.1.f, intérêt légitime ; art. 32). **Minimisation** : aucune capture de contenu, seules ARP et DHCP montent du noyau, aucun balayage actif, nom limité à 63 caractères sûrs.
- **Conservation** : données d'observation effacées après `INVENTAIRE_JOURS` (30 j par défaut), journalisé ; entrées fantômes après 1 h. Seule la décision « zone objets » (adresse matérielle + choix de l'administrateur) est gardée sans limite : c'est une mesure de sécurité décidée par le responsable, sans IP ni nom, retirable à tout moment. Les **événements** (`evenements.jsonl`) reprennent adresse et nom : ce fichier est dans `/var/lib/ianpf`, **hors** de `logrotate-ianpf` (qui ne couvre que `/var/log/ianpf`) ; sa durée doit être bornée (point commun à tous les modules).
- **Mot de passe d'usine** : uniquement sur demande de l'administrateur, appareil par appareil, tracé (`auteur=administrateur`) ; le mot de passe n'est écrit nulle part, seul le compte (« admin » / « root ») est gardé.
- **À mettre à jour** : registre des traitements (art. 30) et AIPD (art. 35) — nouveau traitement « inventaire du réseau ».

## 6. Matériel

- **Modeste (Celeron, 8 Go, sans GPU)** : un seul fil, filtre BPF dans le noyau (le flux vidéo ne remonte jamais dans Python), table du pont lue toutes les 60 s, base IEEE lue à la demande (pas chargée en mémoire), fichier ≤ ~1 Mo. Mesuré hors ligne : ~55 000 trames/s analysées en Python pur ; `MemoryMax=96M`, `CPUQuota=25%`.
- **Puissant** : même code, rien à régler.
