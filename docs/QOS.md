# QoS — priorité de bande passante (anti-engorgement CAKE + priorités)

*Document de travail interne, 7 décembre 2026. Rien n'est publié. Brique « QoS » de la priorité n° 1 de [PARITE-SOPHOS.md](PARITE-SOPHOS.md) (§ 4).*

## 1. Ce que ça fait

- **Anti-engorgement (« bufferbloat »)** : quand quelqu'un envoie ou reçoit à pleine vitesse (sauvegarde, mise à jour, gros fichier), la latence de tout le bureau s'envole parce que la file d'attente se forme dans le modem de l'opérateur, qui la laisse grossir. Le pare-feu règle le débit à **90 %** (réglable de 50 à 100 %) du débit de l'abonnement : la file se forme alors **dans le pare-feu**, où CAKE la garde courte (quelques millisecondes), dans les deux sens.
- **Priorités** (4 classes « diffserv4 » de CAKE) : visio/téléphonie d'abord, puis l'interactif, puis le reste, puis les gros transferts. Aucune classe n'est jamais bloquée : une classe prioritaire n'a la priorité que jusqu'à un plafond (visio : un quart du débit ; interactif : la moitié), au-delà elle est servie comme le reste ; les gros transferts prennent tout le débit libre.
- **Équité** : à l'intérieur de chaque classe, partage équitable **par machine** puis par connexion (`dual-srchost` en montant, `dual-dsthost` en descendant) : un poste qui ouvre 50 connexions n'écrase pas les autres.

| Classe | Marque | Classe CAKE | Contenu par défaut |
|---|---|---|---|
| `visio` | 4 | Voice | Teams (UDP 3478-3481), Zoom (UDP 8801-8810, TCP 8801-8802), Meet (UDP 19302-19309), Webex (UDP 9000, 5004), SIP (5060-5061) ; RTP 10000-20000 facultatif ; DSCP EF, CS5-CS7, VA |
| `interactif` | 3 | Video | DNS, DoT, NTP, SSH, bureau à distance, prise en main (TeamViewer 5938, AnyDesk 7070, VNC 5900, Citrix 1494/2598), ping ; DSCP AF4x, AF3x, CS3, CS4 |
| `normal` | 2 | Best Effort | tout le reste |
| `gros` | 1 | Bulk | Optimisation de la distribution Windows (TCP 7680), sauvegardes (Veeam Cloud Connect 6180, Synology Hyper Backup 6281, Acronis 44445), FTP, rsync, BitTorrent ; DSCP CS1, LE |

Ordre de décision (le premier qui s'applique gagne) : **machine > zone > DSCP posé par le poste > destination > ports personnalisés > application connue > normal**.

## 2. Fonctionnement

```
          PC / caméras / serveurs                         Internet
                  │                                          ▲   │
   ┌──────────────┴───────── Pare-feu ─────────────────────┐ │   │
   │ forward : pare-feu (prio 0, 10) ─► inet ianpf_qos (prio 50) : classement   │
   │           une fois par connexion → ct mark bits 16-19 (masque 0x000f0000)  │
   │                                                                            │
   │ port WAN, sortie : clsact egress  ctinfo cpmark ─► CAKE racine (montant)  ─┼─► modem
   │ port WAN, entrée : clsact ingress ctinfo cpmark + mirred ─► ifbqN ─► CAKE ─┼─◄ modem
   │                                       (mode ingress, descendant)            │
   └────────────────────────────────────────────────────────────────────────────┘
```

- **Table nft séparée `inet ianpf_qos`** (chaîne `classer`, crochet `forward`, priorité 50 : après le filtrage du pare-feu, chaînes `filtre` 0 et `inspection` 10). Elle ne contient que `ct mark set`, `ip dscp set` / `ip6 dscp set` (option), `counter`, `jump` / `return`. **Jamais d'accept, de drop, de reject ni de queue** : elle ne peut rien laisser passer ni rien bloquer (vérifié par la preuve Q6). Elle survit aux rechargements du pare-feu (qui ne remplace que `bridge ianpf` et `inet ianpf`).
- **Marque de connexion** sur les bits 16-19 de `ct mark` : le pare-feu utilise les bits 0-8 de la marque de *paquet* (`meta mark`) et aucune marque de connexion ; aucun chevauchement.
- **tc `action ctinfo cpmark 0x000f0000`** recopie la marque de la connexion sur chaque paquet juste avant CAKE, dans les deux sens. En entrée (avant netfilter), `ctinfo` retrouve la connexion par son tuple, y compris derrière la traduction d'adresses du mode routeur. CAKE lit la marque (`fwmark 0x000f0000`) : valeur 1 à 4 → classe. Une connexion sans marque (avant activation, trafic du pare-feu lui-même) suit le DSCP, comme CAKE par défaut.
- **Classement par connexion** sur `ct original …` (adresse et port de *l'ouverture*), pas sur le paquet : une connexion déjà ouverte avant l'activation est classée correctement à son paquet suivant, dans un sens comme dans l'autre.
- **Gros transfert par volume** (option, désactivée par défaut) : une connexion « normale » qui dépasse N Mo passe en `gros` (comptage `ct bytes`, le pare-feu active `nf_conntrack_acct` dans son espace réseau).

### Mode pont (actuel) et mode routeur

| | Pont | Routeur |
|---|---|---|
| Interface Internet | `PORT_WAN` de `ianpf.conf` (lien unique `wan`) | chaque `wan[].port` de `reseau.json` ; PPPoE : interface PPP à indiquer (`liens[].interface`, ex. `ppp0`), sinon refus `interface_pppoe` |
| Zones | ports du pont `pc`, `cam`, `srv` reconnus par les marques du pare-feu (entrée 0x20/0x30/0x40, sortie 0x2/0x3/0x4) | réseaux `zones[].adresse` (`ct original ip saddr/daddr`) |
| Équité par machine | adresses du réseau local vues directement | option `nat` de CAKE (adresses d'avant la traduction) |
| Passerelle contrôlée après application | `PASSERELLE` | `wan[].passerelle` (si renseignée) |
| Interfaces ifb | `ifbq0` | `ifbq0`, `ifbq1` (double WAN) |

Le mode est lu à chaque application (`reseau.json` absent = pont). Un changement de mode doit être suivi d'un `systemctl reload ianpf-qos` (à câbler côté brique « routeur » : voir § 8.6).

## 3. Fichiers

| Fichier | Rôle |
|---|---|
| `bin/ianpf-qos` | `appliquer`, `retirer`, `etat`, `verifier`, `mesurer` ; charge les modules, verrou `flock` (une opération à la fois) |
| `agent/ianpf_qos.py` | validation, génération nft + tc, pose / retrait, retour arrière, statistiques, mesure, `action(p)` pour le service d'actions |
| `etc/qos.json` | modèle (→ `/opt/ianpf/etc-modeles/qos.json`) ; configuration réelle : `/etc/ianpf/qos.json` (root 600) |
| `ui/modules/qos.py`, `ui/gabarits/qos.html`, `ui/langues/qos/<code>.json` | page `/qos` (24 langues de l'UE) |
| `banc/preuve-qos.sh`, `banc/qos-flux.py` | preuve sur le banc et générateurs de trafic du banc |
| `/var/lib/ianpf/qos-etat.json` | état réel posé (actif, liens, débits, dernière erreur, retour arrière) |
| `/var/lib/ianpf/qos-applique.json` | dernière configuration posée avec succès (cible du retour arrière) |
| `/var/lib/ianpf/qos-mesure.json` | dernière mesure (remplacée à chaque mesure) |

### `qos.json`

```json
{
 "version": 1, "actif": false, "pourcentage": 90,
 "liens": [{"id": "wan", "montant_kbit": 0, "descendant_kbit": 0, "type_lien": "fibre", "interface": ""}],
 "filtre_ack": false, "priorites_dscp": true, "marquer_dscp": false, "nettoyer_dscp_entrant": true,
 "gros_transfert_mo": 0,
 "applications": ["teams", "zoom", "..."],
 "zones": {"cam": "gros"},
 "machines": [{"adresse": "192.168.1.20", "classe": "gros", "nom": "Serveur de sauvegarde"}],
 "ports_perso": [{"classe": "visio", "proto": "udp", "ports": "40000-40100", "nom": "Standard"}],
 "destinations": [{"classe": "gros", "reseau": "203.0.113.0/24", "nom": "Sauvegarde en ligne"}],
 "mesure": {"cible_debit": "", "cible_latence": ""}
}
```

- Débits en kbit/s ; `0` = ce sens n'est pas limité ; au moins un sens est exigé pour activer. Bornes : 128 kbit/s à 10 Gbit/s.
- `type_lien` → compensation d'encapsulation de CAKE : `fibre` (`ethernet`), `cable` (`docsis`), `vdsl` (`bridged-ptm`), `vdsl_pppoe` (`pppoe-ptm`), `adsl` (`conservative`), `brut` (aucune).
- `filtre_ack` → `ack-filter` en montant (liens très asymétriques). `nettoyer_dscp_entrant` → `wash` en descendant.
- Plafonds : 256 machines, 64 règles de ports (16 éléments chacune), 128 destinations, noms de 40 caractères (jamais recopiés dans les règles nft : seuls des identifiants validés y vont).
- Tout est **revalidé côté root** (`valider()`), quel que soit ce qu'envoie l'interface.

## 4. Sûreté de la pose

- **Sans coupure** : `tc qdisc replace` et remplacement de la table nft d'un bloc ; l'ifb est créée, montée et munie de son CAKE **avant** que le filtre de renvoi soit posé ; au retrait, le filtre de renvoi part **en premier**. Changer de qdisc vide seulement la file de l'ancienne (quelques paquets au plus, sous charge).
- **Contrôle avant** : `nft -c` (syntaxe) avant toute modification ; interfaces présentes.
- **Contrôle après** : CAKE présent sur chaque interface, ifb montée ; le pare-feu doit encore joindre sa passerelle s'il la joignait avant (le ping du pare-feu traverse les deux CAKE et l'ifb).
- **Retour arrière** : à la moindre erreur, tout est retiré puis la dernière configuration posée avec succès est reposée (sinon rien) ; l'état le dit (`retour_arriere`), un événement « important » est écrit ; l'action de l'interface remet aussi `qos.json` tel qu'il était.
- **Idempotent** : relancer `appliquer` avec la même configuration ne change rien (filtres supprimés puis reposés à la même priorité 7 : pas de doublon).
- **Nos filtres seulement** : `clsact` n'est retiré que s'il ne porte plus d'autre filtre que les nôtres ; la racine n'est retirée que si c'est un CAKE.
- **Configuration invalide** : refusée (code 2), rien n'est touché, l'état réel reste affiché.

## 5. Mesure (sur action de l'administrateur seulement)

Bouton « Mesurer maintenant » → unité passagère `ianpf-qos-mesure` (systemd-run) : 5 s de ping au repos, puis 10 s d'envoi et 10 s de réception à pleine vitesse (iperf3, 4 connexions) vers `cible_debit` si elle est réglée, avec un ping toutes les 0,2 s. Résultat : médianes, réponses perdues, débits, graphique (une barre par ping : bleu au repos, orange sous charge, rouge = perdue).

- **Aucune cible par défaut** : sans `cible_debit`, aucune charge n'est générée et rien ne part vers Internet. `cible_latence` vide = l'hôte de `cible_debit`, sinon la passerelle (mesure seulement locale, signalée comme telle).
- `cible_debit` : `iperf3:hôte[:port]` (iperf3 facultatif, BSD-3-Clause) ou `https://…` d'un gros fichier (réception seulement, curl).
- La mesure se fait depuis le pare-feu : elle traverse la QoS. Pour connaître le **débit brut** de l'abonnement, mesurer QoS désactivée, puis régler les débits.

## 6. Preuve sur le banc

`sudo /opt/ianpf/banc/preuve-qos.sh` → `/var/lib/ianpf/preuve-qos.md`. Lien simulé côté `rp-fai` : netem 5 ms + tbf 10 Mbit/s montant / 30 Mbit/s descendant avec un tampon de ~480 ms (comme un modem). Charges générées par `banc/qos-flux.py` (TCP plein débit, UDP cadencé avec écho), cibles dans 198.51.100.0/24. Configuration d'essai : débits 10 / 30 Mbit/s à 90 %, zone caméras en `gros`, machine 10.99.0.12 en `gros`, type de lien `brut`. Tout est remis en fin d'essai (`trap`) : `qos.json` d'origine, QoS d'origine, qdisc de `rp-fai`.

| # | Essai | Attendu |
|---|---|---|
| Q1 | latence au repos (ping + flux UDP normal) | référence |
| Q2 / Q3 | **sans QoS**, envoi puis réception saturés par un autre PC | latence ≥ repos + 100 ms (l'engorgement existe : le banc est valable) |
| Q4 | application pendant un ping continu à 20 paquets/s | code 0, ≤ 1 perdu sur 160 |
| Q5 | CAKE 9 Mbit/s en sortie, ifb + CAKE 27 Mbit/s `ingress`, renvoi, `ctinfo` | présents |
| Q6 | table `inet ianpf_qos` | présente, **0** accept / drop / reject / queue |
| Q7 | **avec QoS**, même envoi saturé | médiane ≤ repos + 30 ms, p95 ≤ repos + 60 ms |
| Q8 | **avec QoS**, même réception saturée | médiane ≤ repos + 50 ms |
| Q9 | visio UDP 3478 à 1,6 Mbit/s + 8 envois du **même** PC vers 7680 (`gros`) | pertes ≤ 2 %, p95 ≤ repos + 50 ms |
| Q10 | témoin : même flux sur un port non reconnu, envois en classe normale | ≥ 10 points de pertes de plus que Q9 |
| Q11 | compteurs CAKE et nft | classes visio et gros utilisées ; règles Teams, MAJ pair à pair, zone caméras, machine > 0 |
| Q12 | appliquer deux fois | identique, aucun doublon |
| Q13 | classe invalide « turbo » | refus (code 2), rien ne change |
| Q14 | panne simulée (`IANPF_QOS_ECHEC=apres_montant`, banc seulement) | retour à 9 Mbit/s, réseau joignable |
| Q15 / Q16 | mesure intégrée ; débit si iperf3 présent | résultat écrit ; débit montant ≤ 9,5 Mbit/s |
| Q17 / Q18 | désactivation pendant un ping continu | ≤ 1 perdu ; plus de CAKE, clsact, ifb ni table ; Internet joignable |

Seuils choisis pour un lien de 10 ms : ils laissent une marge large à CAKE (cible 5 ms par classe) tout en restant très loin des ~480 ms de l'engorgement. **État : non exécutée** (pas d'accès au banc dans cette session). Vérifié ici : `bash -n`, `py_compile`, génération du jeu de règles nft et des commandes tc à partir de la configuration d'essai (relues), rendu de la page `/qos` dans les 24 langues avec l'aperçu local.

## 7. RGPD et matériel

**RGPD** — Aucune donnée ne quitte le pare-feu. Le classement se fait sur adresses et ports dans le noyau, sans journal par connexion ; les compteurs sont par classe et par règle (jamais par machine, sauf la règle d'une machine que l'administrateur a lui-même désignée). `qos.json` garde les adresses (et noms facultatifs) des machines choisies par l'administrateur, jusqu'à ce qu'il les retire (décision de l'administrateur, comme `noms.json`). La mesure n'envoie du trafic que sur clic, vers la cible réglée par l'administrateur ; son résultat (horodatage, cible, temps de réponse) remplace le précédent. Pas de sous-traitant.

**Matériel** — Petit matériel (Celeron / série N, 8 Go, sans carte graphique) : CAKE coûte un peu de processeur par paquet et par sens (un seul cœur par sens) ; quelques Mo de mémoire par sens. Les débits PME courants (≤ 500 Mbit/s) ne devraient pas poser de problème, **mais aucun chiffre n'est encore mesuré sur la plus petite machine cible** : à mesurer avant de l'annoncer. Au-delà d'environ 1 Gbit/s, l'engorgement est rare et la mise en forme peut coûter plus qu'elle ne rapporte : laisser la QoS désactivée ou limiter un seul sens. Gros matériel : aucun réglage particulier ; CAKE ne profite pas de plusieurs cœurs pour un même sens.

## 8. Intégration — lignes à ajouter (fichiers non modifiés par cette brique)

### 8.1 `install.sh`

Paquets : `iproute2` (tc, déjà présent sur Ubuntu, à déclarer) ; `iperf3` **facultatif** (seulement pour la mesure de débit). Modules du noyau : `sch_cake`, `ifb`, `act_ctinfo`, `act_mirred`, `cls_matchall`, `sch_ingress` sont livrés avec les noyaux Ubuntu ; à vérifier sur chaque modèle de machine : `modinfo sch_cake act_ctinfo ifb`. S'ils manquent : `apt-get install linux-modules-extra-$(uname -r)`.

Dans la liste `apt-get install` de l'étape 1/7, ajouter `iproute2` (et, si l'on veut la mesure de débit dès l'installation, `iperf3`).

Étape 5/7, après `ianpf-pare-feu.service` :

```bash
cat > $UNITS/ianpf-qos.service <<EOF
[Unit]
Description=IA-N Pare-feu - priorite de bande passante (CAKE, table nft inet ianpf_qos)
After=ianpf-pare-feu.service
$DEP
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/ianpf/bin/ianpf-qos appliquer
ExecReload=/opt/ianpf/bin/ianpf-qos appliquer
ExecStop=/opt/ianpf/bin/ianpf-qos retirer
TimeoutStartSec=180
[Install]
WantedBy=multi-user.target
EOF
```

Fichier de configuration (étape 2/7 ou 4/7, comme les autres modèles) :

```bash
[ -f /etc/ianpf/qos.json ] || install -m 600 -o root -g root /opt/ianpf/etc-modeles/qos.json /etc/ianpf/qos.json
chmod 755 /opt/ianpf/bin/ianpf-qos
```

Activation : `LISTE="$LISTE ianpf-qos"` (ligne 668). Avec `"actif": false` par défaut, l'unité démarre et ne pose rien.

### 8.2 `agent/ianpf_action.py`

```python
# ------------------------------------------------------------------ priorité de bande passante (QoS)
def a_qos(p):
    """Opérations revalidées dans ianpf_qos.action (liste fermée : etat, enregistrer, activer, mesurer)."""
    import ianpf_qos as Q
    try:
        return Q.action({k: v for k, v in p.items() if k != "session"})
    except Q.Refus as e:
        raise Refus(e.code if re.fullmatch(r"[a-z_]{1,32}", str(e.code)) else "echec")
```

Dans `ACTIONS`, section réseau : `"qos": a_qos,`

Dans `SENSIBLES` (reconfirmation par code à 6 chiffres pour tout changement ; lecture et mesure sans code) :

```python
"qos": lambda p: p.get("op") not in ("etat", "mesurer"),
```

Dans `SILENCIEUSES` : ajouter `"qos"` n'est **pas** souhaitable (les changements doivent rester au journal) ; la lecture `etat` est fréquente mais légère.

Remarque : `ianpf_qos.action` lance lui-même `systemctl start|reload ianpf-qos` et `systemd-run --unit=ianpf-qos-mesure` ; la pose réelle se fait dans l'unité `ianpf-qos` (sans les restrictions de l'unité `ianpf-action`, notamment `ProtectKernelModules`, utile au chargement de `sch_cake`).

### 8.3 `bin/ianpf-desinstaller`

Les unités `ianpf-*` sont déjà arrêtées (l'arrêt de `ianpf-qos` retire tc et la table). Par sûreté, à côté des `nft delete table` :

```bash
nft delete table inet ianpf_qos 2>/dev/null
for i in $(ip -o link show type ifb 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^ifbq[0-9]$'); do ip link del "$i"; done
```

Avec `--tout` : `rm -f /var/lib/ianpf/qos-*.json` (déjà couvert par la suppression de `/var/lib/ianpf`).

### 8.4 `outils/construire-version.sh`

Les dossiers `bin`, `agent`, `ui`, `banc`, `etc`, `docs` sont déjà livrés en entier : **aucune ligne pour les fichiers**. Dans la liste `DEPS` de la SBOM (sinon la construction refuse si `install.sh` installe ces paquets) :

```
iproute2	GPL-2.0-or-later	requis	tc + CAKE (priorité de bande passante)
iperf3	BSD-3-Clause	facultatif	mesure de débit QoS (si installé)
```

### 8.5 Interface (`ui/ianpf_ui.py`, facultatif)

Sans modification, `/qos` tombe dans le groupe « Système » avec l'icône neutre. Pour la ranger dans « Réseau » : ajouter `"/qos"` au groupe `reseau` de `GROUPES_MENU` et `"/qos": "reseau"` (ou une icône dédiée) à `ICONES_MENU`.

### 8.6 Brique « routeur »

Après toute écriture réussie de `reseau.json` (ports WAN, zones, passage pont ↔ routeur) : `systemctl reload ianpf-qos` (sans effet si la QoS est désactivée). Pour le PPPoE, l'interface PPP doit exister quand la QoS est appliquée (sinon refus `interface`, retour arrière, réessai au prochain `reload`).

## 9. Limites honnêtes

- CAKE n'agit que sur le lien **pare-feu ↔ Internet**. Un engorgement **chez l'opérateur** (réseau de collecte saturé le soir), sur le serveur distant, sur un lien intermédiaire ou **dans le wifi** reste hors de sa portée. Il ne crée pas de débit : il partage mieux celui qui existe.
- **Débits à régler** : si les débits réglés dépassent le débit réel (abonnement changé, débit variable en VDSL, 4G/5G, câble partagé le soir), la file revient dans le modem et l'effet disparaît. Les liens à débit variable (4G/5G, satellite) ne sont pas bien servis par un débit fixe (pas de réglage automatique dans cette version).
- **Descendant moins précis** : le pare-feu ne peut que ralentir ce qui est déjà arrivé ; il compte sur TCP pour ralentir. Un flot UDP massif entrant (attaque par saturation, certains flux vidéo) remplit quand même le lien de l'opérateur.
- **Reconnaissance par ports** : les applications qui passent par le web (443, QUIC) ne sont pas reconnues ainsi (Teams en repli TCP 443, Windows Update hors pair à pair, sauvegardes en HTTPS). Recours : marquage DSCP posé par les postes (stratégie de groupe Teams/Windows), règles par destination, ou l'option « gros transfert au-delà de N Mo » (qui déclasserait aussi une longue visio passant par le web). La reconnaissance par application réelle viendra avec nDPI (PARITE-SOPHOS § 1.14 et 4).
- **Plages de ports larges** (RTP 10000-20000, désactivé par défaut) : d'autres usages peuvent y tomber et prendre la classe visio ; le plafond d'un quart du débit limite l'abus.
- **DSCP des postes** suivi par défaut : un poste peut se déclarer prioritaire ; même plafond. Décocher « suivre le marquage » si les postes ne sont pas maîtrisés.
- **Par machine = par adresse** : sans réservation DHCP, la règle suit l'adresse, pas la machine. Les adresses IPv6 temporaires ne se prêtent pas aux règles par machine.
- **Trafic du pare-feu lui-même** (mises à jour, listes, VPN terminé sur le pare-feu) : non classé (forward seulement), il suit le DSCP, donc « normal » en pratique ; il est bien mis en forme.
- **VPN** : un tunnel qui traverse le pare-feu est **une** connexion (une classe pour tout ce qu'il transporte).
- **Mode pont** : les zones reposent sur les marques posées par `bin/ianpf-pare-feu` (bits 0-7). Si ce script change ces marques, la priorité par zone du mode pont doit suivre (voir `topologie()` dans `agent/ianpf_qos.py`).
- **Processeur** : non mesuré sur la plus petite machine cible (§ 7).
- **Preuve** : écrite, **non exécutée** sur le banc dans cette session.
