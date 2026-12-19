# Blocage par pays (géo-filtrage)

Brique « S1 / 1.2 » de `docs/PARITE-SOPHOS.md`. Par défaut **rien n'est bloqué** et **aucune règle n'est chargée**.

## 1. Ce que ça fait

| Politique | Effet | Exemple |
|---|---|---|
| **Entrant : refuser** | Les connexions **nouvelles** venant d'Internet depuis les pays cochés sont jetées (vers un serveur derrière une redirection de ports, ou vers le pare-feu lui-même). | Plus de tentatives de connexion RDP/caméra depuis un pays d'où personne ne travaille. |
| **Entrant : seulement** | Pour des services choisis (`udp/51820`, `tcp/443`…), **seuls** les pays « Autorisé » passent. Sans service listé : toutes les connexions entrantes. | Préréglage « VPN seulement depuis l'UE ». |
| **Sortant : bloquer** | Les appareils des zones choisies (PC, caméras, serveurs, autre, ou les zones du mode routeur) ne peuvent plus **ouvrir** de connexion vers les pays cochés. TCP : remise à zéro immédiate ; le reste est jeté. Chaque refus est compté ; journal du noyau facultatif (`ianpf-pays XA`, 5/s au plus). | Caméras et serveurs qui n'ont rien à faire dans un pays donné. |
| **Liste blanche** | Adresses ou réseaux **jamais** bloqués, dans les deux sens, **prioritaires** sur tout le reste (compteur dédié). | Fournisseur de logiciel métier, site partenaire. |

Les réponses aux connexions ouvertes depuis l'intérieur (`ct state established,related`) ne sont **jamais** touchées : seule la création de connexions est filtrée.

**Jamais concernés** (ensemble `proteges`, recalculé à chaque chargement) : le réseau local (`BOX_RESEAU`, `RESEAUX_INTERNES`, adresses des zones de `reseau.json`), le VPN du pare-feu (10.98.0.0/24), la passerelle, l'adresse du pare-feu, `DNS_INTERNES`, les **résolveurs DNS amont** (Unbound), `SERVEUR_MAIL`, `LISTE_BLANCHE`, les adresses WAN, passerelles et DNS déclarés en mode routeur, les adresses résolues du **portail ElectroniSafe**, de `MAJ_URL` et de `ALERTE_NTFY`, ainsi que toutes les plages privées et réservées (RFC 1918, 100.64/10, lien local, multidiffusion, ULA IPv6…).

**Le pare-feu lui-même n'est jamais filtré** : la table n'a **aucun crochet `output`**. Mises à jour, portail, téléchargement de la base, DNS amont, listes de menaces partent toujours, et leurs réponses reviennent (connexions établies). `ianpf-pays verifier` signale toute anomalie (crochet `output` présent).

### Préréglages (cochent des cases, n'enregistrent rien)

- **VPN seulement depuis l'UE** : `entrant.seulement` = les 27 États membres, `services` = `udp/51820` (WireGuard du pare-feu). Effet de bord annoncé dans l'interface : un salarié en déplacement hors UE ne se connecte plus. Liste UE à revoir si l'Union change.
- **Pays à risque (proposition)** : `entrant.bloques` = CN, KP, RU. **Critère public et neutre** : pays d'origine des personnes et entités inscrites au régime de sanctions cyber de l'UE (décision PESC 2019/797, règlement (UE) 2019/796). **Entrant seulement**, rien n'est bloqué en sortie, tout est modifiable. Critère à revoir à chaque mise à jour de ce régime (vérifier la liste en vigueur au moment de la publication).

## 2. Base des pays : DB-IP « IP to Country Lite »

- **Source** : https://db-ip.com/db/download/ip-to-country-lite — fichier mensuel
  `https://download.db-ip.com/free/dbip-country-lite-AAAA-MM.csv.gz` (≈ 8 Mo compressé, ≈ 30 Mo décompressé, ≈ 600 000 lignes).
- **Format** (https://db-ip.com/db/format/ip-to-country-lite/csv.html) : sans en-tête, une plage par ligne
  `ip_debut,ip_fin,code_pays` (ISO 3166-1 alpha-2), IPv4 et IPv6 dans le même fichier ; `ZZ` = non attribué (ignoré).
- **Licence** : **Creative Commons Attribution 4.0 International (CC BY 4.0)**. Obligation : créditer DB-IP et, pour une application web, **mettre un lien vers DB-IP.com sur les pages qui affichent ou utilisent les résultats**. Texte imposé par DB-IP :
  `<a href="https://db-ip.com">IP Geolocation by DB-IP</a>`.
  → Affiché sur la page `/pays` (carte « État », avec le lien vers la licence CC BY 4.0) et reproduit ici :
  **[IP Geolocation by DB-IP](https://db-ip.com)**.
- La base **n'est pas livrée** dans la version : elle est téléchargée par le pare-feu (seulement quand un pays est choisi, ou sur demande). Aucune modification n'est redistribuée.
- **Pas MaxMind GeoLite2** : licence d'utilisation propriétaire (EULA), incompatible avec un pare-feu sous logiciel libre.

### Téléchargement sûr (`ianpf-pays maj`, minuterie mensuelle)

1. `curl --proto =https --proto-redir =https --max-redirs 3 --max-filesize 64M -m 900` ; mois courant, puis mois précédent (le fichier du mois paraît dans ses premiers jours).
2. Contrôle d'en-tête gzip, décompression **en flux**, plafonds : 400 Mo décompressés, 3 millions de lignes, 256 octets par ligne (une ligne géante est jetée par morceaux, jamais gardée en mémoire).
3. Contrôle **ligne par ligne** : 3 champs, adresses valides, même famille, début ≤ fin, code `[A-Z]{2}` ; au plus 0,1 % de lignes illisibles ; **aucun chevauchement** entre plages.
4. Contrôle de **volume** : ≥ 100 000 lignes, ≥ 200 pays, ≥ 2,5 milliards d'adresses IPv4 couvertes.
5. Contrôle de **variation** par rapport à la base en place : nombre de lignes et de pays ni divisé par 2, ni doublé.
6. Écriture dans un dossier neuf, puis bascule `actuelle → precedente`, `nouvelle → actuelle`. Si la base neuve donne des règles refusées par nftables, retour automatique à la précédente.
7. **Tout échec = ancienne base gardée**, événement au journal du pare-feu. Rien du fichier n'est jamais exécuté ni interprété autrement que comme adresses.

Limite honnête : DB-IP ne publie ni signature ni empreinte ; l'intégrité repose sur HTTPS et sur ces contrôles de cohérence.

### Stockage (`/var/lib/ianpf/pays/`)

```
actuelle/meta.json      source, sha256, date, lignes, pays {CC: [plages v4, plages v6]}, licence, attribution
actuelle/4/<CC>         plages IPv4 fusionnées du pays (« a.b.c.d-e.f.g.h » ou adresse seule)
actuelle/6/<CC>         plages IPv6 fusionnées
precedente/             base précédente (retour arrière)
compteurs.json          cumul des refus par compteur nommé (e_CC, s_CC, seul, blanche_*) et date de départ
etat.json               dernier chargement (appliqué ?, plages chargées, pays sans données, mode)
```

## 3. Mise en œuvre nftables

Table **séparée** `inet ianpf_pays`, rechargée en **une transaction** (`table … / delete table … / table … { … } / add element …`) : soit tout passe, soit rien ne change. Contrôle préalable `nft -c -f`. La table `inet ianpf` et la table `bridge ianpf` ne sont **jamais** lues en écriture, vidées ni modifiées (preuve R4).

```
table inet ianpf_pays {
  counter e_XA {} ; counter s_XA {} ; counter seul {} ; counter blanche_entrant {} ; counter blanche_sortant {}
  set proteges4/6, blanche4/6, p4_XA/p6_XA (un par pays choisi), seul4/6 (union des pays « Autorisé »)
       { type ipv4_addr|ipv6_addr; flags interval; auto-merge; }
  chain refus    { meta l4proto tcp reject with tcp reset ; drop }
  chain entrant4 { ip saddr @p4_XA counter name "e_XA" drop
                   udp dport 51820 ip saddr != @seul4 counter name "seul" drop }
  chain sortant4 { ip daddr @p4_XA limit rate 5/second log prefix "ianpf-pays XA "
                   ip daddr @p4_XA counter name "s_XA" jump refus }
  (idem entrant6 / sortant6)
  chain entrant { type filter hook prerouting priority -150; policy accept;
    ct state new <vient d'Internet> meta nfproto ipv4 ip saddr @blanche4 counter name "blanche_entrant"
    ct state new <vient d'Internet> meta nfproto ipv4 ip saddr != @proteges4 ip saddr != @blanche4 jump entrant4 … }
  chain sortant { type filter hook forward priority -10; policy accept;
    ct state new <zone -> Internet> meta nfproto ipv4 ip daddr != @proteges4 ip daddr != @blanche4 jump sortant4 … }
}
```

### Priorités et interaction avec la table `ianpf` (vérifiée)

- Chaque table a ses propres chaînes de base ; **toutes** les chaînes accrochées à un même crochet sont parcourues, par ordre de priorité. Un `accept` dans une chaîne ne termine que **cette** chaîne : le paquet continue dans les chaînes de priorité supérieure des autres tables. Un `drop`, lui, est **définitif**. → La table pays ne contient **que** des `drop`, `reject` et compteurs ; elle ne peut rien autoriser que le pare-feu refuse, et l'`accept` général du pare-feu (`ct state established,related accept`, priorité 0) ne peut pas court-circuiter un refus pays.
- `entrant` : **prerouting, -150** = après le suivi de connexions (-200, donc `ct state` est connu), avant la traduction d'adresses (-100) et avant tout filtrage du pare-feu. Couvre à la fois ce qui traverse le pare-feu (ports redirigés) et ce qui vise le pare-feu (VPN WireGuard), en IPv4 et IPv6. En mode routeur, le port comparé est le port **public** (avant traduction) ; en mode pont, la box opérateur a déjà traduit : c'est le port **interne**.
- `sortant` : **forward, -10** = avant le filtre du pare-feu (0) et avant l'inspection Suricata (10) : un paquet refusé n'est pas envoyé à Suricata.
- Pas de crochet `input` séparé : `prerouting` voit aussi le trafic destiné au pare-feu ; pas de crochet `output` (le pare-feu n'est jamais filtré).

### Mode pont et mode routeur

- **Pont** (défaut) : sous `br_netfilter`, l'interface vue par la famille `inet` est le pont, pas le port. L'origine et la destination viennent donc des **repères** posés par `bridge ianpf` (`ianpf-pare-feu`) : bits 4-7 = port d'entrée (`0x10` Internet, `0x20` PC, `0x30` caméras, `0x40` serveurs, `0x50` autre), bits 0-3 = port de sortie (`0x1` Internet). « Vient d'Internet » = `meta mark & 0xf0 == 0x10` ; « zone vers Internet » = `meta mark & 0xf0 == 0x20 meta mark & 0x0f == 0x1` (ou toutes les zones : `!= 0x10`, `!= 0`, sortie `0x1`). **Si la table `bridge ianpf` manque, aucune règle pays ne correspond : rien n'est bloqué** (jamais de blocage aveugle) et une alerte critique est levée (`pays.msg.reperes_absents`).
- **Routeur** (`/etc/ianpf/reseau.json`, `"mode": "routeur"`, schéma `docs/SCHEMA-RESEAU.md`) : « vient d'Internet » = `iifname { ports WAN }` ; zones = `iifname "<port>[.<vlan>]" oifname { ports WAN }`. Pour un WAN PPPoE, la brique routeur devra ajouter au WAN une clé `"interface"` (ex. `ppp0`), qui prime sur `port` ; **à aligner avec la brique routeur en cours**.

## 4. Fichiers

| Fichier | Rôle |
|---|---|
| `agent/ianpf_pays.py` | Téléchargement, contrôles, conversion, compilation nft, chargement, compteurs, `action(p)` pour le service root. |
| `bin/ianpf-pays` | `appliquer`, `retirer`, `maj [--force]`, `importer <csv> [--essai]`, `etat`, `compteurs`, `compiler`, `verifier`. |
| `etc/pays.json` | Modèle de politique (vide, inactif). Copie réelle : `/etc/ianpf/pays.json` (root 0640, jamais lue par l'interface). |
| `ui/modules/pays.py`, `ui/gabarits/pays.html` | Page `/pays` (mode avancé) : état, attribution DB-IP, préréglages, recherche, pays par continent avec 3 cases (Refuser l'entrant / Bloquer le sortant / Autorisé) et compteurs de refus, liste blanche, zones, retrait. |
| `ui/statique/pays.js`, `ui/statique/pays.css` | Confort : filtrage immédiat, « tout cocher » par continent. Sans script, recherche par le serveur (`/pays?q=`). Les lignes masquées gardent leurs cases. |
| `ui/langues/pays/<code>.json` | 24 langues de l'UE : textes de la page et du journal, noms des 250 pays et des continents. |
| `banc/preuve-pays.sh` | Preuves sur le banc (§ 7). |

Noms des pays et continents : **Unicode CLDR** (via Babel 2.19), licence **Unicode License v3** (libre, compatible GPL ; mention reprise dans chaque fichier, clé `pays._source_noms`). Continents : régions ONU M.49, Amériques coupées en Nord/Sud, Russie en Europe ; codes hors base (banc : XA, XB…) rangés sous « région inconnue ».

### Politique (`/etc/ianpf/pays.json`)

```json
{"version": 1, "actif": false,
 "entrant": {"bloques": [], "seulement": [], "services": []},
 "sortant": {"bloques": [], "zones": [], "journal": true},
 "liste_blanche": []}
```

Validée côté root à chaque lecture : codes `[A-Z]{2}` (260 au plus par liste, `ZZ` refusé), services `tcp|udp/port[-port]` (32 au plus), liste blanche ≤ 1 024 réseaux (préfixe ≥ /8 en IPv4, ≥ /16 en IPv6), zones `[a-z][a-z0-9_]{0,15}`. `actif: false` ou tout vide ⇒ **table retirée**. Refus si « seulement » n'a aucune adresse dans la base (sinon tout serait refusé), si plus de 400 000 plages seraient chargées, ou si aucune zone cochée n'existe.

## 5. Lignes à ajouter ailleurs (non modifiés par cette brique)

### `agent/ianpf_action.py`

```python
# ------------------------------------------------------------------ blocage par pays (agent/ianpf_pays.py)
def a_pays(p):
    import ianpf_pays
    try:
        return ianpf_pays.action(p)
    except ianpf_pays.Refus as e:
        raise Refus(e.code)
```
Dans `ACTIONS` : `"pays": a_pays,` — dans `SENSIBLES` : `"pays": lambda p: p.get("op") != "etat",` (enregistrer, retirer, mettre à jour la base exigent le code à 6 chiffres). Facultatif : `"pays"` dans `SILENCIEUSES` (la page lit l'état à chaque affichage).

### `install.sh`

Après la copie de `doh-ip.txt` :
```bash
# blocage par pays : politique vide (rien de bloqué) posée une fois, jamais écrasée
[ -e /etc/ianpf/pays.json ] || install -m 640 -o root -g root "$SRC"/etc/pays.json /etc/ianpf/pays.json
install -d -m 755 /var/lib/ianpf/pays
```
Unités (à côté de `ianpf-listes.*`) :
```bash
cat > $UNITS/ianpf-pays.service <<EOF
[Unit]
Description=IA-N Pare-feu - blocage par pays (table inet ianpf_pays)
After=ianpf-pare-feu.service
$DEP
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/ianpf/bin/ianpf-pays appliquer
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-pays-maj.service <<EOF
[Unit]
Description=IA-N Pare-feu - base des pays DB-IP (CC BY 4.0), mise a jour mensuelle
After=network-online.target ianpf-pare-feu.service
[Service]
Type=oneshot
ExecStart=/opt/ianpf/bin/ianpf-pays maj
Nice=10
IOSchedulingClass=idle
ProtectSystem=strict
ReadWritePaths=/var/lib/ianpf /run /var/tmp
ProtectHome=yes
PrivateDevices=yes
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN
EOF
cat > $UNITS/ianpf-pays-maj.timer <<EOF
[Unit]
Description=IA-N Pare-feu - base des pays chaque mois
[Timer]
OnCalendar=*-*-03 04:30
RandomizedDelaySec=12h
Persistent=true
[Install]
WantedBy=timers.target
EOF
```
`$DEP` : même dépendance à l'espace réseau que `ianpf-pare-feu.service` (banc). Pas de `PartOf` ni d'`ExecStop` : la table pays est indépendante, un redémarrage du pare-feu ne doit ni la retirer ni remettre ses compteurs à zéro. `CAP_SYS_ADMIN` sert à `ip netns exec` sur le banc ; en production (sans `NETNS`) `CAP_NET_ADMIN` suffit. Ajouter `ianpf-pays ianpf-pays-maj.timer` à `LISTE` (activation). `ianpf-pays-maj` ne télécharge rien tant qu'aucun pays n'est choisi.

### `bin/ianpf-desinstaller`

```bash
X nft delete table inet ianpf_pays 2>/dev/null || true
rm -rf /var/lib/ianpf/pays /etc/ianpf/pays.json
```
(+ `ianpf-pays.service`, `ianpf-pays-maj.service`, `ianpf-pays-maj.timer` dans la liste des unités retirées.)

### `bin/ianpf-pare-feu` — aucune ligne obligatoire

La table pays est indépendante et survit aux rechargements du pare-feu. Facultatif, à la fin (avant « Pare-feu IA-N chargé. ») pour être prévenu si les repères du pont manquent :
```bash
if [ -s /etc/ianpf/pays.json ] && X nft list table inet ianpf_pays >/dev/null 2>&1; then
  /opt/ianpf/bin/ianpf-pays verifier >/dev/null 2>&1 || alerter - "Blocage par pays chargé mais inopérant (repères du pont absents)."
fi
```

### `ui/ianpf_ui.py`

Ranger la page dans « Protection » avec l'icône du globe (sinon : groupe « Système », icône neutre) :
`GROUPES_MENU` → `("protection", ("/reglages", "/sauvegardes", "/ia", "/pays"))` ; `ICONES_MENU["/pays"] = "globe"`.

### `outils/construire-version.sh`

Aucun chemin à ajouter (`bin agent ui banc etc docs` déjà inclus ; `bin/ianpf-pays` et `banc/preuve-pays.sh` reçoivent le mode 0755 par les motifs existants). Ajouter aux dépendances déclarées (`dependances.tsv`) les données embarquées :
```
donnees-cldr-noms-pays	Unicode-3.0	requis	noms des pays et continents (ui/langues/pays), Unicode CLDR via Babel
```
et, pour mémoire, une ligne « données téléchargées, non livrées » : `DB-IP IP to Country Lite — CC-BY-4.0 — attribution affichée sur /pays`. L'audit d'empaquetage doit vérifier qu'**aucune** base `dbip-*.csv*` n'est dans l'archive.

## 6. RGPD, matériel

- **RGPD** : la base ne contient que des plages d'adresses et des codes pays (pas de donnée personnelle). Les compteurs sont des totaux par pays, sans adresse. Le journal du noyau (option « inscrire les refus », activée par défaut, limitée à 5 lignes/s) contient les adresses IP des connexions refusées : même rotation et même durée que les autres journaux du pare-feu (`logrotate-ianpf`). Aucun envoi vers DB-IP autre que le téléchargement anonyme du fichier (en-tête `User-Agent: IA-N Pare-feu-pays/1.0`, aucune donnée du pare-feu).
- **Machine modeste (mini-PC série N, 8 Go)** : mesuré sur une base synthétique de taille réelle (600 000 lignes, 250 pays) : import + contrôles ≈ 20 s et ≈ 160 Mo de mémoire **une fois par mois** (priorité basse) ; chargement de 10 pays en sortie + 27 pays « seulement » (≈ 45 000 plages) ≈ 3 s ; en fonctionnement, une recherche dans un ensemble à intervalles par paquet **nouveau** seulement (les connexions établies ne passent pas par la table). Plafond 400 000 plages chargées.
- **Machine puissante** : rien à régler ; le plafond peut être relevé (`ELEMENTS_MAX`).

## 7. Preuves

### Sur le banc (`banc/preuve-pays.sh`, à lancer sur le serveur-1, MODE=banc)

Base d'essai **locale** : `198.51.100.80` (site sain) et `198.51.100.50` (attaquant) → pays fictif **XA**, `198.51.100.25` → **XB** (codes réservés à l'usage privé par l'ISO 3166, donc jamais un vrai pays). Politique et base de l'essai dans un dossier temporaire ; une politique réelle active est rechargée à la fin.

| # | Essai | Attendu |
|---|---|---|
| P0-P3 | Base d'essai, rien de choisi | acceptée ; **aucune table** ; site XA joignable ; témoin entrant joignable |
| S0-S6 | Sortant XA | site XA refusé ; compteur `s_XA` ≥ 1 ; règle de journal ; XB et passerelle passent ; `verifier` OK (repères du pont, pas d'`output`) |
| B1-B2 | Liste blanche `198.51.100.80` | site XA de nouveau joignable ; compteur liste blanche ≥ 1 |
| E1-E5 | Entrant XA | `.50` → pare-feu:25 et → serveur web refusés ; `.25` (XB) accepté ; sortant intact ; compteur `e_XA` |
| O1-O3 | « seulement XB » pour `tcp/25` | XA refusé, XB accepté, autre service (web) non concerné |
| I1-I5 | Bases invalides (texte, plage à l'envers, chevauchement, bruit compressé) | refusées ; règles **et** base inchangées ; pare-feu toujours en service |
| R1-R5 | Retrait | table absente ; tout repasse ; tables `inet ianpf` / `bridge ianpf` identiques au départ ; aucune trace dans le jeu de règles |

`banc/preuve-pays.sh --complet` relance ensuite `banc/preuves.sh` (aucune règle pays chargée).

### Déjà mesuré hors banc (poste de développement, WSL2 Ubuntu, nftables 1.1.6)

Le noyau WSL2 n'a pas nftables « bridge » : essais en **mode routeur** dans des espaces de noms (lpc 10.99.0.10 → pare-feu → « FAI » → Internet simulé 198.51.100.0/24), avec une table `inet ianpf` minimale (acceptation générale + entrée du pare-feu) : **24/24** (rien de choisi = aucune table, sortant XA refusé et compté, XB et passerelle passent, liste blanche prioritaire, entrant XA refusé vers le pare-feu et vers le PC, XB accepté, « seulement » par service, bases invalide et chevauchante refusées avec règles inchangées, retrait propre, table `inet ianpf` inchangée). Mode **pont** : règles compilées et acceptées par `nft -c`. Fichiers piégés : bruit gzip → `format` ; ligne de 5 Mo → `format` ; bombe gzip (420 Mo de lignes vides) → `trop_gros` en 2 s ; petite base sans `--essai` → `volume` ; `--essai` hors banc → `banc_seulement` ; base réduite au tiers → `variation` (ancienne gardée).

## 8. Limites honnêtes

- **Contournable** : un VPN, un proxy, Tor ou un service en nuage situé dans un pays permis passe. Le blocage par pays réduit le bruit (balayages, essais de mots de passe automatisés), il ne remplace ni les mots de passe forts, ni la double authentification, ni les mises à jour.
- **Géolocalisation imprécise** : une adresse est rattachée au pays déclaré ou estimé par DB-IP ; erreurs fréquentes chez les grands hébergeurs, réseaux mondiaux (anycast, CDN), opérateurs mobiles et satellites, et adresses réattribuées entre deux mises à jour mensuelles. Bloquer en **sortie** un pays qui héberge un grand nuage peut casser des sites ou des mises à jour de logiciels ⇒ préférer l'**entrant**, et la liste blanche pour les exceptions.
- **« Seulement »** refuse aussi les adresses absentes de la base (non attribuées) et, si un pays autorisé n'a pas d'IPv6 dans la base, tout l'IPv6 vers ce service.
- **Mode pont** : dépend des repères de port de `bridge ianpf` (si absents : rien n'est bloqué, alerte). Les connexions **déjà établies** au moment d'un changement de politique continuent jusqu'à leur fin.
- **Intégrité de la base** : pas de signature côté DB-IP (HTTPS + contrôles de cohérence seulement).
- **Pays à risque** : proposition fondée sur un critère public, pas un avis ; à revoir par l'installateur selon l'activité du client.
