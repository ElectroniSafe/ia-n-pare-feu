# Intégration du VPN complet (accès distant par compte, site à site, IPsec)

Demande : « un VPN à l'intérieur pour garantir les accès entre sites et/ou PC qui sont à l'extérieur, avec le nom
d'utilisateur, le mot de passe et où il a le droit d'aller sur le réseau ».

Ce lot **ne modifie qu'un fichier existant**, `bin/ianpf-vpn-ajouter` (sauvegarde `.bak_20261207_180230`), devenu
une entrée de compatibilité. Tout le reste est nouveau :

| Fichier | Rôle |
|---|---|
| `agent/ianpf_vpn.py` | logique root : comptes, droits, appareils, sites, IPsec, compilation nftables, journal, socket du portail |
| `bin/ianpf-vpn-ajouter` | compatibilité (accès « historique », `--demarrer`) |
| `ui/portail_vpn/portail_vpn.py`, `gabarits/*.html`, `statique/portail.css` | portail des utilisateurs (FastAPI séparée, port 8445) |
| `ui/modules/vpn.py`, `ui/gabarits/vpn*.html`, `ui/statique/vpn.css` | pages d'administration `/vpn` |
| `ui/langues/vpn/<code>.json` | 24 langues de l'UE (408 clés chacune, mêmes clés et mêmes `{paramètres}`) |
| `etc/ianpf-vpn.service`, `etc/ianpf-vpn-portail.service`, `etc/strongswan-charon-ianpf.conf` | modèles |
| `banc/preuve-vpn.sh` | preuves sur le banc (tableau Markdown) |

Les lignes à reporter dans les fichiers des autres briques sont au § 5.

## 1. Architecture

```
Internet ── UDP 51820 ──► wg-ianpf ─┐   (un pair WireGuard par APPAREIL, adresse fixe 10.98.0.x)
           UDP 51821-39 ► wg-s-<id> ┼─► inet ianpf_vpn_acces / vpn_acces   (forward, priorité -5)
           IKE/ESP ─────► xfrm-ianpf┘      droits compilés : compte + groupes, zone / objet / réseau / site,
                                           services ; marque ct 0x10000000 + bits des zones permises
                                     ├─► inet ianpf / filtre (priorité 0) : quarantaine_vpn, menaces, bannis,
                                     │     regles_admin, puis « jump vpn_acces » (accroche, § 5.2)
                                     ├─► inet ianpf / inspection (10) : Suricata NFQUEUE (adresse VPN réelle)
                                     ├─► bridge ianpf_vpn_acces / sortie (mode pont) : port de sortie du pont
                                     │     = zone permise ? (caméras et serveurs partagent le même sous-réseau)
                                     └─► ip ianpf_vpn / nat : masquerade vers le pont (mode pont), DNS imposé
```

- **Service root `ianpf-vpn`** (`ianpf_vpn.py --service`) : applique tout au démarrage (nftables d'abord : aucun
  tunnel ne monte sans ses droits), relève les poignées de main toutes les 30 s (journal), purge, et sert la socket
  du portail `/run/ianpf-vpn/portail.sock` (dossier `root:ianpf-vpnp 0750`, socket `0660`, SO_PEERCRED : uid de
  `ianpf-vpnp` ou root seulement).
- **Administration** : actions `vpn_*` branchées dans le service d'actions existant (`ianpf_action.py`, liste fermée,
  reconfirmation par code pour tout ce qui OUVRE un accès ou touche un secret ; révoquer, désactiver, supprimer une
  liaison : un clic, sans code).
- **Données** (`/etc/ianpf/vpn`, root 0700, invisible de l'interface — `InaccessiblePaths` déjà en place) :
  `vpn.json` (0600 : comptes, empreintes argon2id/scrypt, secrets TOTP, groupes, objets, droits, sites, IPsec),
  `serveur.cle` (la même clé que l'ancien script : aucun appareil perdu), `sites/<id>.cle|.psk`, `ipsec/*`,
  `attente/<appareil>.cle` (clé créée par le pare-feu, 15 min au plus, effacée au premier retrait).
- **Droits** : un droit = `{"vers": "zone:srv" | "objet:nas" | "reseau:10.99.0.30/32" | "site:lyon" |
  "ipsec:sophos", "services": ["fichiers", "web"] | ["tout"]}`. Droits du compte + droits de ses groupes. Services :
  mots-clés de `PORTS_SERVEURS` + `ping` + `tout` + `/etc/ianpf/services.json`. Objets : ceux du VPN + ceux de la
  brique « règles lisibles » (`/etc/ianpf/regles.json`, `objets.machines` et `objets.reseaux`, prioritaires).
  Zones : `reseau.json` (mode routeur : sous-réseau de la zone) ; mode pont : ports `PORT_LAN/CAM/SRV` (même
  sous-réseau, contrôle au port de sortie du pont) ; pseudo-zone `internet` (tunnel complet).
- **Accès au pare-feu depuis le VPN** : DNS (filtré, imposé par DNAT), ping, portail ; SSH et interface seulement pour
  les comptes « peut administrer le pare-feu ». Rien d'autre.
- **Site à site** : WireGuard `wg-s-<id>`, port 51821+, bloc de transit /30 tiré au hasard dans `10.97.0.0/24`,
  clé pré-partagée (résistance post-quantique du canal), routes vers les réseaux distants, droits entrants (même
  format) et sortants (`{"de": "zone:srv", "services": [...]}`).
- **IPsec IKEv2** (strongSwan, swanctl) : désactivé par défaut ; interface `xfrm-ianpf` (if_id 421) ; propositions
  imposées (liste fermée) : IKE `aes256gcm16-prfsha384-ecp384`, `aes256gcm16-prfsha256-ecp256`,
  `aes128gcm16-prfsha256-ecp256`, `aes256gcm16-prfsha512-ecp521` ; ESP mêmes groupes DH 19/20/21 (PFS) ; clé
  partagée (24 caractères au moins, créée par le pare-feu si vide, transmise à swanctl en base64 `0s…` : aucun
  échappement) ou certificats PEM.

### Jeton d'appairage (site à site)

`IANPF1-<base64url(JSON)>-<8 hex>` ; JSON : `v, r (offre|reponse), nom, pub, point, reseaux, ts` + `transit, psk`
(offre) ou `ref` (réponse = empreinte de l'offre). Les 8 caractères finaux détectent une erreur de copie.
**L'authenticité ne repose pas sur le jeton** (il peut passer par courriel) : les deux administrateurs lisent à
voix haute l'**empreinte** (SHA-256 du contenu, 24 chiffres en 6 groupes) ; l'interface refuse d'accepter ou de
finaliser sans la case « j'ai comparé l'empreinte ». La réponse porte l'empreinte de l'offre : une réponse à une
autre invitation est refusée. Aucune clé privée ne quitte son pare-feu ; la clé pré-partagée voyage dans l'offre (elle
n'ajoute que la protection post-quantique ; l'authentification reste celle des clés publiques).

## 2. Sécurité du portail des utilisateurs

- Application FastAPI **séparée** de l'administration (port 8445), utilisateur système `ianpf-vpnp`, aucun droit,
  `InaccessiblePaths=/etc/ianpf /var/lib/ianpf /run/ianpf` ; le certificat TLS du pare-feu lui est passé par
  `LoadCredential` (aucun groupe partagé avec `ianpf-ui`, donc aucun accès à la socket d'actions de l'administration).
- Il ne lit **aucun** secret : mot de passe, TOTP, clés et comptes sont vérifiés côté root. Une session est un jeton
  délivré par root après **mot de passe + code TOTP** ; root garde son empreinte SHA-256, la durée (8 h, 30 min
  d'inactivité) et un compteur de génération du compte (changement de mot de passe, désactivation ou
  réinitialisation = toutes les sessions tombent). Un portail compromis ne peut agir que sur une session ouverte.
- **2e facteur obligatoire** : à la première connexion (mot de passe à usage unique remis par l'administrateur,
  valable 7 jours, 20 caractères aléatoires), la session est bornée à l'enrôlement TOTP ; puis au changement de
  mot de passe ; aucune page « appareils » avant. Code consommé (jamais deux fois), fenêtre ±30 s.
- Essais : 10 par adresse et 15 min côté portail ; **5 par compte → compte bloqué 15 min** (événement) ;
  60 échecs globaux / 15 min → « occupé ». Compte inconnu : même coût de calcul (pas d'énumération par le temps).
- Mot de passe : 12 caractères et 3 sortes (ou 16 caractères), ni l'identifiant, ni une liste courante ; argon2id
  si `python3-argon2` est présent, sinon scrypt (N=2^15) comme le compte administrateur.
- HTTPS seul, cookie `Secure; HttpOnly; SameSite=Strict`, jeton anti-CSRF (HMAC du jeton de session, contrôle de
  l'origine), CSP `default-src 'none'` (aucun script ; images `data:` pour les QR codes), HSTS, `no-store`,
  `X-Frame-Options DENY`, COOP. Formulaires bornés à 20 ko.
- Clé créée par le pare-feu : montrée **dans la réponse même** de l'ajout (POST, jamais GET : un préchargement du
  navigateur ne peut pas la consommer), effacée du pare-feu au premier retrait ; non retirée en 15 min → clé effacée
  et appareil retiré. Mieux : clé créée sur l'appareil (le pare-feu ne voit que la clé publique) — proposé et guidé.
- Ouvert depuis le réseau local et le VPN, **jamais depuis Internet** (règle du pare-feu, § 5.2) : le premier
  appareil s'ajoute au bureau, ou l'administrateur le crée et remet la configuration.

## 3. Contrat `/var/lib/ianpf/vpn-utilisateurs.json`

```json
{"alice": {"ip": ["10.98.0.2", "10.98.0.3"], "groupes": ["compta"]},
 "bob":   {"ip": ["10.98.0.4"], "groupes": []}}
```

- Une clé par compte **actif** ; `ip` = adresses fixes de TOUS ses appareils (une par appareil, liste triée,
  vide si aucun appareil) ; `groupes` = groupes existants. Ni nom affiché, ni clé, ni secret.
- `root:ianpf-ui 0640`, écrit atomiquement après chaque changement ; si le contenu change :
  `/opt/ianpf/bin/ianpf-regles recharger`.
- Identifiants : `[a-z][a-z0-9._-]{1,31}` (compatibles avec `[a-z0-9][a-z0-9_.-]{0,31}` de la brique « règles ») ;
  groupes : `[a-z][a-z0-9_]{0,15}`. Réseau : `RESEAU_VPN` de `ianpf.conf` (écrit par le VPN, défaut `10.98.0.0/24`).
- ⚠️ **Écart avec `docs/REGLES.md` § 3** : ce document décrit `"ip": "10.98.0.2"` (une chaîne). Le contrat demandé
  ici est une **liste** (plusieurs appareils par personne). `agent/ianpf_regles.py` (`contexte`, ~ligne 291)
  ignore aujourd'hui une liste (`ErreurRegles("vpn")` → la règle ne vise personne : sûr, mais inopérant). Ligne à
  y porter (brique « règles ») :
  ```python
  ips = d.get("ip", [])
  ips = [ips] if isinstance(ips, str) else ips
  ips = [_ipv4(x, u) for x in ips if isinstance(x, str)]
  if not ips or any(ipaddress.IPv4Address(x) not in res_vpn for x in ips):
      raise ErreurRegles("vpn")
  ctx["vpn"][u] = {"ip": ips, "groupes": sorted(set(g))[:32]}   # puis « ip saddr { a, b } » dans la compilation
  ```

## 4. Évaluation d'OpenVPN : **non retenu**

1. **Surface et code** : OpenVPN (~100 000 lignes, OpenSSL/TLS en espace utilisateur, analyseur de configuration
   riche, plugins, scripts) contre WireGuard (~4 000 lignes dans le noyau, revu formellement) et strongSwan (déjà
   nécessaire pour l'IPsec des équipements existants). Un pare-feu doit exposer le moins de code possible
   sur Internet.
2. **Performance sur le matériel visé** (mini-PC Intel série N, Celeron) : OpenVPN est mono-fil en espace
   utilisateur (copies noyau↔utilisateur à chaque paquet) ; WireGuard dans le noyau et IPsec (AES-NI) tiennent le
   débit d'un accès fibre sur 2 cœurs, OpenVPN non.
3. **Agilité cryptographique = risque de configuration** : choix de chiffrements, de versions TLS, de modes
   « tls-auth/tls-crypt », de compression (VORACLE)… Chaque option est une erreur possible chez un client.
4. **Interopérabilité** : les équipements visés (Sophos, Fortinet, Freebox Pro) parlent IPsec IKEv2 ; les postes
   et téléphones ont l'application WireGuard officielle (Windows, macOS, Linux, Android, iOS). Aucun besoin client
   ne reste sans réponse.
5. **Seul argument pour** : traverser un réseau qui ne laisse sortir que TCP 443. Non retenu à ce stade ; s'il
   devenait nécessaire, la solution la plus sûre serait un transport TCP/443 pour WireGuard plutôt qu'OpenVPN.

## 5. Lignes à reporter dans les autres fichiers

### 5.1 `agent/ianpf_action.py` (actions et reconfirmation)

```python
# après « import ianpf_commun as C »
import ianpf_vpn                     # VPN complet : actions vpn_* (agent/ianpf_vpn.py)

# juste APRÈS le dictionnaire ACTIONS = {...}
ACTIONS.update(ianpf_vpn.actions_admin(Refus))       # nos refus deviennent les Refus de ce service

# juste APRÈS le dictionnaire SENSIBLES = {...} et AVANT « for _nom, _cond in SENSIBLES.items() »
SENSIBLES.update(ianpf_vpn.SENSIBLES_ADMIN)

# juste APRÈS SILENCIEUSES = {...}
SILENCIEUSES |= ianpf_vpn.SILENCIEUSES_ADMIN
```

Sensibles (code exigé) : `vpn_utilisateur` (sauf désactiver), `vpn_groupe`, `vpn_objet`, `vpn_reglages`,
`vpn_appareil` (ajout), `vpn_site` (sauf lecture d'un jeton et suppression), `vpn_ipsec` (sauf état).
Sans code : `vpn_etat`, `vpn_journal`, `vpn_appliquer`, révoquer un appareil, désactiver un compte, supprimer une
liaison. L'unité `ianpf-action` a déjà ce qu'il faut (`ReadWritePaths=/etc/ianpf /var/lib/ianpf /run`).

### 5.2 `bin/ianpf-pare-feu` (mode pont actuel ET mode routeur)

Les droits sont dans une table SÉPARÉE (`inet ianpf_vpn_acces`, chargée atomiquement par `ianpf_vpn.py`, jamais
touchée par ce script) dont la chaîne de base `vpn_acces` (forward, priorité -5) décide AVANT le filtre et marque
chaque connexion acceptée (`ct mark` 0x10000000 entrée VPN, 0x20000000 sortie vers un site). Dans `inet ianpf`,
une chaîne d'accroche fait le lien (même nom que celle de la brique routeur, contenu fixe, **fermé par défaut**) :

```
add chain inet ianpf vpn_acces          # (avec les autres « add chain » ; vidée et remplie à chaque chargement)
flush chain inet ianpf vpn_acces

  chain vpn_acces {
    ct mark & 0x10000000 != 0 accept comment "accès VPN accepté par ses droits (table ianpf_vpn_acces)"
    ct mark & 0x20000000 != 0 accept comment "sortie vers un site accordée"
    counter drop comment "VPN : hors droits, ou table des droits absente"
  }
```

**Fermé par défaut (durcissement 07/12)** : dans `chain filtre`, **avant** `jump regles_admin`, dans les DEUX
modes, une connexion nouvelle venue d'un tunnel sans la marque des droits est jetée (table des droits absente,
vidée ou refusée = rien ne passe, et les règles de l'administrateur ne peuvent pas l'ouvrir) :

```
    iifname { "wg-ianpf", "xfrm-ianpf" } ct mark & 0x10000000 == 0 counter drop
    iifname "wg-s-*" ct mark & 0x10000000 == 0 counter drop
```

Dans `chain box`, juste après `ct state established,related accept` : depuis un tunnel, DNS de la box et portail
(`wg-ianpf`) toujours ; le reste (ping, administration 22 / `UI_PORT` des comptes `admin_box`) seulement si la
chaîne `box_vpn` l'a accepté, ce qu'elle signale par la marque de connexion `0x40000000` ; sinon drop. Une adresse
de `RESEAU_VPN` qui n'arrive pas par le tunnel est jetée (mode pont : seulement si `RESEAU_VPN` ne chevauche pas
le réseau local).

```
    iifname "wg-ianpf" meta l4proto { tcp, udp } th dport 53 accept
    iifname "wg-ianpf" tcp dport $PORTAIL_VPN accept
    iifname { "wg-ianpf", "xfrm-ianpf" } ct mark & 0x40000000 != 0 accept
    iifname "wg-s-*" ct mark & 0x40000000 != 0 accept
    iifname { "wg-ianpf", "xfrm-ianpf" } counter drop
    iifname "wg-s-*" counter drop
    ip saddr $RESEAU_VPN counter drop
```

Puis, dans `chain filtre`, **juste après** `ct state established,related accept` (et après `jump regles_admin` quand
la brique « règles » est branchée — c'est l'ordre qu'elle demande), dans les DEUX modes :

```
    iifname { "wg-ianpf", "xfrm-ianpf" } jump vpn_acces
    iifname "wg-s-*" jump vpn_acces
    oifname "wg-s-*" jump vpn_acces
    oifname "xfrm-ianpf" jump vpn_acces
```

Mode pont seulement — la garde de routage doit laisser sortir vers un site ce que les droits sortants permettent
(les DEUX lignes « garde-routage » reçoivent la même condition en plus ; le mot « garde-routage » reste, il est
cherché par `ianpf_vpn.py` avant d'activer le routage) :

```
    meta mark & 0xf0 != 0 meta mark & 0x0f == 0 ct state != { established, related } ct mark & 0x20000000 == 0 counter limit rate 5/second log prefix "ianpf-zone " drop
    meta mark & 0xf0 != 0 meta mark & 0x0f == 0 ct state != { established, related } ct mark & 0x20000000 == 0 counter drop comment "garde-routage"
```

DNS chiffré par adresse IP pour les comptes en tunnel complet (leurs paquets ont le repère d'entrée 0) — à côté
des règles DoH existantes :

```
    ct mark & 0x10000000 != 0 ip daddr @doh4 tcp dport { 443, 853 } counter reject with tcp reset comment "DoH par IP (VPN)"
    ct mark & 0x10000000 != 0 ip daddr @doh4 udp dport { 443, 853 } counter drop comment "DoH/QUIC par IP (VPN)"
```

Dans `chain box`, **avant** `meta mark & 0xf0 == 0x10 counter drop comment "rien d'autre depuis Internet"` :

```
    udp dport 51821-51839 accept comment "VPN site à site (WireGuard)"
$( if [ -e /var/lib/ianpf/vpn/ipsec-actif ]; then
     echo '    udp dport { 500, 4500 } accept comment "IPsec IKEv2 (activé)"'
     echo '    meta l4proto esp accept comment "IPsec ESP (activé)"'
   fi )
```

et **après** cette règle (intérieur et VPN seulement, jamais Internet), à côté de `tcp dport { 22, 8443 }` :

```
    tcp dport $PORTAIL_VPN accept comment "portail VPN des utilisateurs"
```

avec, en tête du script : `PORTAIL_VPN=$(jq -r '.reglages.portail_port // 8445' /etc/ianpf/vpn/vpn.json 2>/dev/null)`
puis `[[ $PORTAIL_VPN =~ ^[0-9]{4,5}$ ]] || PORTAIL_VPN=8445`. (La ligne existante
`iifname "wg-ianpf" meta l4proto { tcp, udp } th dport 53 accept` reste.)

À la fin, après `ianpf_inventaire.py --reappliquer` (zones et ports ont pu changer) :

```
python3 -I -B /opt/ianpf/agent/ianpf_vpn.py --appliquer-nft >/dev/null 2>&1 || alerter - "Droits du VPN non rechargés : les accès VPN restent fermés (chaîne vpn_acces)."
```

Mode routeur : mêmes lignes (la garde de routage n'existe pas) ; le VPN ajoute lui-même la traduction d'adresse de
`RESEAU_VPN` vers les ports WAN de `reseau.json` (tunnel complet). Rappel : quand `ianpf-vpn` active ou coupe
IPsec, il crée/efface `/var/lib/ianpf/vpn/ipsec-actif` puis relance `ianpf-pare-feu` (`--no-block`).

### 5.3 `install.sh`

```bash
# 1/7 paquets : ajouter à la liste apt-get
  strongswan-swanctl charon-systemd libstrongswan-standard-plugins python3-argon2
# juste après l'installation : IPsec désactivé par défaut (ajouter strongswan à la boucle « disable --now »)
for s in suricata unbound smbd nmbd crowdsec-firewall-bouncer strongswan; do systemctl disable --now $s >/dev/null 2>&1 || true; done
# modules noyau (l'unité ianpf-vpn n'a pas le droit de les charger)
printf 'wireguard\nxfrm_interface\n' > /etc/modules-load.d/ianpf-vpn.conf; modprobe wireguard 2>/dev/null; modprobe xfrm_interface 2>/dev/null || true
# utilisateur du portail (aucun shell, aucun groupe partagé avec ianpf-ui)
id ianpf-vpnp >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-vpnp
install -d -m 700 /etc/ianpf/vpn /etc/ianpf/vpn/attente /etc/ianpf/vpn/sites /etc/ianpf/vpn/ipsec /var/lib/ianpf/vpn
[ -e /etc/ianpf/vpn/ipsec/swanctl-ianpf.conf ] || install -m 600 /dev/null /etc/ianpf/vpn/ipsec/swanctl-ianpf.conf
mkdir -p /etc/swanctl/conf.d /etc/strongswan.d
ln -sfn /etc/ianpf/vpn/ipsec/swanctl-ianpf.conf /etc/swanctl/conf.d/ianpf.conf
install -m 644 "$SRC"/etc/strongswan-charon-ianpf.conf /etc/strongswan.d/charon-ianpf.conf
# 5/7 unités : REMPLACER le bloc « cat > $UNITS/ianpf-vpn.service <<EOF … EOF » (oneshot) par
install -m 644 "$SRC"/etc/ianpf-vpn.service "$SRC"/etc/ianpf-vpn-portail.service $UNITS/
# banc : strongSwan dans l'espace réseau de la box (ajouter « strongswan » à la boucle des drop-in NSOPT)
for s in rspamd redis-server postfix postfix@- crowdsec crowdsec-firewall-bouncer strongswan; do
# ianpf-ui.service : ajouter -/var/lib/ianpf/vpn à InaccessiblePaths (journal lu par le service d'actions)
# 7/7 : LISTE — ajouter ianpf-vpn-portail juste après ianpf-vpn
LISTE="ianpf-ecran.path ianpf-pare-feu ianpf-vpn ianpf-vpn-portail ianpf-unbound …"
```

`bin/ianpf-desinstaller` : arrêter/retirer `ianpf-vpn-portail`, supprimer l'utilisateur `ianpf-vpnp`, retirer
`/etc/swanctl/conf.d/ianpf.conf`, `/etc/strongswan.d/charon-ianpf.conf`, `/etc/modules-load.d/ianpf-vpn.conf`,
et les tables `inet ianpf_vpn_acces`, `bridge ianpf_vpn_acces`, `ip ianpf_vpn`.

### 5.4 `outils/construire-version.sh` (SBOM, bloc `DEPS`)

```
strongswan-swanctl	GPL-2.0-or-later	requis	VPN IPsec IKEv2 (désactivé par défaut)
charon-systemd	GPL-2.0-or-later	requis	VPN IPsec IKEv2 : démon lancé seulement si IPsec est activé
libstrongswan-standard-plugins	GPL-2.0-or-later	requis	VPN IPsec : greffons openssl (ECP, AES-GCM)
python3-argon2	MIT	requis	VPN : empreintes argon2id des mots de passe des utilisateurs
```

(`wireguard-tools`, `qrencode`, `conntrack`, `python3-cryptography` y sont déjà.) La garde « aucune clé privée »
du script ne voit rien dans ce lot (aucun bloc PEM). Rappel : le script REFUSE tout `*.bak*` de l'arbre — les
sauvegardes `.bak_` de ce lot et des autres sont à retirer avant de construire une version.

### 5.5 Autres briques

- `bin/ianpf-conf.sh` : ajouter `RESEAU_VPN` à la liste des clés lues.
- `agent/ianpf_commun.py` : `RESEAU_VPN` lu dans `ianpf.conf` (défini APRÈS `lire_conf`) :
  `RESEAU_VPN = ipaddress.ip_network(lire_conf().get("RESEAU_VPN") or "10.98.0.0/24", strict=False)`.
- `etc/unbound-ianpf.conf` + `bin/ianpf-unbound-conf` : `access-control: @RESEAU_VPN@ allow` au lieu de
  `10.98.0.0/24`, et `-e "s#@RESEAU_VPN@#${RESEAU_VPN:-10.98.0.0/24}#"` dans le `sed`.
- `agent/ianpf_regles.py` : accepter `ip` en liste (§ 3).

## 6. RGPD et matériel

- **Données** : identifiant, nom affiché, groupes, appareils (nom, clé publique, adresse VPN), journal des
  connexions. Base légale : intérêt légitime (sécurité du système d'information, contrôle des accès). Pas d'adresse
  électronique, pas de téléphone (minimisation).
- **Journal** : connexion/déconnexion, adresse VPN, **adresse publique tronquée** (/24 en IPv4, /48 en IPv6),
  octets ; conservation réglable **30 à 365 jours, 180 par défaut** (recommandation de 6 mois à 1 an pour la
  journalisation des accès), purge horaire automatique ; lisible par l'administrateur seulement. Le journal
  général du pare-feu (créations, révocations, blocages) garde sa durée propre (30 jours).
- **Secrets** : mots de passe hachés (argon2id/scrypt), secrets TOTP et clés privées root 0600, jamais dans un
  journal ni dans le contrat ; clé privée d'appareil jamais gardée ; mot de passe initial et clé IPsec générée
  montrés une seule fois ; journalisation de charon au niveau 1.
- **Information** : le portail affiche les données traitées, la durée et le responsable de traitement (l'exploitant
  du pare-feu). À ajouter au registre des traitements et à l'AIPD de l'exploitant : « accès distant VPN ».
- **Sous-traitants / transferts** : aucun (tout reste sur le pare-feu ; aucune donnée envoyée à l'extérieur).
- **Matériel modeste** (Celeron / série N, 8 Go, sans GPU) : WireGuard noyau ; nftables en ensembles (une règle par
  compte × droit × protocole) ; service Python ≤ 192 Mo, relevé toutes les 30 s ; hachage limité à 2 calculs
  simultanés (32 Mo chacun). **Matériel puissant** : rien ne change, aucun réglage dépendant du matériel.

## 7. Ce qui reste NON PROUVÉ (pas d'accès au banc)

Prouvé ici seulement : `py_compile` de tous les fichiers Python, `bash -n` des scripts, et des essais locaux
(Windows, commandes système neutralisées) : comptes, politique de mot de passe, TOTP (rejeu refusé), blocage après
5 essais, 2e facteur exigé avant tout, clé retirée une seule fois, appareils, droits (refus des droits invalides),
jeton d'appairage entre deux instances (altération détectée, empreintes identiques), IPsec (texte swanctl),
compilation nftables (relue), contrat ; rendu réel des 8 pages d'administration dans l'interface et parcours complet
du portail (FastAPI TestClient) ; 24 langues (mêmes clés, mêmes paramètres).

À prouver sur le banc avec `banc/preuve-vpn.sh` (après intégration des § 5.1 à 5.3) :
- chargement réel du fichier nft par nftables (syntaxe des marques `ct mark … or`, chaîne `bridge … output`) ;
- le contrôle par port de sortie en mode pont (V8 : caméra refusée alors que serveur permis, même sous-réseau) —
  repose sur la conservation de la marque du paquet routé jusqu'au crochet `output` du pont ;
- `wg syncconf` dans l'espace `rp-box`, relevé des poignées de main, journal (V13), révocation (V14) ;
- DNS imposé et filtré par le tunnel (V11), alerte Suricata avec l'adresse VPN (V12) ;
- site à site entre deux instances (S1-S6), S5 exige la condition ajoutée à la garde de routage ;
- IPsec IKEv2 réel avec strongSwan (I1-I4) : interface `xfrm-ianpf` + `if_id`, `install_routes = no`, charon dans
  l'espace réseau du pare-feu par drop-in, NAT-T à travers la Freebox simulée ;
- unités systemd (`LoadCredential`, durcissement), démarrage du portail en `ianpf-vpnp`.
- Non couverts par le banc : clients réels Windows/macOS/Android/iOS (QR code et import), interopérabilité avec un
  vrai Sophos / Fortinet / Freebox Pro, montée en charge (centaines d'appareils).
