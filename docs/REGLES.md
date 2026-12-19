# Règles de pare-feu lisibles, objets et redirections — format et contrats

Brique : `agent/ianpf_regles.py` (compilateur, simulation, retour arrière), `bin/ianpf-regles` (ligne de commande),
`ui/modules/regles.py` + `ui/gabarits/{regles,objets,nat}.html` (interface), `banc/essai-regles.py` (essais
unitaires), `banc/preuve-regles.sh` (preuves sur le banc).

## 1. `/etc/ianpf/regles.json` (root:ianpf-ui 640, écrit seulement par le service d'actions)

```json
{
 "version": 1,
 "prochain": 7,                                   // numéro du prochain identifiant r<n> / n<n> (jamais réutilisé)
 "objets": {
  "machines": {"nas": {"ip": "192.168.2.30", "mac": "", "libelle": "NAS du bureau"}},       // ip et/ou mac
  "groupes":  {"compta": {"membres": ["pc_marie", "pc_paul"], "libelle": ""}},              // machines seulement
  "reseaux":  {"partenaire": {"cidr": "203.0.113.0/24", "libelle": ""}},
  "services": {"erp": {"ports": ["tcp/8000-8010", "udp/5000", "tcpudp/5060", "icmp"], "libelle": ""}},
  "horaires": {"bureau": {"jours": ["lun","mar","mer","jeu","ven"], "debut": "08:00", "fin": "18:00", "libelle": ""}}
 },
 "regles": [   // lues dans l'ordre : la première qui correspond décide ; sinon règle implicite = matrice des zones
  {"id": "r1", "nom": "Compta vers l'ERP", "actif": true,
   "source": ["groupe:compta", "vpngroupe:compta"],          // tout | internet | zone:<id> | machine:<id> | groupe:<id>
   "destination": ["machine:nas"],                            // | reseau:<id> | vpn:<utilisateur> | vpngroupe:<groupe>
   "service": ["erp", "web"],                                 // tout | services de l'objet | services communs | services.json
   "horaire": "bureau",                                       // ou null = toujours
   "action": "autoriser",                                     // autoriser | bloquer | refuser
   "journaliser": true, "commentaire": ""}
 ],
 "nat": [      // redirections de ports : mode routeur seulement
  {"id": "n2", "nom": "Enregistreur", "actif": true, "wan": "wan1", "proto": "tcp",   // tcp | udp | tcpudp
   "port_ext": "8080", "ip_int": "192.168.3.10", "port_int": "443",                 // port_ext : « 8080 » ou « 8000-8010 »
   "source_autorisee": ["reseau:partenaire"], "commentaire": ""}                     // tout | machine | groupe | reseau
 ]
}
```

Règles de validation (refus = rien ne change) : identifiants `[a-z][a-z0-9_]{0,15}` (services : 24 caractères),
« tout » toujours seul, IPv4 seulement, réseaux /8 au plus large, adresses matérielles unicast, ports 1-65535,
heures `HH:MM` (début ≠ fin ; une plage qui passe minuit continue le lendemain), libellés sans caractère de
contrôle. Un objet utilisé ne se supprime pas. Une machine sans IP ne sert qu'en source. Redirection : adresse
interne dans une zone du pare-feu (ni le pare-feu, ni réseau, ni diffusion), jamais sur 22, 25, 53, 8443, 51820.
**Aucun texte saisi n'arrive dans nft** : seules des valeurs reformatées (ipaddress, entiers, motifs stricts).

## 2. Ce qui est chargé (une transaction `nft -f`, avec `TZ=UTC`)

- `inet ianpf` chaîne `regles_admin` (vidée puis remplie), un compteur nommé `rg_<id>` par règle
  (« touchée N fois » = connexions nouvelles), journal limité à 5/s, préfixe `ianpf-regle <id> <A|B|R> ` ;
  toutes les lignes portent `ct state new`. Autoriser = `accept` (le flux reste inspecté par Suricata, chaîne
  `inspection` priorité 10) ; bloquer = `drop` ; refuser = `reject with tcp reset` / `icmpx admin-prohibited`.
- `inet ianpf_regles` (table propre à la brique, remplacée d'un bloc) : chaîne `dnat`, hook prerouting
  priorité `dstnat - 5`, compteurs `nat_<id>`. Le transit des flux redirigés est permis en tête de
  `regles_admin` (`ct status dnat`).
- Horaires : convertis en UTC ici (décalage courant) ; nft ne convertit rien (TZ=UTC) et `meta day`, calculé
  en UTC par le noyau, reste cohérent. Recharger chaque jour après le changement d'heure (minuteur, § 5).
- Un utilisateur ou groupe VPN absent du fichier VPN ne produit AUCUNE ligne (jamais « tout »).

Retour arrière : chaque changement garde l'ancien jeu (`/var/lib/ianpf/regles/precedent.{nft,json}`) et pose
`attente.json` ; un surveillant (`systemd-run`, unité `ianpf-regles-retour-*`) remet l'ancien jeu à 90 s sans
confirmation. La page de l'interface qui suit le changement confirme seule (script) ou par « Garder ces règles ».
Un nouveau changement venu de l'interface vaut confirmation du précédent. Au démarrage, une attente échue est
annulée par `ianpf-regles recharger`.

## 3. Contrat avec la brique VPN : `/var/lib/ianpf/vpn-utilisateurs.json`

```json
{"marie": {"ip": "10.98.0.2", "groupes": ["compta"]},
 "paul":  {"ip": "10.98.0.3", "groupes": ["compta", "direction"]}}
```

- Propriétaire root, mode 640 (root:ianpf-ui) ; écrit atomiquement (fichier temporaire + `rename`).
- Utilisateur et groupe : `[a-z0-9][a-z0-9_.-]{0,31}` ; `ip` = adresse FIXE de l'utilisateur dans le réseau VPN
  (`RESEAU_VPN` de ianpf.conf, défaut `10.98.0.0/24`) ; interface `VPN_INTERFACE` (défaut `wg-ianpf`).
  Une entrée invalide est ignorée (la règle ne vise alors personne).
- Après chaque changement du fichier : `ianpf-regles recharger`.
- Avant de supprimer un utilisateur ou un groupe, l'interface VPN peut prévenir : `ianpf-regles utilise vpn <u>` /
  `utilise vpngroupe <g>` (code 1 = utilisé). La suppression reste sûre : la règle ne vise plus personne.
- Les règles visent `iifname "wg-ianpf" ip saddr <ip>` (source) / `oifname "wg-ianpf" ip daddr <ip>` (destination).
  La chaîne `vpn_acces` de la brique routeur/VPN doit être appelée APRÈS `regles_admin`.

## 4. Contrat avec la brique routeur / pare-feu

- **Mode routeur** : dans la chaîne de transit (`forward`) de la table `inet ianpf`, `jump regles_admin` APRÈS
  `ct state established,related accept` et les protections non contournables (quarantaines, menaces, anti-
  usurpation), AVANT `jump vpn_acces` et la matrice des zones. La chaîne est créée vide par le pare-feu
  (`add chain inet ianpf regles_admin`) et n'est jamais vidée par lui.
- `reseau.json` : zone → interface = `interface` si présent, sinon `port` (vlan null) ou `port.vlan` ; WAN →
  `interface` si présent (obligatoire en PPPoE, ex. `ppp0`), sinon `port`. Matrice non décrite entre deux zones =
  bloquée (c'est ce que la simulation annonce) ; vers Internet = interrupteur `internet` de la zone.
- Avant de supprimer une zone ou un accès Internet : `ianpf-regles utilise zone <id>` / `utilise wan <id>` → refuser
  si code 1. Après tout changement de `reseau.json` : `ianpf-regles recharger`.
- La traduction d'adresses sortante (masquerade) reste à la brique routeur.
- **Mode pont** : zones = repères `meta mark` posés par `bin/ianpf-pare-feu` (entrée bits 4-7 : 1 Internet,
  2 PC, 3 caméras, 4 serveurs ; sortie bits 0-3). Zones prises dans `reseau.json` (port = PORT_LAN / PORT_CAM /
  PORT_SRV) ou, à défaut, `pc`, `cam`, `srv` d'après ianpf.conf. Pas de redirection de port en pont.

## 5. Service d'actions, démarrage, minuteur

Action `regles` (liste fermée), opérations `lire`, `journal`, `simuler`, `confirmer`, `changer` (SENSIBLE :
reconfirmation par code). `changer` porte UNE modification et l'empreinte (`base`) du fichier lu : refus
`conflit` si une autre fenêtre a changé les règles entre-temps.

Minuteur conseillé (changement d'heure) : `ianpf-regles recharger` chaque jour à 03:05 et au démarrage après
`ianpf-pare-feu` (le pare-feu l'appelle déjà en fin de chargement).

## 6. RGPD et matériel

- Journal : seulement les règles cochées « noter », 5 lignes/s au plus, dans le journal noyau du pare-feu
  (adresses IP source/destination : donnée personnelle indirecte, finalité sécurité, durée = rotation du
  journal système ; jamais envoyé hors du pare-feu). Compteurs : nombres seuls.
- Coût : une règle = quelques lignes nft (ensembles anonymes, plafond 256 lignes par règle et 6000 au total) ;
  négligeable sur un petit processeur comme sur un gros serveur. Aucune dépendance ajoutée (python3 + nft).
