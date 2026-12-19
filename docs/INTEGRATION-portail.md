# Intégration du connecteur « portail ElectroniSafe »

Ce lot **ne modifie aucun fichier existant**. Il ajoute :

| Fichier | Rôle |
|---|---|
| `agent/ianpf_portail.py` | connecteur (service + commandes ponctuelles) |
| `ui/modules/portail.py`, `ui/gabarits/portail.html` | page `/portail` |
| `ui/langues/portail/<code>.json` | 24 langues de l'UE (70 clés chacune) |
| `banc/faux-portail.py` | faux portail HTTP du banc (198.51.100.90:8090, dans `rp-net`) |
| `banc/preuve-portail.sh` | preuves sur le banc (tableau Markdown) |

Les lignes à reporter dans les fichiers existants sont données ci-dessous (§ 3 à § 6).

## 1. Principe

- Le logiciel complet **et** ses mises à jour de sécurité sont gratuits pour tous (GPL-3.0, Cyber Resilience Act).
  En version gratuite, la mise à jour se fait à la main : `ianpf-maj telecharger` / `installer`, ou les boutons
  « Vérifier les mises à jour » et « Installer » de la page `/portail` (§ 6).
- L'abonnement facultatif (mensuel, 1 an, 2 ans ; payé par Stripe depuis la page Abonnement, tarifs affichés dans cette page)
  comprend **seulement** : mises à jour automatiques ; sauvegarde chiffrée de la configuration par le portail, illisible
  pour lui (AES-GCM, clé tirée du code de récupération montré une fois à la liaison) ; alertes du portail sur le
  téléphone (application ntfy reliée au serveur ntfy d'ElectroniSafe hébergé dans l'UE, courriel de secours facultatif, événements critiques seulement, 20 par
  heure au plus) ; console multi-sites dans l'espace client (état de chaque pare-feu relié, nom du site, dernier rapport).
- Une option n'agit que si le portail la propose **et** si l'administrateur l'accepte sur le pare-feu. « Sauvegarder » et
  « Restaurer » sont masqués et refusés si la licence ne comprend pas la sauvegarde. À l'expiration ou à la résiliation,
  seules ces options s'arrêtent.
- Espace client : `https://portail.electronisafe.cloud/pare-feu/espace/` (compte créé à l'achat par courriel
  d'invitation, TOTP obligatoire) : licences, résiliation / reprise, renouvellement, « Libérer pour réinstallation »
  (code TOTP, 3 fois par 30 jours), factures, sauvegardes, alertes, console, compte (mot de passe, export, suppression).
- Le connecteur est **désactivé par défaut** : sans `/etc/ianpf/portail.json` (droits 600), aucune connexion n'est
  ouverte (l'unité a `ConditionPathExists`, et le code renvoie avant toute opération réseau).
- **Aucune fonction de sécurité ne dépend de la licence** : portail absent, expiré, piégé ou injoignable → le pare-feu
  continue normalement. Les événements du connecteur sont de gravité « info » et de type `portail`, exclu du feu.

## 2. Où tourne le connecteur : dans l'espace réseau du pare-feu

**Décision : le connecteur tourne dans l'espace réseau du pare-feu** (`NetworkNamespacePath=/run/netns/$NETNS` quand
`NETNS` est réglé, comme Suricata et Unbound ; rien en production, où `NETNS` est vide et le pare-feu est l'hôte).

Justification :
1. **Fidélité à la production.** En production, le connecteur sort par les interfaces du pare-feu. Sur le banc,
   l'équivalent est `rp-box`. Le faire tourner sur l'hôte prouverait un chemin réseau qui n'existe pas chez le client.
2. **Le banc l'impose.** `rp-box` a une route vers 198.51.100.0/24 par 10.99.0.254 (la Freebox simulée). L'hôte n'en a
   pas : sa route par défaut part vers le vrai Internet, où 198.51.100.90 (plage de documentation) ne répond pas.
3. **Mesure de « rien ne part ».** Toute connexion du connecteur arrive par `rp-fai` dans `rp-net`, où un compteur
   nftables (paquets SYN vers :8090) la voit. Sur l'hôte, rien ne la verrait.
4. **Mêmes règles que le pare-feu.** La sortie est soumise aux mêmes règles nftables que le reste du pare-feu.

L'interface (`ianpf-ui`) tourne sur l'hôte, dans son bac à sable. Elle **ne parle jamais au portail** : elle dépose une
demande (`/var/lib/ianpf/portail/demande.json`, 600, effacée à la lecture, valable 5 min) et lance
`ianpf_portail.py <relier|delier|sauvegarder|restaurer>` par `systemd-run`, dans l'espace réseau du pare-feu
(`--property=NetworkNamespacePath=…`). La licence et le code de récupération ne passent **jamais** en argument de
commande ni dans le journal systemd. Le code est remis à la page dans `code-a-montrer` (600), affiché une fois puis
effacé (au bout d'1 h s'il n'est pas consulté).

## 3. `install.sh` — lignes à ajouter

**Paquets** (étape 1/7), ajouter au `apt-get install` principal :

```bash
  python3-cryptography
```
(AES-256-GCM. Paquet Ubuntu, aucune dépendance hors distribution. scrypt vient de `hashlib`.)

**Dossiers** (étape 2/7, après `mkdir -p /opt/ianpf-versions …`) :

```bash
mkdir -p /var/lib/ianpf/portail; chmod 700 /var/lib/ianpf/portail
```

**Réglage** (étape 2/7, après la ligne `INVENTAIRE_JOURS`) :

```bash
grep -q '^PORTAIL_URL=' /etc/ianpf/ianpf.conf || printf '\n# Portail ElectroniSafe (facultatif) : HTTPS seulement, serveurs dans l UE.\n# Vide = aucun portail proposé ; rien ne part tant que la box n est pas reliée (page /portail).\nPORTAIL_URL=\n' >> /etc/ianpf/ianpf.conf
```

`PORTAIL_URL` est **vide par défaut**. Il sert seulement à pré-remplir le formulaire « Relier ». L'adresse réellement
utilisée est celle de `portail.json`, recopiée dans `PORTAIL_URL` après une liaison réussie. `bin/ianpf-conf.sh` n'a pas
besoin de la connaître : aucun script bash ne la lit.

**Unité** (étape 5/7, après `ianpf-inventaire.service`). Durcissement **propre à cette unité** : `$DURCI` n'est pas
repris, car il ouvre `/etc/ianpf` en écriture et le connecteur doit seulement le lire.

```bash
cat > $UNITS/ianpf-portail.service <<EOF
[Unit]
Description=IA-N Pare-feu - connecteur portail ElectroniSafe (facultatif, inactif sans licence)
After=network-online.target ianpf-pare-feu.service
ConditionPathExists=/etc/ianpf/portail.json
$DEP
[Service]
$NSOPT
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_portail.py demon
# s'arrête seul (code 0) quand la box est déliée ; relancé seulement sur erreur
Restart=on-failure
RestartSec=60
Nice=10
MemoryMax=96M
CPUQuota=10%
TasksMax=16
NoNewPrivileges=yes
ProtectSystem=strict
# liste d'AUTORISATION (vérification de 937cc39, V-M1) : tout /var/lib/ianpf en lecture seule sauf le dossier du
# service ; ses évènements vont dans portail/evenements-service.jsonl, versés au journal par l'agent après contrôle
ReadOnlyPaths=/var/lib/ianpf
ReadWritePaths=/var/lib/ianpf/portail
Environment=IANPF_VERROU=/var/lib/ianpf/portail/.verrou-service IANPF_EVTS_SERVICE=/var/lib/ianpf/portail/evenements-service.jsonl
ReadOnlyPaths=/etc/ianpf
InaccessiblePaths=-/etc/ianpf/tls/cle.pem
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
RestrictNamespaces=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
```

Notes :
- `AF_UNIX` sert à `systemctl is-active` (couleur du feu) et à `systemd-run` (mise à jour automatique, lancée hors
  du bac à sable dans l'unité passagère `ianpf-maj-operation`, la même que la page `/mises-a-jour` : une seule
  opération de mise à jour à la fois).
- `CapabilityBoundingSet=` vide : le connecteur lit `/etc/ianpf` en tant que propriétaire (root). Si un fichier de
  `/etc/ianpf` appartient à un autre utilisateur, ajouter `CAP_DAC_READ_SEARCH`.
- La **restauration** écrit dans `/etc/ianpf`. Elle n'est jamais faite par ce service, toujours par une unité
  passagère lancée depuis la page (`ianpf-portail-operation`).
- Le service ne prend jamais la clé TLS : `InaccessiblePaths`, et l'archive l'exclut.

**Démarrage** (étape 7/7), ajouter `ianpf-portail` à `LISTE`. L'unité est activée mais ne démarre pas sans licence :

```bash
LISTE="$LISTE ianpf-portail"
```

## 4. `bin/ianpf-maj` — changement recommandé (une ligne)

Une fois l'unité activée, `lister_unites` la compte dans le contrôle de santé. Sans licence, ce n'est pas gênant
(`ConditionResult=no` est accepté). En revanche, une panne du connecteur ne doit **jamais** bloquer une mise à jour de
sécurité. Ajouter `portail` à la liste des exclusions :

```bash
    | grep -Ev '^ianpf-(banc|banc-machines|listes|ia|ecran|sauvegardes|maj.*|portail)\.service$' | tr '\n' ' ' || true
```

## 5. `bin/ianpf-conf.sh`

Aucun changement : aucun script bash ne lit `PORTAIL_URL`.

## 6. Mise à jour gratuite à la main

Le bouton se trouve dans **la page `/portail`**, section « Mises à jour (gratuites pour tous) ». Il est visible avec ou
sans licence. Le code vient des sources publiques par défaut (GitHub Releases, Codeberg, miroirs `MAJ_URL` /
`MAJ_MIROIRS` : voir `ianpf-maj sources`), jamais du portail ; seul `MAJ_SOURCES_PUBLIQUES=non` sans miroir le coupe :
- « Vérifier les mises à jour » → `ianpf_portail.py verifier-maj` → `ianpf-maj telecharger` (dernière version annoncée
  par `MAJ_URL/DERNIERE`, signature + SBOM + sommes vérifiées, dépôt dans `/var/lib/ianpf/maj/depot`). Le résultat
  est affiché (`/var/lib/ianpf/portail/verification.json`).
- « Installer la version X » (une ligne par archive signée du dépôt) → `ianpf-maj installer` (bascule A/B, santé,
  retour automatique).

Pour que le même bouton apparaisse aussi sur `/mises-a-jour` (changement **facultatif** dans `ui/gabarits/mises_a_jour.html`,
le module `mises_a_jour.py` n'a pas besoin de changer, la route est servie par `portail.py`) :

```html
<form method="post" action="/portail/verifier-maj" class="ligne">
  <input type="hidden" name="csrf" value="{{ csrf }}">
  <button class="bouton">{{ _('portail.maj_verifier') }}</button>
</form>
```
(Après la vérification, la page renvoie vers `/portail`, et l'archive vérifiée apparaît aussi dans la liste du dépôt
de `/mises-a-jour`.)

## 7. Protocole (version 1)

JSON sur HTTPS. Chaque appel envoie `Authorization: Bearer <jeton>`, sauf la liaison, et `User-Agent: IA-N-Pare-feu-portail/1`.
Aucune redirection n'est suivie. Aucun mandataire d'environnement n'est utilisé. Délai : 10 s par opération réseau,
20 s au plus pour lire une réponse. Réponse bornée à 1 Mo : au-delà, elle est rejetée (`trop_grande`).

| Appel | Corps envoyé | Réponse attendue (le reste est ignoré) |
|---|---|---|
| `POST /api/v1/liaison` | `{protocole, licence, version}` | `{site, jeton, region:"ue", options?, expire?, annonce?}` |
| `POST /api/v1/rapport` | rapport (§ 8) | `{ok?, options?, expire?, annonce?}` |
| `POST /api/v1/alerte` | `{protocole, site, type, heure, gravite}` | `{ok?}` |
| `PUT /api/v1/sauvegarde` | octets chiffrés (`application/octet-stream`) | `{ok?}` |
| `GET /api/v1/sauvegarde` | — | octets chiffrés (≤ 1 Mo) ; en-tête `X-Ianpf-Repli: 1` si le portail sert la sauvegarde précédente (la dernière est abîmée) |
| `POST /api/v1/deliaison` | `{protocole, site}` | ignorée |

Validation stricte :
- `site` : `[a-z0-9_-]{4,40}` ;
- `jeton` : `[A-Za-z0-9_-]{32,128}` ;
- `region` doit valoir `"ue"`, sinon la liaison est refusée (`hors_ue`). C'est une déclaration contractuelle du
  portail : le pare-feu ne peut pas vérifier où sont les serveurs ;
- `options` : objet avec exactement les booléens `maj_auto`, `sauvegarde`, `alertes`. Sinon, l'objet entier est ignoré ;
- `expire` : `AAAA-MM-JJ` ;
- `annonce` : `{"version": "x.y.z[-suffixe]"}` exactement.

Toute autre clé (`commande`, `executer`…) est ignorée. Elle est notée dans l'état et dans un événement « info », au
plus une fois par heure.

Codes HTTP : 401/403 → licence « expirée » : rapport toutes les 6 h seulement, alertes, sauvegardes et mises à jour
automatiques arrêtées. 3xx → `redirection`. Autres codes → `statut`. Erreur réseau → `injoignable`.

**Seule « commande » possible du portail** : annoncer un numéro de version. Il faut que l'option `maj_auto` soit
active, que la licence soit valide et que la version soit plus récente que la version installée. Alors
`ianpf_portail.py maj-auto <version>` lance `ianpf-maj telecharger <version>`. Le code vient des **sources publiques**
(GitHub Releases, Codeberg, miroirs ; HTTPS), jamais du portail. Puis `ianpf-maj installer` vérifie la signature, la SBOM et le plancher
anti-retour, fait la bascule A/B, contrôle la santé et revient en arrière automatiquement si besoin. Une même version
est tentée au plus une fois toutes les 6 h. Si toutes les sources ont été coupées (`MAJ_SOURCES_PUBLIQUES=non` sans miroir), rien n'est lancé
(`maj_url_absent`). Portail injoignable, lent ou saturé : mode dégradé (nouvelle tentative après 15 min, 30 min…
jusqu'à 6 h, ±20 % de hasard, `Retry-After` respecté ; alertes et sauvegarde en attente, file bornée à 1 h / 20
alertes) ; la protection n'est pas concernée. Preuve : `banc/preuve-resilience.sh`.

Sauvegarde :
- format : `IANPFS01` (8 o) ‖ sel (16 o) ‖ nonce (12 o) ‖ AES-256-GCM(archive tar.gz), données associées = `IANPFS01‖sel` ;
- clé : `scrypt(code, sel, n=2^15, r=8, p=1)`, 32 o. Le code fait 30 caractères (≈ 148 bits). Il est montré une
  seule fois ; le pare-feu ne garde que la clé dérivée et le sel (dans `portail.json`, 600) ;
- l'archive contient les seuls fichiers de `/etc/ianpf` qu'une restauration peut réécrire (liste positive :
  `ianpf.conf`, réglages JSON et listes validés, `switchs.conf` et `switchs/`, et des règles Suricata le seul
  `regles/ia-validees.rules` : une règle = un `sid` de la plage 9901000-9901999, repassée par le contrôle des règles de
  l'IA et IDENTIQUE à sa reconstruction (gravité, `classtype`, `metadata`, préfixe du message et `rev` jamais pris de
  l'archive : X-B1), ni `config` ni `detection_filter` ; un `threshold` bien formé, permis par le contrôle des règles de
  l'IA, est gardé (vérification de 1c4adb8, X-M1)), chacun passé aux mêmes
  contrôles qu'au retour (vérification de 937cc39, V-B2). Un fichier refusé par ces contrôles n'est pas sauvegardé et
  la page Portail le dit (« Non sauvegardé », W-B9). `switchs.conf` est jugé APRÈS les secrets `switchs/<nom>`, avec les
  seuls secrets gardés ; un secret local n'est repris que pour la même adresse ET le même rôle ; adresses des switchs
  dans 10/8, 172.16/12, 192.168/16, le lien local 169.254/16, ou 100.64/10 s'il est déclaré réseau interne de CE
  pare-feu (`BOX_RESEAU`, `RESEAUX_INTERNES`) ; jamais une adresse que la passerelle enverrait sur Internet (W-H1,
  W-B6 ; même règle pour la surveillance des switchs, vérification de 1c4adb8). Note de version : un switch géré par une
  adresse publique n'est plus surveillé ni sauvegardé (refus nommé dans le journal des évènements).
  Jamais : clés, `portail.json`, `code-installation`, réglages de l'IA, autodéfense, codes et réglages des postes ; le
  résumé de la restauration rappelle ce qui est à refaire à la main après une réinstallation (V-B3). Elle est limitée à
  900 ko ;
- réglages de `ianpf.conf` propres à CE pare-feu (V-M3) : la valeur en place est gardée telle quelle, jamais celle de
  l'archive, pour tout ce qui envoie des données vers l'extérieur (assistance, alertes, statistiques, défi du courrier,
  fournisseur d'IA), désigne une ancre de confiance (`ASSISTANCE_AC`, limitée à `/etc/ianpf/assistance/`), dit qui
  joint l'administration ou échappe aux blocages (`ADMIN_DEPUIS`, `UI_ECOUTE`, `UI_PORT`, `POSTES_ADMIN*`,
  `LISTE_BLANCHE`) ou abaisse une protection (`SSH_CLES_SEULES`, `CONTOURNEMENT`, `SWITCH_SNMP*`, `SWITCH_COUPURE`) ;
  W-M3 (vérification de 732d921) : aussi `ADMIN_CARTE`, les machines exemptées d'isolement (`DNS_INTERNES`,
  `PASSERELLE`, `BOX_IP`, `SERVEURS_CRITIQUES`, `SERVEUR_MAIL`, `SERVEURS_DHCP`, `ENREGISTREURS`), le niveau de
  protection (`ISOLEMENT_AUTO`, `ZONES_STRICTES`, `DOH_IP_BLOQUE`), les alertes et l'historique (`ALERTE_PLAFOND_HEURE`,
  `JOURNAL_JOURS`, `JOURNAL_MAX_MO`, `SEUIL_*`), `SAUVEGARDE_GEL_*`, `SAUVEGARDE_GARDER_*`, `MAIL_PASSERELLE`, `DOMAINE_MAIL` ;
  X-B10 (vérification de 1c4adb8) : aussi `APPAT_PREFIXE`, `SWITCH_PORTS_PROTEGES`, `INVENTAIRE_JOURS`,
  `IA_BUDGET_JOUR`. **À savoir** : sur une box réinstallée, un réglage gardé absent de la box (exemption, liste
  blanche…) n'est PAS repris de la sauvegarde ; il apparaît sous « gardés » et se ressaisit à la main ; les
  fichiers de choix `inspection-strict`, `antivirus-maj`, `crowdsec-capi` et `courrier-tiers` ne sont plus ni
  sauvegardés ni restaurés (à refaire à la main après une réinstallation) ;
  le résumé nomme ceux dont la sauvegarde portait une autre valeur (`agent/ianpf_portail.py`, `CONF_GARDEES`) ;
- restauration : l'archive entière est validée avant toute écriture (chemins, types, taille). Une copie de l'état
  d'avant est gardée dans `/var/lib/ianpf-restauration/avant-restauration.tar.gz` (dossier root 0700, hors de portée du
  service du portail, comme la sauvegarde ouverte et son résumé). `tls/` n'est jamais réécrit (le pare-feu
  garde son certificat et sa clé). Les fichiers en trop sont supprimés pour que le résultat soit identique, SAUF ceux
  que la sauvegarde n'a pas pu emporter (refusés par le contrôle, X-M1) : ils restent tels quels et le résumé les nomme
  (« gardés tels quels »). Ensuite,
  `ianpf-pare-feu` et `ianpf-agent` sont redémarrés.

## 8. Ce qui part vers le portail

C'est la liste **exhaustive**. Aucun autre envoi n'existe : toute sortie passe par la fonction `appeler()` de
`agent/ianpf_portail.py`, et chaque appel y est journalisé.

| Message | Quand | Champs envoyés |
|---|---|---|
| Liaison | une fois, sur « Relier » | `protocole` (1), `licence`, `version` du logiciel |
| Rapport | toutes les 15 min ; toutes les 6 h si la licence est expirée | `site`, `protocole`, `version`, `feu` (`vert`/`orange`/`rouge`), `evenements_24h` (liste de `{type, gravite, nombre}`), `isolees` (nombre), `appareils` (`{camera, objet, pc, inconnu}` : nombres), `incidents` (incidents critiques des 24 h : `{type, heure UTC, gravite}`, 50 au plus) |
| Alerte | option `alertes` : dans les 30 s après un événement critique, 20/h au plus ; après une coupure, ceux de la dernière heure seulement | `protocole`, `site`, `type`, `heure` (UTC), `gravite` |
| Sauvegarde | option `sauvegarde` : 1 fois par 24 h (nouvel essai au plus 1 fois/h en cas d'échec), ou sur « Sauvegarder » | fichier chiffré sur le pare-feu (§ 7), illisible par le portail |
| Restauration | sur « Restaurer » | requête `GET` sans corps |
| Déliaison | sur « Délier » | `protocole`, `site` |
| En-têtes de chaque requête | toujours | jeton d'accès (sauf liaison), `User-Agent: IA-N-Pare-feu-portail/1`, `Content-Type` |

`type` vient d'un vocabulaire fermé : nom de type d'événement `[a-z][a-z0-9-]{0,31}`. `gravite` vaut `critique`,
`important` ou `info`. **Jamais envoyé** : adresse IP, adresse matérielle, nom d'appareil, nom de domaine, nom de
fichier, texte ou paramètres d'un événement, contenu du trafic, clé TLS. Le rapport est fait de compteurs : les champs
`machine`, `params` et `texte` du journal ne sont jamais lus pour le construire.

**Journal de transparence** : `/var/lib/ianpf/portail/envoyes.jsonl` (640). Une ligne par envoi, écrite au moment
où il part, réussi ou non. Seules les 50 dernières lignes sont gardées. Le format est fixe :

```json
{"t": "2026-12-07T13:04:07", "adresse": "https://portail.exemple.eu/api/v1/rapport", "corps": {…tel qu'envoyé…}, "resultat": "ok"}
```

- `corps` est exactement le JSON envoyé. `licence` (et toute clé nommée `jeton`, `cle`, `cle_sauvegarde`, `code`)
  y est remplacée par `"***"`. Le jeton voyage en en-tête et n'est jamais écrit.
- Pour une sauvegarde, `corps` = `{"sauvegarde_chiffree": {"taille": <octets>, "empreinte_sha256": "<SHA-256 du fichier chiffré envoyé>"}}`.
  Le contenu n'y figure pas.
- Pour une restauration (`GET`), `corps` = `{}`.
- `resultat` = `ok` ou un code : `injoignable`, `refuse`, `redirection`, `trop_grande`, `trop_lente`, `illisible`,
  `statut`, `absent`.
- Une adresse refusée par le pare-feu (pas en HTTPS, par exemple) n'ouvre aucune connexion et n'est donc pas journalisée.

La page `/portail` affiche cette liste champ par champ (24 langues) et les 10 dernières lignes du journal.

## 9. RGPD

- **Base légale** : contrat (offre souscrite) ; donnée minimisée par construction (compteurs sans identifiant de
  personne ni d'appareil). Désactivé par défaut.
- **Sous-traitant** : le portail ElectroniSafe (hébergement UE, HTTPS). Le contrat de sous-traitance (art. 28) doit
  couvrir rapport, console multi-sites, alertes du portail (serveur ntfy d'ElectroniSafe et courriel de secours) et stockage des
  sauvegardes chiffrées (illisibles par le sous-traitant).
- **Alertes du portail (ntfy auto-hébergé)** : serveur ntfy d'ElectroniSafe (ntfy.electronisafe.cloud, même hébergement
  UE que le portail) ; un compte en lecture seule par client sur un sujet secret, mot de passe montré une fois et non
  gardé par le portail ; messages (nom du site, type d'événement, heure) gardés 24 h sur ce serveur pour les téléphones
  hors ligne. **Réveil des iPhone** : pour chaque alerte (le serveur ne sait pas quel téléphone l'attend), il prévient
  ntfy.sh (service de l'éditeur de ntfy, États-Unis), qui passe par Google Firebase et Apple. Ils reçoivent une empreinte
  du sujet, l'identifiant du message, l'heure, l'adresse et la version du serveur d'ElectroniSafe, **jamais le
  contenu** ; le contrat de sous-traitance les mentionne avec l'encadrement du transfert. Les alertes locales gratuites
  (courriel, ntfy) ne passent pas par le portail.
- **Conservation sur le pare-feu** : journal des envois = 50 lignes ; code non consulté effacé au bout d'1 h ;
  `avant-restauration.tar.gz` effacé par « Délier ». Côté portail : sauvegardes = 7 au plus, effacées après 30 jours
  et à la déliaison ; alertes du portail gardées 30 jours ; rapports : seul le dernier (des nombres, aucune donnée personnelle) est gardé, remplacé à chaque rapport, effacé après 30 jours sans rapport et à la déliaison.
- **Droits** : « Délier » coupe tout et efface les secrets locaux (licence, jeton, clé de sauvegarde, code) ;
  l'effacement côté portail est demandé par `POST /api/v1/deliaison`.
- **AIPD / registre** : ajouter les traitements « supervision à distance (facultative) », « alertes du portail » et
  « espace client » (compte, TOTP, factures), avec les données de la section 8 et les durées ci-dessus.

## 10. Matériel

- **Petit matériel** (Celeron, 8 Go, sans GPU) : un rapport toutes les 15 min. Il lit au plus la fin du journal
  (2 Mo) et l'inventaire. Le chiffrement scrypt (32 Mo, < 0,5 s) n'a lieu qu'à la liaison et à la restauration ;
  AES-GCM sur moins de 1 Mo est négligeable. Bornes : `MemoryMax=96M`, `CPUQuota=10%`, `Nice=10`.
- **Gros matériel** : aucun changement, rien ne dépend du GPU.

## 11. Essais

Hors ligne (fait, Python 3.14, `cryptography` 49), faux portail sur 127.0.0.1, 22 contrôles réussis :
- sans licence, rien ne part ;
- adresse http://, adresse avec « .. » et adresse avec identifiants refusées ;
- licence inconnue refusée ;
- liaison réussie et code au bon format ;
- rapport et alerte sans IPv4, IPv6, adresse matérielle ni domaine ou fichier, alors que les événements en
  contiennent ;
- pièges commande, redirection et réponse de 5 Mo ignorés ;
- sauvegarde illisible, mauvais code refusé, archive sans `tls/cle.pem` ;
- restauration identique, y compris avec le code en minuscules et espaces ;
- portail arrêté : `injoignable` en 2 s ;
- licence expirée → `expire` ;
- « Délier » : aucun secret restant, puis plus aucun envoi ;
- journal : licence masquée, jeton absent, format fixe.

S'y ajoutent : `ast` des 3 fichiers Python, `bash -n` du script de preuve, 24 fichiers JSON (mêmes clés et mêmes
paramètres `{…}` que `fr.json`, offre limitée aux 4 éléments décidés), et le rendu du gabarit dans 4 langues (aucune clé non
traduite, jeton CSRF dans chaque formulaire).

Sur le banc (à lancer, accès serveur non disponible pour ce lot) :

```bash
sudo /opt/ianpf/banc/preuve-portail.sh /var/lib/ianpf/preuve-portail.md
```

Le script refuse de tourner hors banc (`MODE=banc`, espaces `rp-box` et `rp-net` présents) et si le pare-feu est déjà
relié. Il ajoute 198.51.100.90 dans `rp-net` s'il manque, compte les SYN vers :8090 par nftables dans `rp-net`, et
remet tout en état en sortant (faux portail arrêté, table et adresse retirées, fichiers témoins effacés, déliaison).
