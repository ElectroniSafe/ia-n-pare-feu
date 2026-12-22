# Sources des paquets de sécurité : dépôts signés des éditeurs et veille des correctifs

*09/12/2026. Licence : GPL-3.0-or-later.*

## 1. Le constat

`install.sh` n'installe que des paquets de la distribution. C'est un bon principe : aucun `pip`, aucun script
téléchargé. Mais sur Ubuntu 26.04 LTS, les briques les plus exposées viennent du composant **universe** :

| Paquet (banc, 09/12) | Version | Composant | Exposé à |
|---|---|---|---|
| crowdsec | 1.4.6 | universe | journaux, eve.json, API locale |
| crowdsec-firewall-bouncer | 0.0.25 | universe | API locale |
| suricata, suricata-update | 8.0.3 | universe | **tout le trafic** (analyse de protocoles) |
| rspamd | 3.8.1 | universe | **courrier d'Internet** (analyse MIME) |
| redis-server | 8.0.5 | universe | boucle locale (Rspamd) |
| unbound | 1.24.2 | universe | DNS des zones |
| python3-fastapi, -uvicorn, -starlette, -h11 | 0.118 / 0.38 / 0.50 / 0.14 | universe | interface d'administration |

Sur une LTS, Canonical ne garantit les correctifs de sécurité d'**universe** qu'avec **Ubuntu Pro** (« esm-apps »).
Sans Pro, un correctif d'universe arrive seulement si un bénévole le prépare. CrowdSec 1.4.6 et son bouncer 0.0.25
sont aussi très en retard sur les versions de l'éditeur.

Les paquets de **main** (ClamAV, Postfix, Samba, strongSwan, nftables, OpenSSH, OpenSSL, python3-cryptography…)
reçoivent les correctifs de Canonical pendant toute la durée de la LTS. Ils ne sont pas concernés.

## 2. Les sources officielles signées des éditeurs

**Règle commune pour chaque dépôt ajouté :**

- clé dans `/etc/apt/keyrings/<nom>.gpg` (root 0644), jamais dans `trusted.gpg.d` ;
- dépôt en deb822 `/etc/apt/sources.list.d/ianpf-<nom>.sources`, avec `Signed-By:` qui pointe sur CETTE clé
  seulement : la clé ne vaut que pour ce dépôt ;
- **empreinte de la clé figée dans install.sh** et comparée avant usage (`gpg --show-keys --with-colons`).
  Une empreinte différente arrête l'installation. L'empreinte se relève une fois sur le site de l'éditeur ET dans
  la clé téléchargée, puis on l'écrit dans le code. Les empreintes relevées le 09/12/2026, avec leur source,
  sont au § 2.3 bis. Ne jamais en recopier une de mémoire ;
- **épinglage APT** (un seul fichier, `/etc/apt/preferences.d/ianpf-depots`). Seuls les paquets visés viennent de ce dépôt
  (Pin-Priority 990). Tout autre paquet du même dépôt est refusé (Pin-Priority -1). Un dépôt tiers ne doit jamais
  remplacer une bibliothèque du système ;
- **unattended-upgrades** : origine ajoutée à `Unattended-Upgrade::Origins-Pattern`
  (`/etc/apt/apt.conf.d/52ianpf-depots`). Sans cela, le dépôt de l'éditeur ne serait jamais mis à jour seul,
  ce qui serait pire qu'universe. Les valeurs exactes `origin=`/`label=` se relèvent avec `apt-cache policy` après
  le premier `apt-get update` ;
- **aucun `curl | sh`**, et pas non plus le script `install.crowdsec.net` de l'éditeur.

### 2.1 CrowdSec et son bouncer : dépôt packagecloud de l'éditeur (priorité 1)

| | |
|---|---|
| Dépôt | `https://packagecloud.io/crowdsec/crowdsec/any/`, suite `any`, composant `main` (forme donnée par la documentation de l'éditeur, valable pour Ubuntu et Debian ; binaires statiques). Le dépôt redirige vers un CDN (cloudfront) : normal |
| Clé | `https://packagecloud.io/crowdsec/crowdsec/gpgkey` (clé publique packagecloud du projet, ≈ 3 Ko), posée en `/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg` |
| Doc de l'éditeur | `https://docs.crowdsec.net/u/getting_started/installation/linux` |
| Version visée | CrowdSec **1.8.3** (dernière publiée, lue le 09/12/2026 sur `https://github.com/crowdsecurity/crowdsec/releases/latest`) ; bouncer `crowdsec-firewall-bouncer-nftables` 0.0.30 ou plus (nom du paquet lu sur `https://docs.crowdsec.net/u/bouncers/firewall`) |
| Taille | crowdsec ≈ 30 à 40 Mo téléchargés (binaires Go statiques, ≈ 100 à 130 Mo installés) ; bouncer ≈ 6 à 8 Mo |
| Série Ubuntu | sans objet : suite `any` (la liste des séries ubuntu/… de packagecloud ne contient pas `resolute`, mais `any/any` sert toutes les versions) |

**Gain en sécurité :** plus de trois ans de correctifs de l'éditeur. CrowdSec et le bouncer tournent en root et
lisent des données qui viennent du réseau (journaux, eve.json, API locale) : ce sont les briques les plus en
retard du produit. Les nouveautés fonctionnelles de l'éditeur (AppSec, par exemple) ne sont pas utilisées par le
produit : le changement de dépôt sert uniquement à recevoir les correctifs.

**Ce qui change dans install.sh :**

1. Avant le `apt-get install` de l'étape 1/7 : poser la clé (empreinte vérifiée), le `.sources` et l'épinglage.
   Épinglage visé :
   ```
   Package: crowdsec crowdsec-firewall-bouncer-nftables
   Pin: origin packagecloud.io
   Pin-Priority: 990

   Package: *
   Pin: origin packagecloud.io
   Pin-Priority: -1
   ```
2. Dans la liste de l'étape 1/7, remplacer `crowdsec-firewall-bouncer` (nom Ubuntu) par
   `crowdsec-firewall-bouncer-nftables` (nom de l'éditeur, nftables seul).
3. Box déjà installées : `apt-get remove crowdsec-firewall-bouncer`, puis installer la version de l'éditeur.
   Garder `/etc/crowdsec` : le nouveau paquet reprend `config.yaml`, `acquis.d`, les fichiers `parsers/s02-enrich/ianpf-*.yaml`
   et la base. La clé du bouncer est à régénérer (`cscli bouncers add`) et à reposer dans
   `crowdsec-firewall-bouncer.yaml.local` (0600). Garder le `sed` `mode: nftables`.
4. Lancer `crowdsec -t`, puis vérifier au banc : `cscli version`, `cscli metrics`, `nft list table ip crowdsec`
   (le nom de la table peut changer d'une version à l'autre : les essais du banc doivent suivre).
5. Ajouter l'origine à unattended-upgrades (règle commune).

### 2.2 Suricata : PPA de l'OISF (priorité 2)

| | |
|---|---|
| Dépôt | PPA `ppa:oisf/suricata-stable` : `https://ppa.launchpadcontent.net/oisf/suricata-stable/ubuntu/` (page : `https://launchpad.net/~oisf/+archive/ubuntu/suricata-stable`) |
| Clé | clé de signature du PPA (RSA 4096), servie par `https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x121504ADE276E141AD704A75AC10378CF205C960` (≈ 2 Ko), posée en `/etc/apt/keyrings/oisf-suricata-stable.gpg` |
| Doc de l'éditeur | `https://docs.suricata.io/en/latest/install/ubuntu.html` |
| Version visée | **1:8.0.8-0ubuntu3** (dernière du PPA, lue le 09/12/2026 sur la page Launchpad, publiée le 30/10/2026) : même branche 8.0 qu'universe (8.0.3) |
| Taille | suricata ≈ 5 à 8 Mo téléchargés (≈ 25 à 35 Mo installés) ; suricata-update est inclus ou ≈ 0,1 Mo |
| Série Ubuntu | `resolute` publiée (page Launchpad, 09/12/2026). Debian : l'OISF ne publie pas de dépôt APT. Voir 2.4 |

**Gain en sécurité :** Suricata analyse TOUT le trafic. C'est la brique la plus exposée à un paquet piégé.
Les versions de correction de l'OISF (8.0.x) sortent plusieurs fois par an, souvent pour des failles d'analyse
de protocoles. Le PPA les publie le jour même. Universe peut rester des mois sur 8.0.3.

**Ce qui change dans install.sh :** comme pour CrowdSec : clé à empreinte figée, `.sources`, épinglage limité à
`suricata` (et `suricata-update` s'il est livré à part), Pin-Priority -1 pour tout le reste, et origine ajoutée à
unattended-upgrades. Le nom du paquet ne change pas. Relancer ensuite `ianpf-suricata-conf` et vérifier
`suricata -T -c /etc/ianpf/suricata.yaml`. Le service tourne sous `ianpf-suricata` : vérifier que le paquet de
l'OISF ne remet pas `/etc/default/suricata` ni son unité à la place de celle du produit (unité masquée et
drop-in IA-N toujours prioritaires).

### 2.3 Rspamd : dépôt de l'éditeur (priorité 3, seulement si la passerelle mail est vendue)

| | |
|---|---|
| Dépôt | `https://rspamd.com/apt-stable/` + nom de série, composant `main`. La page de l'éditeur écrit `http://` : on prend **https** (le dossier `https://rspamd.com/apt-stable/dists/` est servi et contient `resolute`, `noble`, `jammy`, `trixie`, `bookworm`, relevé le 09/12/2026) |
| Clé | `https://rspamd.com/apt-stable/gpg.key` (≈ 3 Ko), posée en `/etc/apt/keyrings/rspamd.gpg` (chemin de la documentation de l'éditeur) |
| Doc de l'éditeur | `https://rspamd.com/downloads.html` |
| Version visée | branche **4.x** de l'éditeur (la page de migration `https://docs.rspamd.com/tutorials/migration` va jusqu'à 4.3.2, lue le 09/12/2026), contre 3.8.1 en universe : **saut de version majeure**, voir 2.6 |
| Taille | rspamd ≈ 8 à 12 Mo téléchargés (≈ 40 à 60 Mo installés, LuaJIT et Hyperscan compris selon la construction) |

**Gain en sécurité :** Rspamd analyse le courrier d'Internet (MIME, HTML, pièces jointes) quand la passerelle est
ouverte. Il est aussi utilisé par le nettoyeur des boîtes. Une faille d'analyse se déclenche par un simple
courriel. Depuis 3.8.1, l'éditeur a publié de nombreuses corrections.

**Ce qui change dans install.sh :** même schéma, épinglage limité à `rspamd`. Les fichiers
`/etc/rspamd/local.d/*` et `override.d/worker-controller.inc` du produit sont repris tels quels. Vérifier ensuite
`rspamadm configtest`. Contrôler que `rspamadm pw` garde la même syntaxe (voir install.sh, M11).

**Facultatif.** Depuis le 09/12/2026, la passerelle est fermée par défaut. Sur une box sans passerelle,
Rspamd ne sert qu'au nettoyeur des boîtes, sur la boucle locale. Le risque y est plus bas.

### 2.3 bis Empreintes des clés (relevées le 09/12/2026, jamais de mémoire)

Chaque empreinte vient d'une page lue le 09/12/2026. Quand le site de l'éditeur ne publie pas l'empreinte complète,
la source utilisée est indiquée, et l'empreinte reste **à confirmer au dégel**. Au premier téléchargement, comparer
avec `gpg --show-keys --with-subkey-fingerprints` sur la clé récupérée depuis le site de l'éditeur. Si ça ne
correspond pas, **arrêt**.

| Dépôt | Empreinte épinglée (clé primaire) | Sous-clé de signature | Où elle a été lue | Niveau de preuve |
|---|---|---|---|---|
| Suricata, PPA OISF suricata-stable | `121504ADE276E141AD704A75AC10378CF205C960` (RSA 4096, créée le 03/05/2024, « Launchpad PPA for OISF ») | — | `https://launchpad.net/~oisf/+archive/ubuntu/suricata-stable` (empreinte complète affichée par Launchpad) ; même valeur sur `https://keyserver.ubuntu.com/pks/lookup?op=vindex&search=0xAC10378CF205C960&fingerprint=on` | **site officiel** + 2e source concordante |
| CrowdSec, packagecloud | `6A89E3C2303A901A889971D3376ED5326E93CD0C` (RSA 4096, créée le 09/06/2021, uid « https://packagecloud.io/crowdsec/crowdsec … <support@packagecloud.io> ») | `C358C5638A13ACC3A665A9419EB2753BF09DFB77` | Site officiel `https://packagecloud.io/app/crowdsec/crowdsec/gpg` : identifiant long **`9EB2753BF09DFB77`** seulement (« YUM and APT metadata »). Empreintes complètes : `https://keyserver.ubuntu.com/pks/lookup?op=vindex&search=0x9EB2753BF09DFB77&fingerprint=on`. Les 16 derniers caractères de la sous-clé correspondent à l'identifiant officiel. La documentation `https://docs.crowdsec.net/u/getting_started/installation/linux` ne donne aucune empreinte | officiel partiel (identifiant long) + empreinte complète par serveur de clés : **à confirmer au dégel** |
| Rspamd, apt-stable | `3FA347D5E599BE4595CA2576FFA232EDBF21E25E` (RSA 4096, créée le 28/07/2015, uid « Vsevolod Stakhov (Rspamd packages key) <vsevolod@rspamd.com> ») | `B188282805BCD56103A7147BFE2A076B3EF4A6C1` | **Aucune empreinte** sur `https://docs.rspamd.com/downloads` (ni sur rspamd.com/downloads.html, qui y redirige). Lue sur `https://keyserver.ubuntu.com/pks/lookup?op=vindex&search=rspamd&fingerprint=on` (seule clé « Rspamd packages key ») | serveur de clés seulement : **à confirmer au dégel**, avec la clé de `https://rspamd.com/apt-stable/gpg.key` |

Les identifiants longs (16 caractères) ne suffisent pas : le contrôle d'install.sh porte sur l'empreinte
**complète** de la clé primaire et, pour CrowdSec et Rspamd, aussi sur la sous-clé. Le fichier téléchargé doit
contenir **une seule** clé primaire : une clé en plus élargirait la confiance du dépôt.

### 2.4 Briques sans dépôt d'éditeur utilisable

| Brique | Situation | Décision proposée |
|---|---|---|
| Unbound 1.24.2 | NLnet Labs ne publie pas de dépôt APT. 1.24.2 est récent | universe + veille (section 3) ; Ubuntu Pro si possible |
| Redis 8.0.5 | dépôt `https://packages.redis.io/deb` (clé `https://packages.redis.io/gpg`). **Licence Redis 8 : AGPLv3 / RSALv2 / SSPLv1** au choix ; l'AGPLv3 est compatible avec un produit GPL-3.0 mais doit figurer dans les licences livrées | sur la boucle locale avec mot de passe (M11) : universe + veille suffit. Le dépôt de l'éditeur n'apporte pas assez pour son coût de licence et de suivi |
| FastAPI, Uvicorn, Starlette, h11 | aucun dépôt APT d'éditeur. Pip est exclu par principe du produit | universe + veille, ou Ubuntu Pro. L'interface n'est joignable que depuis la zone d'administration |
| Tesseract, certbot, python3-argon2 | universe, peu exposés | universe + veille |
| Debian 13 | tout est dans **main**, avec les correctifs de l'équipe sécurité Debian. CrowdSec y est aussi ancien. Suricata : `trixie-backports` (même règle d'épinglage) | CrowdSec par packagecloud (dépôt `debian/`), le reste dans main |

### 2.5 Ubuntu Pro (solution alternative globale)

`pro attach <jeton>` puis `pro enable esm-apps` : correctifs de sécurité de Canonical pour tout universe
(Suricata, CrowdSec, Rspamd, Unbound, FastAPI…), sans dépôt tiers. Ubuntu Pro est gratuit pour un usage personnel
jusqu'à 5 machines. Pour une box vendue à un client, il faut **un abonnement par box** (conditions et prix à
vérifier par ElectroniSafe auprès de Canonical). Esm-apps corrige les failles mais garde la version d'universe :
CrowdSec resterait en 1.4.6.

### 2.6 Ce que les nouvelles versions risquent de changer (à vérifier par les propriétaires des fichiers)

Sources lues le 09/12/2026 : `https://docs.suricata.io/en/latest/upgrade.html`, `https://docs.crowdsec.net`
(profils, aides `expr`, liste blanche, videur), `https://raw.githubusercontent.com/crowdsecurity/hub/master/parsers/s01-parse/crowdsecurity/sshd-logs.yaml`,
`https://docs.rspamd.com/tutorials/migration`. Les points marqués « à vérifier » ne figurent pas dans ces pages.

**Suricata, universe 8.0.3 → PPA 8.0.8 (même branche)** : risque faible, mais à vérifier par l'agent filtrage
dans `bin/ianpf-suricata-conf`, `agent/ianpf_resilience.py` et `regles/` :
- les notes de version n'annoncent, dans la branche 8.0, aucune option de `suricata.yaml` retirée ni aucun
  champ d'eve.json changé (seule la 8.0.1 a une note : `tls.cert_subject` en plusieurs exemplaires donne un
  avertissement, et des types PPP dans PPPoE ne sont plus « protocole non pris en charge ») ;
- déjà en 8.0 (universe comme PPA) : sorties `http-log`, `tls-log` et `syslog` autonome **dépréciées**
  (retrait en 9.0) ; option `default` de `app-layer.protocols.tls.encryption-handling` dépréciée.
  `ianpf-suricata-conf` écrit déjà `bypass`/`track-only` (bon), et range `http-log`/`tls-log` dans la liste qu'il
  désactive (à garder ainsi) ;
- eve.json : `stats.whitelist` est devenu `stats.score` (lecteurs de stats.json à vérifier) ;
- mots-clés `ssh.protoversion` et `ssh.softwareversion` retirés ; `ja3.hash` refuse le non-hexadécimal :
  `grep` dans `regles/*.rules` et dans les règles écrites par l'IA ;
- **paquet** : le paquet du PPA peut poser sa propre unité, `/etc/default/suricata` et `/etc/suricata/suricata.yaml`.
  Vérifier que l'unité IA-N (`-c /etc/ianpf/suricata.yaml`, compte `ianpf-suricata`) reste celle qui tourne, et
  relancer `suricata -T -c /etc/ianpf/suricata.yaml` ;
- `suricata-update` : vérifier qu'il vient bien du même dépôt (le PPA peut le livrer dans le paquet `suricata`).
  **Constaté le 09/12/2026** : `suricata` 1:8.0.8-0ubuntu3 du PPA embarque `/usr/bin/suricata-update` (1.3.8, dans `/usr/lib/suricata/python`) sans déclarer Replaces ni Conflicts, et le PPA ne publie pas de paquet `suricata-update`. Avec les dépôts des éditeurs, `install.sh` ne demande donc plus le paquet Ubuntu `suricata-update` (1.3.7). S'il est présent, il est enlevé dans la même transaction (`suricata-update-`) ; jamais `--force-overwrite`. Sans dépôts des éditeurs, le paquet Ubuntu est gardé : `suricata` d'Ubuntu ne fait que le recommander, et `ianpf-signatures` en a besoin.

**CrowdSec, universe 1.4.6 → packagecloud 1.8.3 (quatre versions mineures d'écart)** : à vérifier par l'agent du
service root (install.sh, profils, listes blanches) et l'agent filtrage (tables nft) :
- **profils** (`/etc/crowdsec/profiles.yaml`) : la documentation 1.6 à 1.8 garde `name`, `filters`, `decisions`,
  `duration_expr`, `on_success`, `on_failure`, et ajoute `on_error` et `notifications`. Elle garde aussi
  `Alert.GetScope()`, `Alert.GetValue()` et `Alert.GetScenario()`. `IpInRange(IPStr, RangeStr) bool` est
  documentée, sans version d'apparition : le profil `ianpf_ssh_reseau_local` est donc **à valider par
  `crowdsec -t` sur 1.4.6 ET sur 1.8.3** ;
- **listes blanches** : le format (`name`, `description`, `filter`, `whitelist: reason/ip/cidr/expression`) et le
  `filter` au niveau du nœud sont toujours documentés. `evt.Meta.service` vaut bien `ssh` dans le parseur actuel
  `crowdsecurity/sshd-logs`, qui accepte aussi le programme `sshd-session` d'OpenSSH 10 ;
- la liste blanche du hub (`crowdsecurity/whitelists`) couvre aujourd'hui `127.0.0.0/8` et `::1`, plus les trois
  plages RFC 1918. Il faut **corriger `ianpf/boucle-locale` pour exempter `127.0.0.0/8`** (pas seulement
  `127.0.0.1`) ;
- **videur** : il faut passer du paquet `crowdsec-firewall-bouncer` (Ubuntu) à `crowdsec-firewall-bouncer-nftables`
  (éditeur). Le fichier reste `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml`. Tables par défaut :
  `crowdsec` / `crowdsec-chain` en IPv4, **`crowdsec6` / `crowdsec6-chain` en IPv6**. Vérifier que
  `bin/ianpf-pare-feu` (`crowdsec_transit`, motif `^crowdsec[A-Za-z0-9_-]{0,30}$`) et `bin/ianpf-inspection-garde`
  (`^table ip6? crowdsec`) trouvent toujours les deux tables, et que la clé `set-only` reste à `false` ;
- **hub** : `cscli hub update` puis `cscli hub upgrade` après la bascule. Les fichiers `parsers/s02-enrich/ianpf-*.yaml`
  sont locaux et ne sont pas touchés. Contrôler avec `cscli parsers list` et `cscli explain` ;
- base locale et identifiants machine : repris par le paquet (à vérifier : `cscli machines list`, `cscli bouncers list`,
  et refaire la clé du videur dans `crowdsec-firewall-bouncer.yaml.local` en 0600) ;
- droits des identifiants : le nouveau paquet peut recréer `local_api_credentials.yaml` en 0644. La
  routine des droits doit repasser après l'installation ;
- `bin/ianpf-desinstaller` : il arrête `crowdsec-firewall-bouncer` (nom d'unité identique dans le paquet de
  l'éditeur, à vérifier) et doit aussi retirer les fichiers de dépôt et de clé (`/etc/apt/sources.list.d/ianpf-*.sources`,
  `/etc/apt/keyrings/{crowdsec_crowdsec-archive-keyring,oisf-suricata-stable,rspamd}.gpg`,
  `/etc/apt/preferences.d/ianpf-depots`).

**Rspamd, universe 3.8.1 → éditeur 4.x (version majeure)** : le changement le plus risqué. À vérifier par
l'agent du service root (install.sh, M11) et par moi (`agent/ianpf_courrier*.py`, `etc/rspamd/local.d/*`) :
- **mot de passe du contrôleur** : depuis la 4.1.4, une empreinte de mot de passe mal formée (pas exactement
  `$<id>$<sel>$<clé>`) **refuse tout**. Il y avait déjà un risque avant : le repli d'install.sh
  `rspamadm pw -p … | tail -1` peut écrire une ligne qui n'est pas une empreinte. Contrôler la forme de `HCTRL`
  avant de l'écrire, et refuser de poser `worker-controller.inc` sinon ;
- **contrôleur** : depuis la 4.1.5, 10 échecs de connexion en 60 s donnent HTTP 429. `max_connections` et
  `max_connections_per_source` sont ajoutés au contrôleur et au proxy ;
- **proxy milter** (`worker-proxy.inc`) : en 4.0, `ssl = true` est retiré (non utilisé ici) et l'équilibrage passe
  au « token bucket » (un seul amont `self_scan` ici, donc sans effet attendu). En 4.1.5, les en-têtes
  `File`/`Path`/`Shm` sont retirés par le proxy (le nettoyeur ne les envoie pas : il poste le message entier sur
  `/checkv2`) ;
- **force_actions** (`etc/rspamd/local.d/force_actions.conf`) : en 4.2.3, les règles qui utilisent un composite
  passent en post-filtre et l'option `priority` arrive. Vérifier que `MIME_BAD_EXTENSION`,
  `MIME_DOUBLE_BAD_EXTENSION`, `MIME_BAD_UNICODE`, `CLAM_VIRUS_FAIL` et `DMARC_POLICY_REJECT` existent toujours
  (`rspamadm configdump`, `rspamc symbols`). Leur maintien n'est pas confirmé par la page lue : à vérifier ;
- **symboles désactivés par le nettoyeur** (`RSPAMD_SANS_RESEAU` dans `agent/ianpf_courrier.py`) : la 4.1.0
  fusionne `MX_NXDOMAIN` et `MX_MISSING` en `MX_NONE`, et la règle fuzzy par défaut passe à la découverte SRV.
  Vérifier qu'aucune requête ne sort de la box, avec l'essai M12 du banc (`preuve-courrier`) ;
- **4.1.3** : limites SPF et DNS (permerror au-delà), `max_message` appliqué au contrôleur et au proxy (vérifier
  qu'il reste au-dessus de `message_size_limit` de Postfix, 50 Mo) ;
- **4.3.0** : clés DKIM de moins de 1024 bits refusées ; **4.3.1** : seuils d'action dans `override.d`
  prioritaires sur l'interface web ; **4.3.2** : analyseur HTTP plus strict (le client `urllib` du nettoyeur envoie
  un seul `Content-Length`, sans enchaînement de requêtes) ;
- **Bayes** : multi-classes en 3.13 ; hachage Redis « Ring » en 4.0 (seulement avec plusieurs `write_servers`,
  un seul Redis ici). L'apprentissage existant est gardé, à vérifier par `/learnspam` sur le banc ;
- **antivirus ClamAV et greylist** : la page lue n'en parle pas. Vérifier `rspamadm configtest`, puis l'essai
  EICAR de `preuve-durcissement` (A12) et l'essai B17 (ClamAV arrêté → refus temporaire).

### 2.7 Services en ligne activés par défaut par Rspamd, et décision IA-N (09/12/2026)

Relevé sur les fichiers par défaut de l'éditeur, version 3.8.1 (`github.com/rspamd/rspamd/blob/3.8.1/conf/modules.d/`)
et branche principale 4.x (`…/master/conf/modules.d/`), lus le 09/12/2026. Décision : **rien vers rspamd.com**,
pour la passerelle comme pour le nettoyeur. Motif : minimisation RGPD, aucune donnée vers un tiers sans base légale
annoncée. S'y ajoute la politique d'usage de rspamd.com (`docs.rspamd.com/other/usage_policy`) : flux réservés à un
usage **non commercial**, moins de 5 000 requêtes par jour, contact préalable avant d'intégrer Rspamd dans un produit.

| Service (module) | Destination | Ce qui sort | Donnée personnelle ? | Décision |
|---|---|---|---|---|
| Empreintes fuzzy (`fuzzy_check`, règle « rspamd.com ») | 3.8 : `fuzzy1/fuzzy2.rspamd.com:11335` (UDP) ; 4.x : SRV `_fuzzy._tcp.rspamd.com` | empreintes du texte et des pièces jointes de chaque message | **oui** (empreinte du contenu, donc pseudonyme) | **coupé** : `local.d/fuzzy_check.conf` |
| `RSPAMD_EMAILBL` (`rbl`) | DNS `email.rspamd.com` | adresses de courriel lues dans le message et le Reply-To | **oui** | **coupé** : `local.d/rbl.conf` |
| `RSPAMD_URIBL` (`rbl`) | DNS `uribl.rspamd.com` | domaines des liens, des adresses et des signatures DKIM | faible (des domaines) | **coupé** : `local.d/rbl.conf` |
| ASN (`asn`) | DNS `asn.rspamd.com`, `asn6.rspamd.com` | adresse IP de l'expéditeur | **oui** (IP) | **coupé** : `local.d/asn.conf` |
| PhishTank (`phishing`), **actif par défaut en 3.8** | DNS `phishtank.rspamd.com` | chaque lien du message | **oui** (un lien peut porter un identifiant) | **coupé** : `local.d/phishing.conf` (OpenPhish aussi) |
| MSBL EBL (`rbl`) | DNS `ebl.msbl.org` | adresses de courriel (sous forme d'empreinte) | **oui** (pseudonyme) | **coupé**, même case cochée : `local.d/rbl.conf` |
| SURBL HASHBL (`rbl`) | DNS `hashbl.surbl.org` | empreinte de l'URL complète | **oui** (URL complète, même hachée) | **coupé**, même case cochée : `local.d/rbl.conf` |
| Cartes téléchargées (`multimap`, `phishing`, `rbl`, `whitelist`, `mime_types`, `mid`, `forged_recipients`) | HTTPS `maps.rspamd.com` | rien du courrier : adresse IP de la box, nom demandé au DNS | non | **coupé à la source** : `RSPAMD_MAPS_MIRROR=file:///usr/share/ianpf/rspamd-cartes` (dossier local vide, unité `rspamd.service.d/ianpf-reseau.conf`) ; plus aucune requête vers `maps.rspamd.com` ; et réseau limité à localhost |
| `url_redirector` | HTTP vers les raccourcisseurs (bit.ly…) | liens trouvés dans le message | **oui** | **coupé** : `local.d/url_redirector.conf` (actif par défaut en 4.x dès que Redis est configuré) |
| SPF, DKIM, DMARC, ARC | DNS du domaine de l'expéditeur, de son nom HELO, PTR de son adresse | nom de domaine de l'expéditeur | non | **gardés** (contrôles de l'expéditeur) |

**Listes de réputation de tiers (module `rbl` entier) : COUPÉES par défaut, case explicite (09/12/2026).**
Constat au banc (09/12) : `multi.surbl.org` interrogé avec des domaines tirés des courriels. Même règle que la CAPI de
CrowdSec : coupé par défaut, réactivable seulement par l'administrateur (écran Courrier, case non cochée, code exigé ;
`ianpf-courrier-tiers oui|non`, réversible, évènement au journal). Case cochée : `override.d/rbl.conf` réactive le
module avec ses listes d'origine ; `RSPAMD_EMAILBL`, `RSPAMD_URIBL`, `MSBL_EBL`, `SURBL_HASHBL` restent coupées.

| Liste (règle `rbl`, Rspamd 4.3.2) | Éditeur | Ce qui lui est envoyé (DNS, via l'Unbound de la box) |
|---|---|---|
| `spamhaus` (ZEN) | Spamhaus | adresse IP du serveur d'envoi et des relais `Received` |
| `DBL` | Spamhaus | domaines tirés du contenu (liens, adresses), du HELO et de l'expéditeur |
| `SURBL_MULTI` | SURBL (multi.surbl.org) | domaines tirés du contenu |
| `URIBL_MULTI` | URIBL (multi.uribl.com) | domaines tirés du contenu |
| `mailspike` | Mailspike | adresse IP du serveur d'envoi et des relais |
| `sem`, `semIPv6`, `SEM_URIBL_UNKNOWN`, `SEM_URIBL_FRESH15_UNKNOWN` | SpamEatingMonkey | adresse IP du serveur d'envoi ; domaines tirés du contenu |
| `dnswl`, `dnswl_dwl` | DNSWL.org | adresse IP du serveur d'envoi ; domaine de signature DKIM |
| `virusfree` | Virusfree.cz | adresse IP du serveur d'envoi |
| `blocklistde` | blocklist.de | adresse IP du serveur d'envoi |

**Avertissement (texte de la case) : Spamhaus refuse les requêtes qui passent par des résolveurs publics et exige une
clé (DQS) pour un usage commercial ; c'est à l'administrateur de décider.** Si la case est cochée, l'exploitant doit
inscrire ces destinataires au registre et dans l'AIPD.

**Preuve (banc, 09/12/2026, sous la garde) : `banc/preuve-rspamd-tiers.sh`, 8/8.** Rspamd 4.3.2, courriel avec
liens, trois analyses dans un espace réseau vide, avec un faux DNS qui note chaque nom demandé. Configuration
d'origine : 71 noms (SURBL, URIBL, Spamhaus, DNSWL…). Réglages IA-N : 4 noms, tous de l'expéditeur
(`exemple-envoi.com`, `_dmarc.`, HELO, PTR), aucun domaine du contenu, aucun `rspamd.com`. Case cochée : listes
réactivées, les 4 listes à adresses ou URL complètes toujours coupées. Essai hors ligne : `banc/essai-rspamd-sans-tiers.py`
(détecte « il a manqué SURBL »).

## 3. Procédure de veille et de mise à jour (à défaut, et dans tous les cas)

1. **Correctifs automatiques**. install.sh vérifie que `unattended-upgrades` est installé et actif, avec les
   origines `-security`, celles des dépôts ajoutés et, si Pro est attaché, `UbuntuESMApps`. Il l'installe s'il
   manque (Debian 13). Mettre `Unattended-Upgrade::Automatic-Reboot "false"` : le redémarrage reste une décision
   de l'administrateur.
2. **Contrôle chaque semaine** (tâche de l'agent, sans réseau en plus du `apt-get update` déjà fait par APT) :
   - `apt list --upgradable` ;
   - présence de `/var/run/reboot-required` (noyau, OpenSSL ou libc mis à jour) ;
   - `pro security-status --format json` (paquets d'universe sans couverture) ;
   - versions installées de suricata, crowdsec, crowdsec-firewall-bouncer*, rspamd, unbound, redis-server
     (`dpkg-query -W`).
   Le résultat va dans `/var/lib/ianpf/correctifs.json`, qui ne contient que des noms de paquets et des
   versions, aucune donnée personnelle. La page « État de la box » l'affiche : date de la dernière mise à jour de
   sécurité, redémarrage en attente, état Pro, versions.
3. **Veille ElectroniSafe**, chaque semaine pour l'éditeur du produit, par abonnement aux flux :
   - Ubuntu Security Notices : `https://ubuntu.com/security/notices` (flux RSS) ;
   - CrowdSec : avis de sécurité GitHub `https://github.com/crowdsecurity/crowdsec/security/advisories` et notes
     de version ;
   - Suricata : `https://suricata.io/category/release/` et `https://redmine.openinfosecfoundation.org` (security) ;
   - Rspamd : `https://rspamd.com/changes.html` ;
   - Unbound : `https://nlnetlabs.nl/projects/unbound/security-advisories/` ;
   - Debian : `https://www.debian.org/security/` (DSA) pour les box sous Debian.
4. **Réaction à un avis critique** sur une brique exposée (Suricata, Rspamd, CrowdSec, Unbound, OpenSSH) :
   - si le correctif est dans un dépôt suivi par unattended-upgrades, vérifier sous 24 h que les box l'ont reçu
     (page « État de la box » ou portail) ;
   - sinon, publier une version IA-N qui épingle le paquet corrigé (dépôt de l'éditeur ou backport). Le paquet
     passe d'abord par le banc (essais de `banc/`), puis va sur la box de référence avant le reste du parc ;
   - en attendant, mesure provisoire documentée : règle Suricata, passerelle mail fermée, port fermé.
5. **SBOM** : à chaque version publiée, `outils/construire-version.sh` ajoute à la SBOM les versions et origines
   (`apt-cache policy`) des paquets du tableau 1, relevées sur la box de référence.

## 4. Téléchargements (choix ElectroniSafe, 09/12/2026 : les trois ; à faire au dégel du banc seulement)

Aucun de ces fichiers n'a été téléchargé. Les tailles sont approximatives. Pour avoir la taille exacte, lancer
`apt-get install --print-uris` après le `apt-get update` du dépôt. Cette mise à jour télécharge l'index, ce qui
est déjà un téléchargement.

| # | Fichier | Source | Taille ≈ |
|---|---|---|---|
| 1 | clé packagecloud CrowdSec | `https://packagecloud.io/crowdsec/crowdsec/gpgkey` | 3 Ko |
| 2 | index du dépôt CrowdSec (InRelease + Packages) | `https://packagecloud.io/crowdsec/crowdsec/any/dists/any/` | 0,2 à 1 Mo |
| 3 | crowdsec (.deb amd64) | packagecloud, même dépôt | 30 à 40 Mo |
| 4 | crowdsec-firewall-bouncer-nftables (.deb) | packagecloud, même dépôt | 6 à 8 Mo |
| 5 | clé du PPA OISF | `https://keyserver.ubuntu.com` (empreinte lue sur la page Launchpad) | 2 Ko |
| 6 | index du PPA suricata-stable | `https://ppa.launchpadcontent.net/oisf/suricata-stable/ubuntu/dists/resolute/` | ≈ 50 Ko |
| 7 | suricata (.deb) | PPA OISF | 5 à 8 Mo |
| 8 | (facultatif) clé Rspamd | `https://rspamd.com/apt-stable/gpg.key` | 3 Ko |
| 9 | (facultatif) index + rspamd (.deb) | `https://rspamd.com/apt-stable/` | ≈ 0,1 Mo + 8 à 12 Mo |

Total sans Rspamd : environ 45 à 60 Mo. Avec Rspamd : environ 55 à 75 Mo.

## 5. Hub CrowdSec : collection locale « ianpf/base » (choix ElectroniSafe, 09/12/2026)

**Règle.** Le hub CrowdSec de la box se limite à la collection locale `ianpf/base`. Elle est définie dans `etc/crowdsec/ianpf-base.yaml`, avec la raison de chaque élément, et posée dans `/etc/crowdsec/collections/ianpf-base.yaml`. `install.sh` installe et contrôle le hub avec `bin/ianpf-crowdsec-hub appliquer`. Tout autre élément du hub est retiré, y compris sur une box déjà équipée et avant la mise à jour du paquet.

**Contenu.** Aucun élément ne porte de fichier de données (`data:`).

| Élément (hub, version du 09/12/2026) | Rôle |
|---|---|
| parseur `crowdsecurity/syslog-logs` 1.1 | lecture syslog/journald (préalable de sshd-logs) |
| parseur `crowdsecurity/dateparse-enrich` 0.2 | date de l'évènement prise dans la ligne |
| collection `crowdsecurity/sshd` 0.9 | parseurs `sshd-logs` (version du hub, non modifiée) et `sshd-success-logs` ; scénarios `ssh-bf`, `ssh-slow-bf`, `ssh-time-based-bf`, `ssh-cve-2024-6387`, `ssh-refused-conn`, `ssh-generic-test` ; contexte `bf_base` |
| collection `crowdsecurity/suricata` 0.3 | parseur `suricata-logs`, scénario `suricata-alerts`, contexte `suricata_base` |
| parseurs locaux `ianpf-*.yaml` | prise en main à distance, règles de l'IA, boucle locale, réseau local (voir `install.sh`) |

Le videur (`crowdsec-firewall-bouncer-nftables`) n'a besoin d'aucun élément du hub.

**Absents, et pourquoi :**
- **`crowdsecurity/linux`** : elle entraîne `geoip-enrich` (bases GeoLite2 de MaxMind, environ 74 Mo) et `whitelist-good-actors` (listes de robots et de CDN). Ces deux éléments téléchargent leurs données depuis `hub-data.crowdsec.net`, un nom hors des 7 de la liste blanche. Ils n'ont pas d'utilité sur un pare-feu sans service web exposé.
- **`crowdsecurity/whitelists`** : remplacée par les parseurs locaux ianpf.
- **Collections web** (http-cve, base-http-scenarios, nginx, apache2…) : la box n'héberge aucun site.
- **Géographie** : CrowdSec n'en fait aucune. Le module pays du produit (`ianpf-pays`) s'en charge, sans MaxMind.

**Installation du paquet.** Le postinst de crowdsec 1.8.3 lance `cscli hub update`, `cscli hub upgrade`, puis `cscli setup unattended`, qui installerait `crowdsecurity/linux`. `install.sh` exporte avant l'installation la variable officielle `CROWDSEC_SETUP_UNATTENDED_DISABLE=1`, documentée par `cscli setup unattended --help` : l'installation automatique est sautée. Le choix de la CAPI est posé par debconf (`crowdsec/capi=false`).

**Connexions du hub.** Seuls `version.crowdsec.net` (numéro de version) et `cdn-hub.crowdsec.net` (index et fichiers YAML) sont contactés. Jamais `hub-data.crowdsec.net`, jamais `raw.githubusercontent.com`, à l'installation comme par `crowdsec-hubupdate.timer`.

**Preuve sous la garde (09/12/2026).** Unité passagère, nft limité à son cgroup, 7 noms épinglés en IPv4/IPv6, relevé DNS. Dossier : `${IANPF_PREUVES:-/var/lib/ianpf-banc/preuves}/hub-crowdsec-20261209_154241/` sur le serveur du banc.
- **Client neuf** (`neuf-*`) : configuration vierge du .deb 1.8.3, puis le déroulé du postinst avec la variable et `ianpf-crowdsec-hub appliquer`. Résultat : 0 paquet jeté, DNS limité à `version.crowdsec.net` et `cdn-hub.crowdsec.net`, aucun fichier de données.
- **Banc aligné** (`aligner-*`) : même résultat.

## 6. TIERS ZÉRO : aucun appel à un tiers sans choix du client (09/12/2026)

**Règle.** Par défaut, la box n'appelle aucun tiers sans que le client l'ait choisi. Font exception les appels nécessaires à sa sécurité, listés ci-dessous avec leur justification. Chacun envoie au plus l'adresse IP publique de la box et le nom demandé, jamais une donnée du réseau protégé.

### 6.1 Coupé par défaut

| Composant | Tiers | Ce qui sortait | Comment c'est coupé |
|---|---|---|---|
| Rspamd : cartes (`multimap`, `phishing`, `rbl`, `whitelist`, `mime_types`, `mid`, `forged_recipients`) | `maps.rspamd.com` | IP de la box, nom demandé | Miroir local `RSPAMD_MAPS_MIRROR=file:///usr/share/ianpf/rspamd-cartes`, voir 6.3. |
| Rspamd : `rspamd_update` | `updates.rspamd.com` | IP de la box | `local.d/rspamd_update.conf` (déjà coupé par le paquet ; rendu explicite) |
| Rspamd : `gpt` | `api.openai.com`, `leta.mullvad.net` | **contenu des courriels** | `local.d/gpt.conf` (déjà coupé par le paquet ; rendu explicite) |
| Rspamd : `known_senders` | `maps.rspamd.com` (messageries gratuites) | IP de la box | `local.d/known_senders.conf` |
| Rspamd : fuzzy, ASN, listes `rbl`, PhishTank, OpenPhish, `url_redirector`, `greylist` | `rspamd.com`, SURBL, Spamhaus… | voir § 2.7 | `local.d/*.conf` (§ 2.7). Les listes `rbl` sont réactivables par la case de l'écran Courrier. |
| Messages du jour (`motd-news`) | `motd.ubuntu.com` | IP, version d'Ubuntu, modèle de machine | `ENABLED=0`, minuterie coupée |
| Ubuntu Pro (`ua-timer`, `esm-cache`, `apt_news`) | `contracts.canonical.com`, `motd.ubuntu.com` | IP, identifiant de machine si la box est attachée | minuteries coupées, `pro config set apt_news=false`. Attacher Pro reste un choix du client (§ 2.5). |
| Crochets d'APT (`20apt-esm-hook.conf` : `apt-news.service`, `esm-cache.service` ; `20packagekit` : `packagekit.service` par D-Bus) | `contracts.canonical.com`, `motd.ubuntu.com`, dépôts d'Ubuntu (PackageKit) | IP | unités **masquées avant le premier apt** de l'installation (10/12/2026) ; crochets laissés en place, sans effet ; retour : `systemctl unmask apt-news.service esm-cache.service packagekit.service` |
| Rapports de plantage (`apport`, `whoopsie`) | `daisy.ubuntu.com` | **trace du programme planté** (peut contenir des données) | `enabled=0`, unités coupées. Les plantages restent dans le journal local. |
| `popularity-contest` (s'il est installé) | `popcon.ubuntu.com` | liste des paquets | `PARTICIPATE="no"` |
| Proposition de nouvelle version d'Ubuntu | `changelogs.ubuntu.com` | IP | `Prompt=never`. La version change par nos mises à jour signées. |
| `update-notifier` (paquets de données, motd) | archives Ubuntu, `changelogs.ubuntu.com` | IP | minuteries coupées |
| `fwupd-refresh` | LVFS (`cdn.fwupd.org`) | IP | minuterie coupée. Les micrologiciels sont mis à jour à la main. |
| `snapd` (sans snap installé) | magasin Snap de Canonical | IP, identifiant de machine | `snapd.service` / `.socket` / `snap-repair` coupés. Si des snaps sont installés, rien n'est touché et c'est signalé. |
| CrowdSec : CAPI, console, partage de signaux, métriques d'usage | `api.crowdsec.net` | signaux, métriques | CAPI coupée (`config.yaml.local`). La console et les métriques d'usage passent par la CAPI, donc sont coupées avec elle. La box n'est pas inscrite à la console. `cti` n'est jamais appelé sans clé. |
| Unbound : ancre racine (`unbound-anchor`) | serveurs racine | IP | Ancre créée hors ligne à l'installation (`unshare -n`), puis tenue à jour par Unbound via ses résolveurs (RFC 5011) |
| Statistiques anonymes du produit | portail ElectroniSafe | compteurs anonymes | Seulement si le client accepte (question à la mise en service). Jamais sur le banc (« PORTAIL FERMÉ »). |

### 6.2 Gardé, car nécessaire à la sécurité

| Composant | Tiers | Justification | Ce qui sort |
|---|---|---|---|
| APT + `unattended-upgrades` (`apt-daily*`) | archives Ubuntu (sécurité) ; dépôts signés CrowdSec, OISF, Rspamd (§ 2) | correctifs de sécurité du système et des briques | IP, liste des paquets demandés |
| chrony (`ubuntu-ntp-pools.sources` : `ntp.ubuntu.com` et pool Ubuntu) | serveurs NTP | heure juste : certificats TLS, signatures des mises à jour, échéance des isolements et bannissements, journaux probants | IP (paquets NTP sans contenu) |
| Unbound : résolveurs amont (DNS4EU `86.54.11.1`, puis DNS.SB `185.222.222.222` / `45.11.45.11`, xTom GmbH, Allemagne ; noms `*.cloud` dont le portail : DNS4EU sans filtrage `86.54.11.100` / `86.54.11.200`, puis DNS.SB) | résolveurs DNS européens (UE) | résolution DNS de tout le réseau protégé (filtrage DNS) ; DNS4EU « protection » bloquait electronisafe.cloud et Quad9 refuse les requêtes venues de France (19/12/2026) | noms demandés par le réseau : c'est la fonction même |
| Suricata : `suricata-update` via `ianpf-signatures` | `rules.emergingthreats.net` (ET Open, Proofpoint ; licences GPL-2.0 / BSD) | signatures de détection d'intrusion à jour | IP, version de Suricata |
| ClamAV : `freshclam` | `database.clamav.net` (Cisco Talos, CDN) | signatures antivirus de la passerelle mail | IP, version de ClamAV |
| Hub CrowdSec (`crowdsec-hubupdate.timer`) | `version.crowdsec.net`, `cdn-hub.crowdsec.net` | mise à jour des scénarios de la collection locale `ianpf/base` (§ 5) | IP, version |
| Postfix (passerelle mail, si elle est vendue) | serveurs MX des correspondants | acheminement du courrier : c'est la fonction | le courrier lui-même, vers ses destinataires |
| Rspamd : SPF, DKIM, DMARC, ARC | DNS du domaine de l'expéditeur | contrôles de l'expéditeur (§ 2.7) | nom de domaine de l'expéditeur |
| Mises à jour du produit | GitHub Releases / Codeberg / miroirs (MAJ_URL) | correctifs du produit, signés Ed25519 | IP, numéro de version |
| Correctifs de sécurité automatiques (`ianpf-maj-securite.timer`, 0.4.3) : fichiers `SECURITE` et `SECURITE.sig`, toutes les 6 heures ; archive désignée seulement si la box est en retard | miroirs (MAJ_URL, MAJ_MIROIRS), sinon GitHub Releases puis Codeberg | correctifs de sécurité du produit installés sans délai (actif par défaut, désactivable et à reporter : `MAJ_SECURITE`, page Mises à jour ; `docs/MISES-A-JOUR-SECURITE.md`) | IP, User-Agent `IA-N-Pare-feu-securite/1` ; aucun identifiant |
| Listes (`ianpf-listes`), catégories, pays | sources listées dans `ianpf_listes` / `ianpf_categories` / `ianpf_pays` | blocage des domaines malveillants, filtrage web et blocage par pays choisis par le client | IP |

### 6.3 Cartes de Rspamd : copie locale ou carte vide

Toute carte `maps.rspamd.com` est lue dans le miroir local, qui est **vide**. Avec ce miroir, il n'y a plus aucun téléchargement.

| Carte | Copie locale | Licence | Mise à jour | Effet |
|---|---|---|---|---|
| `redirectors.inc` (phishing), `phishing_trusted_redirectors`, `phishing_rewrite_domains`, `phishing_rewrite_redirectors`, `surbl-whitelist`, `spf_dkim_whitelist`, `dmarc_whitelist`, `mime_types`, `mid`, `equivalent_domains`, `suspicious_tlds` | `/etc/rspamd/maps.d/*.inc` du paquet (`fallback+file://` de la configuration d'origine) | Apache-2.0 (paquet rspamd, `/usr/share/doc/rspamd/copyright`) | avec le paquet rspamd, dépôt signé de l'éditeur (§ 2.3) | identique, sauf la mise à jour quotidienne |
| `freemail/free.txt`, `freemail/disposable.txt` (`FREEMAIL_*`, `DISPOSABLE_*`, `known_senders`, `phishing` shared_domains), `bad_dkim_signers`, `disabled_rbls`, `REDIRECTOR_URL` de `multimap` | aucune dans le paquet | non indiquée par rspamd.com : pas de copie redistribuée | — | carte vide. Ces symboles ne se déclenchent plus. Perte faible : ce sont des indices de score, pas des blocages. |

### 6.4 Preuves
- **Au banc, pendant toute la batterie** : chaque requête DNS de `_rspamd` et chaque paquet de Rspamd hors boucle locale sont relevés dans l'espace réseau de la box (NFLOG 8, `dns-<série>-rspamd.txt`).
  - Un nom `*.rspamd.com` ou une liste externe donne un échec, sans exception.
  - Un nom non déclaré pour la série donne aussi un échec, de même qu'un paquet hors boucle locale.
  - Le motif est « RSPAMD-TIERS ». Le contrôle est vérifié par `banc/essai-noms-attendus.sh`.
- **Analyse réelle de Rspamd** : `banc/preuve-rspamd-tiers.sh`, dans un espace réseau vide avec faux DNS : aucun `rspamd.com`.
- **Contrôles hors ligne** :
  - `banc/essai-rspamd-sans-tiers.py` 1c : chaque carte distante de la configuration d'origine et des modules lua passe par le miroir local ou appartient à un module coupé ;
  - `banc/essai-tiers-zero.sh` : réglages système.
