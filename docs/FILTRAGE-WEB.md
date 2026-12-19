# Filtrage web par catégories (DNS)

Équivalent libre du « filtrage web » des pare-feu commerciaux, **par le DNS du pare-feu, sans inspection TLS** : le pare-feu refuse de résoudre les domaines des catégories bloquées (adulte, jeux d'argent, réseaux sociaux…), politique par politique (zones, adresses, accès VPN), en permanence ou selon des horaires.

Fichiers de la brique :

| Fichier | Rôle |
|---|---|
| `agent/ianpf_categories.py` | téléchargement, validation, compilation RPZ, horaires, statistiques, page de blocage, opérations de l'interface (`action(p)`) |
| `etc/categories.json` | modèle des politiques (copié une seule fois vers `/etc/ianpf/categories.json`) |
| `ui/modules/web.py`, `ui/gabarits/web.html`, `ui/langues/web/<code>.json` | page `/web` (24 langues de l'UE) |
| `banc/preuve-web.sh` | preuve sur le banc (19 essais) |

## 1. Source des catégories : listes UT1 (Université Toulouse Capitole)

- **Auteur** : Fabrice Prigent, Université Toulouse Capitole. Page officielle : <https://dsi.ut-capitole.fr/blacklists/>.
- **Licence** : **Creative Commons BY-SA 4.0** (<https://creativecommons.org/licenses/by-sa/4.0/>).
  Vérification du 07/12/2026 : la page officielle répondait `503` ce jour-là ; la licence est celle annoncée par le miroir quotidien `github.com/olbat/ut1-blacklists`, qui renvoie à la page officielle. **À revérifier sur la page officielle** avant la publication.
- **Téléchargement** (HTTPS imposé, redirections HTTPS seulement, 3 au plus, 64 Mo au plus) : `https://dsi.ut-capitole.fr/blacklists/download/<liste>.tar.gz` (vérifié le 07/12/2026). Repli : `https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/<liste>/domains` (le miroir découpe les très grosses listes, `adult` en `domains.0..2` : pour celles-là, pas de repli).
- **Format** : archive `<liste>/domains` (un domaine par ligne, parfois des adresses IP, ignorées), `urls`, `usage`. Seul `*/domains` est lu, **en flux, sans rien extraire sur le disque**.
- **Constat** : l'archive `malware.tar.gz` d'UT1 est **identique octet pour octet** à `phishing.tar.gz` (07/12/2026) : une seule catégorie « Hameçonnage et logiciels malveillants ».

Catégories proposées et listes UT1 (tailles relevées le 07/12/2026) :

| Catégorie | Listes UT1 | Domaines |
|---|---|---|
| adulte | adult | ≈ 4 600 000 (**très lourde**) |
| jeux_argent | gambling | ≈ 95 000 |
| reseaux_sociaux | social_networks | ≈ 700 |
| streaming | audio-video | ≈ 3 700 |
| jeux | games | ≈ 34 000 |
| telechargement | warez, download | ≈ 5 600 |
| hebergement_fichiers | filehosting | ≈ 950 |
| proxy | redirector, vpn, residential-proxies | ≈ 138 000 |
| dns_chiffre | doh | ≈ 3 000 |
| cryptominage | cryptojacking | ≈ 11 500 |
| hameconnage | phishing (= malware) | ≈ 280 000 |
| rencontres | dating | ≈ 10 500 |
| discussion | chat | ≈ 270 |
| drogue | drogue | ≈ 600 |
| piratage | hacking | ≈ 270 |
| violence | agressif | ≈ 400 |

Seules les listes **utilisées par au moins une politique** sont téléchargées (une fois par nuit).

### Compatibilité de licence et attribution

- Le logiciel est GPL-3.0-or-later ; les listes sont des **données** CC BY-SA 4.0. Elles **ne sont pas livrées** dans le paquet : chaque pare-feu les télécharge chez UT1. Aucune redistribution par nous, donc aucune obligation de partage à l'identique de notre côté.
- Le pare-feu en fait une **adaptation** (domaines seuls, normalisés, sous-domaines redondants retirés, conversion en zone RPZ) pour son propre usage. Si un jour ces données adaptées sont **redistribuées** (miroir du portail, image disque préchargée), elles doivent l'être **sous CC BY-SA 4.0**, avec l'attribution et la mention des modifications ci-dessous. CC BY-SA 4.0 est par ailleurs déclarée compatible à sens unique avec la GPLv3 par Creative Commons (2015).
- **Attribution affichée** (page `/web`, bas de la carte « Listes de catégories ») : « Catégories : Listes noires UT1 (Université Toulouse Capitole), par Fabrice Prigent, licence CC BY-SA 4.0 » + lien vers la page officielle + lien vers la licence + mention des modifications. La même attribution figure en tête du fichier Unbound généré et dans `ATTRIBUTION` (agent).

## 2. Politiques

`/etc/ianpf/categories.json` (root 640), écrit **uniquement** par le service root après validation complète :

```json
{"version": 1, "reponse": "nxdomain", "journal_nominatif": {"actif": false, "jours": 7},
 "politiques": [
  {"id": "defaut", "nom": "Par défaut", "zones": [], "reseaux": [],
   "categories": {"hameconnage": "toujours", "cryptominage": "toujours"}, "horaires": [], "blanche": [], "noire": []},
  {"id": "bureau", "nom": "Bureau", "zones": ["pc"], "reseaux": ["10.98.0.5/32"],
   "categories": {"adulte": "toujours", "reseaux_sociaux": "horaire"},
   "horaires": [{"jours": [1,2,3,4,5], "debut": "09:00", "fin": "12:00"}, {"jours": [1,2,3,4,5], "debut": "14:00", "fin": "18:00"}],
   "blanche": ["linkedin.com"], "noire": ["exemple-interdit.com"]}]}
```

- `zones` : identifiants de `reseau.json` (mode routeur : le réseau de la zone est pris automatiquement). **Mode pont** : le pare-feu ne voit que des adresses, il faut lister les adresses des machines dans `reseaux`.
- `reseaux` : adresses ou réseaux **inclus dans un réseau déjà servi** par le DNS du pare-feu (`BOX_RESEAU`, VPN `10.98.0.0/24`, zones, IPv6 ULA ou global en /48 au plus large) ; jamais le réseau entier (c'est la politique « defaut »), jamais une adresse publique : une politique ne peut pas ouvrir le résolveur. Une adresse ou une zone n'appartient qu'à une politique. Les **groupes VPN** se font aujourd'hui en listant les adresses `10.98.0.x` des accès (un champ « groupe VPN » viendra quand le VPN aura des groupes).
- `defaut` : toutes les autres machines, **y compris IPv6 et VPN** (étiquettes posées sur les réseaux génériques de `unbound-ianpf.conf`).
- `categories` : `toujours` ou `horaire` ; les plages sont en heure locale du pare-feu, jours 1 = lundi … 7 = dimanche, `fin` jusqu'à `24:00`.
- **Ordre de priorité** : menaces (zone `menaces.ianpf`, toujours la première, une liste blanche ne débloque jamais une menace) → liste blanche de la politique → liste noire → catégories à horaires → catégories permanentes.
- **Zone « invités »** : `etc/categories.json` contient une politique `invites` stricte (adulte, jeux d'argent, téléchargement, contournement/VPN, DNS chiffré, cryptominage, hameçonnage, drogue, piratage, violence) rattachée à la zone `invites` de `reseau.json` ; elle est ignorée tant que cette zone n'existe pas.

## 3. Mise en œuvre dans Unbound

- Fichier généré `/var/lib/ianpf/categories/unbound-categories.conf`, inclus par `include-toplevel:` **après** la zone `menaces` :
  - `define-tag` + `access-control-tag: <réseau> "ianpf_p_<politique> ianpf_c_<catégorie> …"` : chaque réseau source reçoit ses étiquettes (le plus long préfixe gagne : une adresse /32 d'une politique passe avant le réseau du pare-feu) ;
  - une clause `rpz:` par zone, limitée par `tags:` : listes blanches (`rpz-passthru`, sans journal), listes noires, catégories à horaires (une zone **par politique**, allumée/éteinte), catégories permanentes (une zone **partagée** par toutes les politiques qui la bloquent).
- Pourquoi des étiquettes et pas des vues (`access-control-view`) : les vues d'Unbound ne portent que des `local-zone`, pas les zones RPZ ; les étiquettes `tags:` des clauses `rpz:` sont faites pour cela.
- **Horaires** : `unbound-control rpz_enable|rpz_disable <zone>` chaque minute (minuteur) : **aucun rechargement**, aucun cache vidé. Après un (re)démarrage d'Unbound, toutes les zones sont allumées jusqu'au passage de `horaires --attendre` (ExecStartPost) ou du minuteur : au pire une minute de blocage **en plus**, jamais en moins.
- **Changement de politique** : compilation, `unbound-checkconf` sur la configuration **complète** dans laquelle le nouveau fichier remplace l'ancien (refus = l'ancien reste en service, événement au journal), puis `unbound-control reload_keep_cache` (repli `reload`, puis redémarrage du service).
- **Validation d'une liste** (`maj`) : domaines seuls (`[a-z0-9_-]` par étiquette, TLD commençant par une lettre, 253 caractères au plus), **plus de 2 % de lignes illisibles = liste refusée en entier** (une liste qui contient des directives de zone, des guillemets ou du binaire ne passe pas), adresses IP ignorées, 6 millions de lignes et 256 Mo décompressés au plus, **variation contrôlée** (au-delà de 1 000 domaines : ni moins de la moitié, ni plus du double de la précédente). Domaines protégés jamais bloqués par une liste (mêmes que `ianpf-listes` + `ut-capitole.fr`), suffixes publics à deux étiquettes (`co.uk`, `github.io`…) écartés. Toute liste refusée laisse la précédente en service.
- **Mémoire** (impact matériel) : les sous-domaines déjà couverts par un parent sont retirés ; chaque domaine donne 2 entrées RPZ. Budget = **10 % de la mémoire** / **1 300 octets par domaine** (**mesuré** par W19 sur le banc : ≈ 1 270 octets par domaine dans Unbound 1.24 ; l'hypothèse initiale de 600 octets sous-estimait de moitié). Si les catégories choisies dépassent le budget, les plus grosses ne sont **pas** appliquées et un événement le dit (`web.msg.memoire`) ; l'interface l'affiche. Ordres de grandeur : machine de 8 Go ≈ 0,6 million de domaines ; 32 Go ≈ 2,5 M → la catégorie **adulte (4,6 M) ne tient ni sur 8 Go ni sur 32 Go** (il faudrait ≈ 60 Go) ; les autres catégories courantes tiennent. Les grosses listes inchangées ne sont ni retriées ni réécrites. Tri par `sort` externe (mémoire bornée à 64 Mo), recherche par dichotomie sur disque (mémoire constante) : pas de pic mémoire Python.

## 4. Page de blocage et HTTPS : choix honnête

- **Défaut : NXDOMAIN** (« site introuvable »). Le navigateur affiche son erreur habituelle, sans alerte de sécurité.
- **Option « page »** : le domaine bloqué répond l'adresse du pare-feu, qui sert en **HTTP (port 80)** une page 403 « Site bloqué par la politique de l'entreprise : catégorie X ». **En HTTPS (presque tout le web), le navigateur affiche une erreur de certificat** (HSTS : souvent sans possibilité de passer) : le pare-feu ne peut pas présenter le certificat du site sans inspection TLS, ce qu'il refuse de faire. Cette option est donc réservée à des cas particuliers (parc ancien, sites internes en http) ; elle est documentée ainsi dans l'interface.
- La catégorie affichée vient des blocages des 5 dernières minutes de la même machine (lus dans le journal DNS), sans base de données supplémentaire.

## 5. RGPD

- **Statistiques agrégées seulement, par défaut** : `stats.json` = nombre de blocages par jour, politique et catégorie ; **aucune adresse, aucun domaine** ; 90 jours. Limite : une politique qui ne couvre qu'**une seule machine** rend ses chiffres quasi nominatifs → le dire au client (ne pas créer de politique « une personne » pour surveiller).
- **Journal nominatif** (adresse, site, heure, catégorie) : **désactivé par défaut** ; activable seulement avec l'élévation par code ET la case « j'ai une base légale et les personnes sont informées » ; **7 jours** par défaut, **30 au plus**, purgé chaque heure ; effacé dès qu'on le désactive ; activation et désactivation tracées au journal des événements (`web.msg.journal_on/off`, auteur administrateur). Base légale typique côté client : intérêt légitime (sécurité du SI) + charte informatique connue des salariés + information-consultation du CSE (France) ; à inscrire au registre des traitements du client.
- **Journal technique d'Unbound** : les blocages de catégorie y écrivent une ligne (adresse + domaine), comme les menaces aujourd'hui. Il n'est qu'un tampon lu en temps réel : ramener sa conservation à **48 h** (voir § 7, logrotate) ; sans ce changement il garde 30 jours, ce qui serait **en contradiction** avec « agrégé par défaut ».
- Pas de nouveau sous-traitant : téléchargement chez UT1 (France) ; aucune donnée envoyée.
- AIPD et registre : ajouter le traitement « filtrage web par catégories » (finalité : sécurité et usage professionnel du SI ; données : adresse IP interne + domaine demandé, uniquement si le journal nominatif est activé ; durée : 7 à 30 jours ; destinataires : administrateur du pare-feu).

## 6. Limites (à dire au client)

- Le DNS ne voit que le **nom du site** : pas l'adresse complète de la page (un site est bloqué en entier ou pas du tout ; impossible de bloquer « youtube.com/une-vidéo »).
- **Contournements** : DNS chiffré par adresse IP non listée, VPN grand public, fichier `hosts`, partage de connexion 4G. Le pare-feu bloque déjà le DoH connu (noms et adresses, `DOH_IP_BLOQUE`), la catégorie « DNS chiffré » et « Contournement et VPN » réduisent le reste, sans le supprimer.
- **Listes** : aucune n'est complète ni exempte d'erreurs (faux positifs → liste blanche). UT1 est maintenue par un établissement public avec une mise à jour quotidienne, sans garantie.
- **Mode pont** : la politique par zone exige de lister les adresses ; une machine en DHCP qui change d'adresse change de politique (réserver ses adresses, ou passer en mode routeur).
- **IPv6** : une machine qui interroge le pare-feu en IPv6 suit la politique de son préfixe ou, à défaut, `defaut` (jamais « aucun filtrage »).
- Après un redémarrage d'Unbound : jusqu'à une minute de blocage horaire hors plage (sens strict).
- La catégorie adulte ne tient pas dans la mémoire d'une machine de 8 Go : refus affiché, pas de troncature silencieuse.
- Non mesuré à ce jour : mémoire réelle par domaine (W19), durée d'un rechargement avec plusieurs millions d'entrées.

## 7. Intégration — lignes EXACTES à ajouter (fichiers des autres briques, non modifiés ici)

### 7.1 `etc/unbound-ianpf.conf` — entre la clause `rpz:` « menaces » et `forward-zone:`

```
remote-control:
  control-enable: yes
  # socket local seulement (aucun port réseau, aucun certificat) : utilisé par root (ianpf_categories.py)
  control-interface: "/run/ianpf-unbound.ctl"

# filtrage web par catégories (généré et validé par agent/ianpf_categories.py) : APRÈS la zone menaces
include-toplevel: "/var/lib/ianpf/categories/unbound-categories.conf"
```

### 7.2 `bin/ianpf-unbound-conf` — juste avant `if /usr/sbin/unbound-checkconf …`

```bash
# filtrage web : le fichier inclus doit exister ; s'il était refusé, Unbound démarre sans lui
install -d -m 755 /var/lib/ianpf/categories
C=/var/lib/ianpf/categories/unbound-categories.conf
[ -s "$C" ] || printf 'server:\n' > "$C"
if ! /usr/sbin/unbound-checkconf /etc/ianpf/unbound.conf.tmp >/dev/null 2>&1; then
  mv -f "$C" "$C.refuse"; printf 'server:\n' > "$C"
  echo "filtrage web : fichier de catégories refusé, Unbound démarre sans lui ($C.refuse)" >&2
fi
```

### 7.3 `install.sh`

Dans le bloc AppArmor (`cat > /etc/apparmor.d/local/usr.sbin.unbound <<'AA'`), ajouter :

```
  /var/lib/ianpf/categories/ r,
  /var/lib/ianpf/categories/** r,
  /run/ianpf-unbound.ctl rw,
```

Après la ligne `[ -s /var/lib/ianpf/rpz-menaces.zone ] || printf …` :

```bash
install -d -m 755 /var/lib/ianpf/categories
[ -s /var/lib/ianpf/categories/unbound-categories.conf ] || printf 'server:\n' > /var/lib/ianpf/categories/unbound-categories.conf
[ -f /etc/ianpf/categories.json ] || install -m 640 "$SRC"/etc/categories.json /etc/ianpf/categories.json
```

Dans l'unité `ianpf-unbound.service`, après `ExecStartPost=/opt/ianpf/bin/ianpf-dns-interception on` :

```
ExecStartPost=-/usr/bin/python3 -I /opt/ianpf/agent/ianpf_categories.py horaires --attendre
```

Nouvelles unités (à côté de `ianpf-listes`) :

```bash
cat > $UNITS/ianpf-categories.service <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : statistiques agregees et page de blocage
After=ianpf-unbound.service
$DEP
[Service]
$NSOPT
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_categories.py suivre
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/ianpf/categories
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
cat > $UNITS/ianpf-categories-horaires.service <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : horaires
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_categories.py horaires
EOF
cat > $UNITS/ianpf-categories-horaires.timer <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : horaires chaque minute
[Timer]
OnCalendar=*:*:00
AccuracySec=1s
[Install]
WantedBy=timers.target
EOF
cat > $UNITS/ianpf-categories-maj.service <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : listes de categories
$DEP
[Service]
Type=oneshot
$NSOPT
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=1h
ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_categories.py maj
EOF
cat > $UNITS/ianpf-categories-maj.timer <<EOF
[Unit]
Description=IA-N Pare-feu - filtrage web : listes chaque nuit
[Timer]
OnCalendar=*-*-* 04:00
RandomizedDelaySec=2h
Persistent=true
[Install]
WantedBy=timers.target
EOF
```

Dans `LISTE="… ianpf-listes.timer"` ajouter : `ianpf-categories ianpf-categories-horaires.timer ianpf-categories-maj.timer`. En fin d'installation : `systemctl start --no-block ianpf-categories-maj.service` (premier téléchargement en tâche de fond).

### 7.4 `agent/ianpf_action.py`

Après `a_ping` :

```python
# ZONE-CIBLES-RÉSEAU point 3 (10/12/2026) : deux unités (avant : une seule unité mixte « ianpf-categories-operation »)
UNITE_WEB_MAJ = "ianpf-categories-maj-operation"            # télécharge : espace réseau de la box
UNITE_WEB_APPLIQUER = "ianpf-categories-appliquer"          # compile et recharge : AUCUN réseau
PROPRIETES_WEB_APPLIQUER = ("PrivateNetwork=yes",)


def a_web(p):
    """Filtrage web par catégories : opérations revalidées dans ianpf_categories.action (liste fermée)."""
    import ianpf_categories as W
    try:
        r = W.action(p)
    except W.Refus as e:
        raise Refus(e.code)
    lancer = r.pop("lancer", None)
    if lancer in ("appliquer", "maj"):
        cmd = [PY, "-I", os.path.join(AGENT_DIR, "ianpf_categories.py"), lancer]
        if lancer == "maj":
            lance = lancer_unite(UNITE_WEB_MAJ, cmd, "IA-N Pare-feu - filtrage web : telechargement", netns=True)
        else:
            lance = lancer_unite(UNITE_WEB_APPLIQUER, cmd, "IA-N Pare-feu - filtrage web : application",
                                 proprietes=PROPRIETES_WEB_APPLIQUER)
        if not lance:
            r["occupe"] = True
    return r
```

Dans `ACTIONS` : `"web": a_web,` — dans `SENSIBLES` : `"web": lambda p: p.get("op") in ("politique", "supprimer", "reglages"),` — dans `SILENCIEUSES` : ajouter `"web"` seulement si l'on ne veut pas une ligne par affichage de page (les changements sont déjà tracés par l'agent).

Codes de refus renvoyés à l'interface : `parametre identifiant nom zone conflit reseau categorie horaires liste domaine politique trop_tot`.

### 7.5 `agent/ianpf_agent.py` — **OBLIGATOIRE** avant la mise en service

Aujourd'hui `traiter_unbound` traite **toute** ligne `rpz: applied` comme un domaine malveillant (événement important + indice d'isolement au 3ᵉ). Sans ce changement, un salarié qui ouvre trois fois un réseau social bloqué donnerait un indice de « serveur de commande ». Remplacer :

```python
RE_RPZ = re.compile(r"rpz: applied \[[^\]]*\] (?P<nom>\S+) .*? (?P<ip>\d+\.\d+\.\d+\.\d+)@")
```

par :

```python
RE_RPZ = re.compile(r"rpz: applied \[menaces\] (?P<nom>\S+) .*? (?P<ip>\d+\.\d+\.\d+\.\d+)@")   # catégories web : ignorées ici
```

(preuve : W16).

### 7.6 `bin/ianpf-pare-feu` — seulement pour l'option « page »

Dans la chaîne d'entrée du pare-feu, après `meta l4proto { tcp, udp } th dport 53 accept comment "DNS filtrant (intérieur seulement)"` :

```
    tcp dport 80 accept comment "page de blocage du filtrage web (intérieur seulement)"
```

(placée après la règle « rien d'autre depuis Internet » : jamais ouverte côté WAN ; preuve : W18).

### 7.7 `etc/logrotate-ianpf` — conservation courte du journal DNS (RGPD)

Remplacer la première ligne `/var/log/ianpf/*.log /var/log/ianpf/suricata/*.log /var/log/ianpf/suricata/eve.json {` par :

```
/var/log/ianpf/smb-sauvegardes.log /var/log/ianpf/syslog-distant.log /var/log/ianpf/suricata/*.log /var/log/ianpf/suricata/eve.json {
```

et ajouter en fin de fichier :

```
# journal technique du DNS : tampon lu en temps réel (menaces -> journal d'événements, catégories -> compteurs)
/var/log/ianpf/unbound.log {
  daily
  rotate 1
  maxage 2
  missingok
  notifempty
  copytruncate
  su root root
}
```

(Un nouveau journal `*.log` devra désormais être ajouté à la liste explicite.)

### 7.8 `outils/construire-version.sh`

Aucune ligne obligatoire : `agent/`, `ui/`, `banc/`, `etc/`, `docs/` sont déjà pris en entier, `banc/*.sh` reçoit le droit d'exécution. Aucune nouvelle dépendance (curl, coreutils `sort`, python3, unbound, unbound-control — fourni par le paquet `unbound`). Les listes UT1 ne sont **pas** dans le paquet (rien à déclarer dans `dependances.tsv`). Facultatif : mentionner dans le SBOM, en référence externe, « UT1 blacklists, CC BY-SA 4.0, téléchargées à l'exécution ».

### 7.9 `ui/ianpf_ui.py` (refonte en cours, facultatif)

Pour ranger « Filtrage web » dans le groupe « Protection » du menu : ajouter `"/web"` au tuple `("protection", (…))` de `GROUPES_MENU` et `"/web": "reseau"` (ou une icône dédiée) à `ICONES_MENU`. Sans cela, l'entrée apparaît dans « Système », en mode avancé.

## 8. Preuve sur le banc

`sudo /opt/ianpf/banc/preuve-web.sh` (MODE=banc ; résultat dans `/var/lib/ianpf/preuve-web.md`). Listes de test locales au format UT1, rien n'est téléchargé. L'état du filtrage est mis de côté puis remis.

| # | Essai |
|---|---|
| W1-W2 | compilation de listes locales, liste empoisonnée refusée, `unbound-checkconf` OK, fichier inclus |
| W3-W5 | catégorie bloquée pour la zone PC (NXDOMAIN, sous-domaine compris), résolue pour la zone caméras et pour un PC hors politique |
| W6-W8 | horaire actif (bloqué), inactif (résolu, **sans** redémarrer Unbound), catégorie permanente toujours bloquée |
| W9-W10 | liste blanche prioritaire sur la catégorie ; une menace en liste blanche reste bloquée |
| W11-W13 | liste qui fond de 75 % refusée (l'ancienne reste) ; liste empoisonnée sans effet sur Unbound ; saisies piégées refusées |
| W14-W17 | statistiques +3 ; aucune adresse ni nom de site dans les statistiques ; aucun événement « DNS malveillant » (exige § 7.5) ; pas de journal nominatif par défaut |
| W18 | option « page » : adresse du pare-feu, page 403 en HTTP (exige § 7.6) |
| W19 | mesure de la mémoire réelle d'Unbound pour 100 000 domaines : elle ne doit pas dépasser la valeur du budget du code (`OCTETS_PAR_DOMAINE`, 1 300 octets) |

Avant la preuve : intégrer § 7.1 à 7.6, réinstaller sur le banc. Vérifié hors banc (poste Windows, 07/12/2026) : `py_compile` des deux fichiers Python, 35 essais unitaires de l'agent (validation, élagage, dichotomie, génération Unbound, test d'un domaine, analyse du journal, refus), rendu du gabarit dans tous ses états sans clé manquante, 24 fichiers de langue cohérents, `bash -n` de la preuve. **Non vérifiés** : `unbound-checkconf` réel, `unbound-control`, comportement réel des étiquettes RPZ, page de blocage, mémoire.
