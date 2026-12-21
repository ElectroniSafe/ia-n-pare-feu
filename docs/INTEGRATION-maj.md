# Intégration des mises à jour signées (A/B) dans `install.sh`

Ce document décrit les modifications **exactes** à porter dans `install.sh` (non modifié par ce module)
pour passer de « `/opt/ianpf` = dossier ordinaire » au schéma A/B utilisé par `bin/ianpf-maj`.

## 1. Disposition cible

```
/opt/ianpf-versions/<version>/     une version complète (bin agent ui banc regles etc-modeles
                                   + VERSION, LICENCE, SHA256SUMS, sbom.cdx.json si elle vient d'une archive signée)
/opt/ianpf  ->  /opt/ianpf-versions/<version>     LIEN symbolique, basculé par rename(2) (atomique)
/etc/ianpf/cle-versions.pem        clé PUBLIQUE Ed25519 principale de l'éditeur (root, 644)
/etc/ianpf/cle-versions-secours.pem  clé PUBLIQUE de secours (root, 644), acceptée elle aussi
/var/lib/ianpf/maj/etat.json       courante, précédente, date, dernière opération, version_max_installee
/var/lib/ianpf/maj/depot/          fichiers déposés (interface ou SSH), root 700, 3 archives au plus
```

Les unités systemd, AppArmor, logrotate et la configuration ne changent pas : elles désignent
`/opt/ianpf/...`, qui reste valable à travers le lien.

## 2. Clés de signature : principale ET secours

Chez l'éditeur, une fois, sur un poste hors ligne :

```bash
outils/creer-cle-signature.sh /media/cle-usb-1 principale   # phrase de passe n°1
outils/creer-cle-signature.sh /media/cle-usb-2 secours      # phrase de passe n°2, rangée ailleurs (coffre)
```

Chaque clé privée est chiffrée en PKCS#8 v2 (AES-256-CBC, PBKDF2-HMAC-SHA512, 1 000 000 itérations).
La phrase n'est jamais exportée ni mise en argument : saisie au clavier, ou lue sur un descripteur
(`IANPF_CLE_PASS_FD=3 … 3< <(gestionnaire-de-mots-de-passe)`), passée à openssl par l'entrée standard.
Il n'y a plus d'option « sans phrase » ; une clé d'essai en clair n'est acceptée par
`construire-version.sh` qu'avec `--cle-essai` ET `MODE=banc`.

Mettre dans l'arbre du projet les deux clés **publiques** : `etc/cle-versions.pem` et
`etc/cle-versions-secours.pem` (seuls `.pem` acceptés par la construction). Les clés **privées**
n'entrent jamais dans l'arbre : la construction refuse tout `*.pem` autre, tout `*.key`, `.env`, `id_*`,
`*.bak*`.

**Usage de la clé de secours** : seulement si la principale est perdue ou compromise. On signe alors
avec la secours une version qui livre une nouvelle `etc/cle-versions.pem` ; l'administrateur la copie
dans `/etc/ianpf/` (rien n'est automatique) ; chaque installation signée par la secours est journalisée
(`msg.maj_cle_secours`). Puis créer une nouvelle clé de secours.

## 2 bis. Construction : ce que « reproductible » veut dire

Le projet n'est pas un dépôt git. La garantie est exactement : **le même arbre de fichiers** (chemins
autorisés `bin agent ui banc regles etc outils docs LICENCE VERSION`, mêmes contenus), avec le même
`SOURCE_DATE_EPOCH` (obligatoire) et GNU tar/gzip, **donne la même archive**, octet pour octet. Rien ne
prouve l'origine de l'arbre : archiver l'arbre source de chaque version à côté de l'archive signée.
Le fichier `VERSION` de l'arbre doit être égal à la version demandée.

```bash
SOURCE_DATE_EPOCH=$(date -d '2026-12-01 00:00 UTC' +%s) outils/construire-version.sh 0.3.0 /media/cle-usb-1/cle-privee-versions.pem
```

## 2 ter. Plancher anti-retour

`ianpf-maj` compare les versions en Python (`1.0.0-rc1 < 1.0.0-rc2 < 1.0.0-rc10 < 1.0.0 < 1.0.1`).
`version_max_installee` ne fait que monter (installation réussie, migration, `enregistrer`). Une version
signée inférieure à ce plancher est refusée, sauf `--autoriser-ancienne` explicite (journalisé).
Le retour (`ianpf-maj retour`) reste possible : il ne baisse pas le plancher.

## 3. Remplacement dans `install.sh`, section « == 2/7 Fichiers »

Remplacer **ces lignes** :

```bash
mkdir -p /opt/ianpf /etc/ianpf/regles /etc/ianpf/tls /var/lib/ianpf /var/log/ianpf/suricata
cp -r "$SRC"/bin "$SRC"/agent "$SRC"/ui "$SRC"/banc "$SRC"/regles /opt/ianpf/; rm -rf /opt/ianpf/etc-modeles; cp -r "$SRC"/etc /opt/ianpf/etc-modeles
find /opt/ianpf -type f -exec sed -i 's/\r$//' {} +
chmod +x /opt/ianpf/bin/ianpf-* /opt/ianpf/banc/*.sh; chmod 644 /opt/ianpf/bin/ianpf-conf.sh /opt/ianpf/banc/*.py /opt/ianpf/agent/*.py
cp /opt/ianpf/regles/ianpf.rules /etc/ianpf/regles/
```

par :

```bash
mkdir -p /opt/ianpf-versions /etc/ianpf/regles /etc/ianpf/tls /var/lib/ianpf/maj/depot /var/log/ianpf/suricata
chmod 755 /opt/ianpf-versions; chmod 700 /var/lib/ianpf/maj/depot
RE_VERSION='^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[a-z0-9]{1,16})?$'
# version installée : fichier VERSION du dépôt, sinon version de développement datée
VERSION_SRC=$(head -1 "$SRC/VERSION" 2>/dev/null | tr -d '\r\n ' || true)
[[ $VERSION_SRC =~ $RE_VERSION ]] || VERSION_SRC="0.0.0-dev$(date +%y%m%d%H%M)"

# (a) conversion d'un /opt/ianpf ordinaire : deux renommages, aucun service arrêté.
#     Entre les deux, /opt/ianpf manque quelques microsecondes ; les services en cours gardent
#     leurs fichiers ouverts et les unités redémarrées plus bas retrouvent le chemin.
if [ -d /opt/ianpf ] && [ ! -L /opt/ianpf ]; then
  V0=$(head -1 /opt/ianpf/VERSION 2>/dev/null | tr -d '\r\n ' || true)
  [[ $V0 =~ $RE_VERSION ]] || V0=0.0.0-initiale
  ln -s "/opt/ianpf-versions/$V0" "/opt/ianpf.lien.$$"
  if mv -T /opt/ianpf "/opt/ianpf-versions/$V0"; then
    mv -T "/opt/ianpf.lien.$$" /opt/ianpf || { mv -T "/opt/ianpf-versions/$V0" /opt/ianpf; echo "conversion annulée" >&2; exit 1; }
  else
    rm -f "/opt/ianpf.lien.$$"; echo "conversion de /opt/ianpf impossible" >&2; exit 1
  fi
fi
ANCIENNE=$(basename "$(readlink /opt/ianpf 2>/dev/null)" 2>/dev/null || true)

# (b) la nouvelle version est préparée À CÔTÉ, jamais dans la version en service
NOUV=$(mktemp -d /opt/ianpf-versions/.install.XXXXXX)
cp -r "$SRC"/bin "$SRC"/agent "$SRC"/ui "$SRC"/banc "$SRC"/regles "$NOUV"/; cp -r "$SRC"/etc "$NOUV"/etc-modeles
[ -f "$SRC/LICENCE" ] && cp "$SRC/LICENCE" "$NOUV"/
echo "$VERSION_SRC" > "$NOUV/VERSION"
find "$NOUV" -name __pycache__ -prune -exec rm -rf {} +
find "$NOUV" -type f -exec sed -i 's/\r$//' {} +
chmod +x "$NOUV"/bin/ianpf-* "$NOUV"/banc/*.sh; chmod 644 "$NOUV"/bin/ianpf-conf.sh "$NOUV"/banc/*.py "$NOUV"/agent/*.py
chmod 755 "$NOUV"; chown -R root:root "$NOUV"; chmod -R go-w "$NOUV"
DEST=/opt/ianpf-versions/$VERSION_SRC
[ -e "$DEST" ] && mv -T "$DEST" "$DEST.ancien.$TS"      # réinstallation de la même version
mv -T "$NOUV" "$DEST"
# (c) bascule atomique du lien
ln -s "$DEST" "/opt/ianpf.lien.$$" && mv -Tf "/opt/ianpf.lien.$$" /opt/ianpf
rm -rf "$DEST.ancien.$TS"
# (d) état, plancher anti-retour et ménage (2 versions au plus) : confiés à ianpf-maj
/opt/ianpf/bin/ianpf-maj enregistrer "$VERSION_SRC" "$ANCIENNE"
cp /opt/ianpf/regles/ianpf.rules /etc/ianpf/regles/
```

## 4. Ajout dans `install.sh`, juste après le bloc précédent : clés publiques

```bash
# clés publiques de signature des versions : posées une fois, jamais écrasées en silence
for k in cle-versions.pem cle-versions-secours.pem; do
  if [ ! -e "/etc/ianpf/$k" ] && [ -f "$SRC/etc/$k" ]; then
    install -m 644 -o root -g root "$SRC/etc/$k" "/etc/ianpf/$k"
  fi
done
[ -e /etc/ianpf/cle-versions.pem ] || echo "  !! clé publique absente : les mises à jour signées seront refusées"
```

Les pare-feu sans `/etc/ianpf/cle-versions.pem` refusent toute mise à jour (refus net, jamais d'installation sans vérification).

## 5. Ajout dans `etc/ianpf.conf` (facultatif)

```
# Sources des versions signées, essayées dans cet ordre (HTTPS uniquement, JAMAIS le portail) :
#   MAJ_URL (miroir statique : DERNIERE, ianpf-<v>.tar.gz, .sig), MAJ_MIROIRS (même disposition,
#   séparés par des espaces), puis GitHub Releases et Codeberg du dépôt MAJ_DEPOT.
# MAJ_SOURCES_PUBLIQUES=non coupe GitHub/Codeberg (site sans Internet : dépôt par l'interface ou SSH).
MAJ_URL=
MAJ_MIROIRS=
MAJ_DEPOT=ElectroniSafe/ia-n-pare-feu
MAJ_SOURCES_PUBLIQUES=oui
```

`ianpf-maj sources` affiche la liste effective. Le numéro est demandé à toutes les sources (une source figée
ne cache pas une version plus récente) ; une source injoignable, lente (< 1 ko/s pendant 60 s) ou qui sert une
archive dont la signature, la SBOM ou les sommes sont fausses est sautée. Publication : chaque Release
(GitHub `v<version>`, Codeberg `v<version>`) porte `ianpf-<v>.tar.gz`, `.sig`, `.cdx.json` et `DERNIERE`
(produit par `outils/construire-version.sh`).

`ianpf-maj` lit ces clés lui-même (lecture sûre, sans `. fichier`) : inutile de l'ajouter à `ianpf-conf.sh`.

Pour `security.txt` (Expires à 180 jours, recalculé à chaque lecture) :

```
# Adresse publique FIXE du security.txt de l'éditeur. Vide = pas de ligne Canonical.
SECURITE_CANONICAL=
```

## 6. Contrôle après intégration (sur le banc)

```bash
sudo ./install.sh --production                     # convertit /opt/ianpf, installe la version du dépôt
ls -l /opt/ianpf                        # -> /opt/ianpf-versions/<version>
sudo /opt/ianpf/bin/ianpf-maj etat
sudo /opt/ianpf/bin/ianpf-maj sante
sudo banc/preuve-maj.sh                 # tableau Markdown : /var/lib/ianpf/preuve-maj.md
```

## 7. Points d'attention

- **Ne jamais relancer l'ancien `install.sh` sur un pare-feu migré** : son `cp -r ... /opt/ianpf/` écrirait
  dans la version en service, à travers le lien, et casserait la concordance avec la SBOM.
- Une installation depuis le dépôt (`install.sh`) n'a pas de `sbom.cdx.json` : la page « À propos »
  l'indique. Les pare-feu des clients doivent ensuite recevoir des **archives signées** (`ianpf-maj installer`).
- `ianpf-maj` ne touche ni aux unités systemd ni à `/etc/ianpf` : une version qui a besoin d'une
  nouvelle unité ou d'un nouveau réglage doit encore passer par `install.sh`.
- Changement de clé : prévoir une procédure (nouvelle clé publique livrée par une version signée avec
  l'ancienne, puis copiée dans `/etc/ianpf/cle-versions.pem` par l'administrateur). Rien n'est automatique.
- Si `install.sh` a déjà été intégré avec la version précédente de ce document (bloc Python d'état +
  boucle de ménage), remplacer ces deux blocs par l'appel `ianpf-maj enregistrer` ci-dessus : sinon le
  plancher `version_max_installee` n'est pas posé par les installations depuis l'arbre.
- Dépôt : 3 archives au plus, espace libre contrôlé avant réception (statvfs dans l'interface, `df`
  dans `ianpf-maj telecharger`), un seul envoi à la fois.
- L'interface lance les opérations par `systemd-run --unit=ianpf-maj-operation` : l'unité passagère n'est
  pas enfermée dans le bac à sable de `ianpf-ui` et survit au redémarrage de l'interface.
