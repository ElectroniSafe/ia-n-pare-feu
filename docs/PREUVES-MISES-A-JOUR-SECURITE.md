# Preuves — correctifs de sécurité automatiques (0.4.3)

*English version below.*

Ce document dit **comment** le canal des correctifs de sécurité a été essayé de bout en bout. Les résultats chiffrés de
chaque essai (fichiers JSON et journaux bruts) sont publiés avec la version, dans l'archive
`preuves-canal-securite-0.4.3.tar.gz`, avec leur fichier `SHA256SUMS`. Le fonctionnement du canal est décrit dans
[MISES-A-JOUR-SECURITE.md](MISES-A-JOUR-SECURITE.md).

## Machine d'essai

- Machine virtuelle **jetable**, créée depuis l'image officielle Ubuntu 26.04.1 : 2 processeurs, 4 Go de mémoire (le
  minimum documenté), réseau de labo isolé. Ce n'est pas une box de client.
- **0.4.2 publiée** installée par la commande du README, depuis GitHub. Assistant de première mise en service fait dans un
  vrai navigateur. Box **gratuite**, **sans portail** : aucune licence, aucun abonnement.
- Ajouts locaux **d'essai**, posés avant les essais et écrits dans chaque fichier de preuve :
  - clés des versions remplacées par des **clés d'essai** (les fausses versions ne sont jamais signées par la vraie
    clé) ;
  - autorité de certification du miroir d'essai ;
  - `MAJ_URL` = miroir HTTPS d'essai, `MAJ_SOURCES_PUBLIQUES=non` ;
  - `ALERTE_NTFY` = récepteur d'alertes d'essai du labo ;
  - minuteur rapproché : 60 s après activation puis toutes les 3 min, sans délai au hasard. En service : 20 min puis
    toutes les 6 h, + 0 à 30 min.
- Passage **manuel unique** de 0.4.2 à la 0.4.3 candidate (A), comme le fera chaque administrateur. Il est noté à part :
  il ne fait pas partie de l'essai automatique.
- **Sous le minimum, retour arrière.** Avec 3 Go (sous le minimum), ce passage a fait deux fois un retour arrière
  automatique vers 0.4.2. Pendant le contrôle de santé de 90 s, Suricata rechargeait ses règles et la machine
  échangeait sa mémoire avec le disque. Le retour arrière a joué son rôle : la box est restée saine en 0.4.2. Avec 4 Go,
  le même passage a réussi du premier coup, en 94 s.

## Règle des essais

- **Le minuteur systemd du canal part seul.** Personne n'appelle la vérification à la main. Chaque vérification note
  dans `/var/lib/ianpf/maj/securite-cycles.jsonl` :
  - le minuteur, l'heure réelle de son départ et `manuel: false` ;
  - la source lue, la signature du fichier `SECURITE` et la version proposée ;
  - la décision, et pour une installation la signature de l'archive et la version active après.
- **Pendant un essai, personne ne touche la box.** Seul le miroir change (geste de l'éditeur).
- Le report et la désactivation se font dans l'**interface**, dans un vrai navigateur, avec le code à usage unique,
  comme un administrateur.
- Après chaque essai, chaque protection est relevée **une par une** : Suricata, CrowdSec et son videur, Unbound,
  nftables et le pont, l'anti-rançon des postes, ClamAV, Rspamd, WireGuard. Le contrôle de santé du produit
  (`ianpf-maj sante`) est relevé aussi.

## Les 9 essais

| Essai | Ce qui est publié sur le miroir | Attendu (VERT) |
|---|---|---|
| `abc` | B = nouveauté **non marquée** sécurité, puis C **marquée** sécurité | B ignorée, la box reste en A. C installée **directement depuis A**, sans geste. Après **redémarrage** : 9 protections actives, rien de réinstallé au cycle suivant, réglages identiques. Les nouveautés de B (contenues dans C) restent éteintes. |
| `non_signe` | archive marquée sécurité **sans** signature | refusée, version inchangée, alerte |
| `mauvaise_cle` | fichier `SECURITE` signé par une autre clé, puis archive signée par une autre clé | les deux refusées, alerte |
| `ancienne_version` | version sûre signée mais **plus ancienne** que celle en service | rien téléchargé, rien installé |
| `archive_alteree` | archive modifiée d'un octet après signature | refusée, version inchangée |
| `retour_arriere` | version marquée sécurité **cassée** (son agent s'arrête au démarrage) | installée, contrôle de santé raté, **retour automatique**, 9 protections actives une par une |
| `report` | version marquée sécurité, report de 24 h posé dans l'interface | « différée », aussi après un redémarrage ; installée au cycle suivant quand le report est annulé |
| `desactivation` | version marquée sécurité, canal désactivé dans l'interface | aucune requête au miroir, aussi après un redémarrage ; installée quand le canal est réactivé |
| `alerte` | miroir arrêté | vérification en échec ; alerte « vérification impossible » émise et **reçue** ; évènement « rétablie » au retour du miroir |

**Limites dites :**

- `alerte` : attendre 3 jours réels n'était pas possible. La date du dernier succès est reculée de 4 jours juste avant le
  cycle. C'est le seul geste sur la box, et il est écrit dans la preuve.
- `ancienne_version` : le canal ne descend jamais. La décision est « déjà à jour », pas « refusée ». Le refus d'installer
  à la main une version plus ancienne est prouvé par la batterie du banc.
- Les versions d'essai B et C sont construites depuis le même code que A. C contient donc B, et il n'y a aucune option
  nouvelle propre à B. « Éteinte par défaut » est prouvé ainsi : réglages identiques un par un, aucune unité ni
  minuterie active en plus.

## Format des preuves

Schéma `ianpf-preuve-canal-securite/1` : un `<essai>.json` et un `<essai>.log` par essai, puis `SHA256SUMS`, déposé
en dernier.

- Le JSON contient :
  - les horodatages UTC, les versions avant et après ;
  - les cycles (déclencheur, source, signature du catalogue, version proposée et si elle est marquée sécurité, archive
    et signature, décision, version active après, redémarrage) ;
  - les protections après l'essai ;
  - les réglages conservés et la réinstallation au cycle suivant ;
  - le verdict et sa raison, et les limites.
- Le journal contient l'extrait brut du journal de la box (minuteur, canal, installation), le journal des vérifications,
  les évènements, les requêtes reçues par le miroir et les alertes reçues.
- Adresses du labo, sujet d'alerte et préfixes IPv6 masqués. Aucune donnée de client, aucune clé, aucun jeton.

## Autres preuves

- `banc/essai-maj-securite.py` : essai hors ligne du canal (faux miroir local, clés jetables, vrai `bin/ianpf-maj`). Il
  est joué par la batterie du banc.
- La batterie complète du banc est jouée sur le commit exact de la version.

---

# Proofs — automatic security fixes (0.4.3)

This document says **how** the security-fix channel was tested end to end. The figures for each test (JSON files and raw
logs) ship with the release in `preuves-canal-securite-0.4.3.tar.gz`, with its `SHA256SUMS`. How the channel works:
[MISES-A-JOUR-SECURITE.md](MISES-A-JOUR-SECURITE.md).

## Test machine

- **Disposable** virtual machine built from the official Ubuntu 26.04.1 image: 2 vCPU, 4 GB of memory (the documented
  minimum), isolated lab network. Not a customer box.
- **Published 0.4.2** installed with the README command, from GitHub. First-run wizard done in a real browser. **Free**
  box, **no portal**, no licence, no subscription.
- Local **test** changes, made before the tests and written in each proof file:
  - release keys replaced by **test keys** (fake releases are never signed with the real key);
  - certificate authority of the test mirror;
  - `MAJ_URL` = test HTTPS mirror, `MAJ_SOURCES_PUBLIQUES=non`;
  - `ALERTE_NTFY` = lab test alert receiver;
  - faster timer: 60 s after activation, then every 3 min, no random delay. In service: 20 min, then every 6 h,
    + 0 to 30 min.
- **One-time manual** upgrade from 0.4.2 to the 0.4.3 candidate (A), as every administrator will do. It is recorded
  separately and is not part of the automatic test.
- **Below the minimum, rollback.** With 3 GB (below the minimum), this upgrade rolled back automatically to 0.4.2
  twice. During the 90 s health check, Suricata was reloading its rules while the machine was swapping. The rollback did
  its job: the box stayed healthy on 0.4.2. With 4 GB, the same upgrade succeeded on the first try, in 94 s.

## Test rule

- **The channel's systemd timer starts by itself.** Nobody runs the check by hand. Each check writes to
  `/var/lib/ianpf/maj/securite-cycles.jsonl`:
  - the timer, its real start time and `manuel: false`;
  - the source read, the signature of the `SECURITE` file and the proposed version;
  - the decision, and for an install the archive signature and the active version after.
- **Nobody touches the box during a test.** Only the mirror changes (the publisher's action).
- Postponing and turning off are done in the **web interface**, in a real browser, with the one-time code, as an
  administrator would.
- After each test, every protection is checked **one by one**: Suricata, CrowdSec and its bouncer, Unbound, nftables and
  the bridge, workstation ransomware protection, ClamAV, Rspamd, WireGuard. The product health check (`ianpf-maj sante`)
  is recorded too.

## The 9 tests

| Test | Published on the mirror | Expected (GREEN) |
|---|---|---|
| `abc` | B = feature release **not marked** security, then C **marked** security | B ignored, the box stays on A. C installed **directly from A**, with no action. After a **restart**: 9 protections active, nothing reinstalled on the next cycle, settings identical. B's new features (included in C) stay off. |
| `non_signe` | security archive **without** a signature | refused, version unchanged, alert |
| `mauvaise_cle` | `SECURITE` file signed by another key, then archive signed by another key | both refused, alert |
| `ancienne_version` | signed safe version **older** than the running one | nothing downloaded, nothing installed |
| `archive_alteree` | archive changed by one byte after signing | refused, version unchanged |
| `retour_arriere` | **broken** security version (its agent exits at start) | installed, health check failed, **automatic rollback**, 9 protections active one by one |
| `report` | security version, 24 h postponement set in the interface | "deferred", also after a restart; installed on the next cycle once the postponement is cancelled |
| `desactivation` | security version, channel turned off in the interface | no request to the mirror, also after a restart; installed once the channel is turned back on |
| `alerte` | mirror stopped | check fails; "check impossible" alert sent and **received**; "restored" event when the mirror is back |

**Stated limits:**

- `alerte`: waiting 3 real days was not possible. The last-success date is moved back 4 days just before the cycle. This
  is the only action on the box, and it is written in the proof.
- `ancienne_version`: the channel never downgrades. The decision is "already up to date", not "refused". Refusing a
  manual install of an older version is proved by the bench test suite.
- Test versions B and C are built from the same code as A. C therefore contains B, and there is no new option specific
  to B. "Off by default" is proved this way: settings identical one by one, no extra active unit or timer.

## Proof format

Schema `ianpf-preuve-canal-securite/1`: one `<test>.json` and one `<test>.log` per test, then `SHA256SUMS`, written last.

- The JSON holds:
  - UTC timestamps, versions before and after;
  - the cycles (trigger, source, catalogue signature, proposed version and whether it is marked security, archive and
    signature, decision, active version after, restart);
  - protections after the test;
  - settings kept and reinstall on the next cycle;
  - verdict with its reason, and limits.
- The log holds the raw extract of the box journal (timer, channel, install), the check log, the events, the requests
  the mirror received and the alerts received.
- Lab addresses, alert topic and IPv6 prefixes are masked. No customer data, no key, no token.

## Other proofs

- `banc/essai-maj-securite.py`: offline test of the channel (local fake mirror, throwaway keys, real `bin/ianpf-maj`).
  It is run by the bench test suite.
- The full bench test suite runs on the exact commit of the release.
