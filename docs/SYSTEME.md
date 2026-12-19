# Brique « Système » — journaux distants, SNMP, DNS dynamique, certificat, rapports

Statut : **écrite et testée hors pare-feu** (105 essais unitaires de l'agent, 53 essais de l'interface par l'aperçu local).
**Pas encore passée sur le banc** : `banc/preuve-systeme.sh` est prêt mais n'a pas été lancé.
Rien n'est publié.

Les cinq fonctions sont **coupées par défaut**. Rien ne sort du pare-feu tant que l'administrateur ne les active pas, une par une.
Chaque activation, coupure ou changement de réglage demande le **code à 6 chiffres** (actions sensibles du service root).

## 1. Ce que fait chaque fonction

| Fonction | Ce qui se passe | Ce qui sort du pare-feu, vers qui |
|---|---|---|
| **Journaux distants** | Un relais sans réseau (`ianpf-syslog-relais`) lit le journal du pare-feu. Il garde les catégories choisies et écrit des lignes RFC 5424 dans `/var/log/ianpf/syslog-distant.log`. Une instance **rsyslog dédiée** (`ianpf-syslog`) envoie ce fichier, et rien d'autre, en UDP, en TCP (trames RFC 6587 octet-counted) ou en TLS (RFC 5425, gnutls, nom du serveur vérifié). Une file d'attente sur disque de 50 Mo au plus sert quand le serveur ne répond pas. | Vers le serveur syslog choisi : l'heure, la gravité, le type, la clé, la machine et le texte de l'événement. Les alertes Suricata, si cochées, sont réduites à la signature, la catégorie, la gravité, les adresses et le port. Les adresses privées et matérielles sont **pseudonymisées par défaut** (HMAC-SHA256, clé locale qui ne sort jamais). |
| **Agent SNMP** | Une instance **snmpd dédiée** (`ianpf-snmpd`) fonctionne en SNMPv3 **authPriv seulement**. Elle n'a aucune communauté v1/v2c et un seul utilisateur, en lecture seule. Sa vue est limitée à `system`, `ifTable`, `ifXTable`, `laTable` (charge) et `systemStats` (processeur). `sysDescr` ne donne pas la version du noyau. Elle écoute sur l'**adresse de gestion seule**. Une règle nftables de la chaîne `box` n'accepte que le **réseau d'administration** (jamais Internet : la règle est placée après « rien d'autre depuis Internet »). | Rien n'est envoyé spontanément. Le pare-feu répond seulement aux questions authentifiées. |
| **DNS dynamique** | Client HTTPS maison pour DuckDNS, Dynu, No-IP, OVH DynHost et Cloudflare (API). Il vérifie l'adresse toutes les 5 minutes et ne met à jour **que si l'adresse publique a changé**, ou si le nom, le compte ou le fournisseur ont changé. Après un refus, il attend 30 minutes. Aucune redirection suivie, aucun mandataire, HTTPS seulement, vérification TLS normale. | Vers le fournisseur : le nom, l'adresse publique et le secret, quand l'adresse change. Si un service de détection est choisi (ipify, Cloudflare ou le vôtre), il voit une demande toutes les 5 minutes. |
| **Certificat** | `certbot` de la distribution (dossiers propres au pare-feu : `/etc/ianpf/acme`, jamais `/etc/letsencrypt`). Le **défi DNS-01** passe par l'API DuckDNS ou Cloudflare : aucun port à ouvrir. Sinon, le défi **HTTP-01** ouvre le port 80 **le temps du défi seulement** (crochets `--pre-hook` / `--post-hook`). La vérification est quotidienne ; certbot renouvelle à 30 jours de la fin. **Retour au certificat auto-signé** si la fonction est coupée, ou si le certificat public est invalide ou expire dans moins de 7 jours. | Vers Let's Encrypt (ISRG, États-Unis) : le nom demandé, et le courriel s'il est donné. Le nom est **publié** dans les registres Certificate Transparency. Le défi TXT part chez le fournisseur DNS. |
| **Rapports** | Rapport hebdomadaire (lundi, semaine passée) et mensuel (le 1er, mois passé), plus un rapport des 7 derniers jours à la demande. Contenu : feu, menaces bloquées ou signalées, isolements avec des **noms lisibles** (`nom_machine`), domaines les plus bloqués, machines les plus en alerte, sauvegardes, version installée. Formats : HTML imprimable, et PDF par WeasyPrint s'il est installé, en français et dans la langue de l'interface. **Les 12 rapports les plus récents sont gardés**, les autres sont effacés. | Courriel facultatif (sendmail du pare-feu, comme les alertes) : texte, HTML et PDF joints. |

La vue d'ensemble `/systeme` a une section **« Ce qui est envoyé »** : le descriptif réel par fonction, les 30 derniers envois (`/var/lib/ianpf/systeme/envois.jsonl`, sans aucun secret) et les dernières lignes syslog préparées, au texte exact.

## 2. Choix d'outils et licences

| Outil | Licence | Pourquoi lui |
|---|---|---|
| **rsyslog** + **rsyslog-gnutls** (dépôts de la distribution) | GPL-3.0-or-later, avec des parties Apache-2.0 et LGPL-3.0-or-later. Module gnutls : GPL-3.0-or-later, lié à GnuTLS (LGPL-2.1-or-later). | Standard des distributions, TLS RFC 5425 et file d'attente sur disque. L'**instance dédiée** a sa configuration dans `/etc/rsyslog.d/ianpf/distant.conf`, un **sous-dossier jamais inclus** par le rsyslog du système (qui n'inclut que `/etc/rsyslog.d/*.conf`). Elle tourne dans l'espace de noms du pare-feu sur le banc et ne transmet **jamais** les journaux du système (minimisation). |
| **snmpd** (net-snmp) | Net-SNMP (licence de type BSD) | Référence, SNMPv3 USM avec SHA-256 et AES. Instance dédiée (`-C -c` : aucun autre fichier de configuration lu). Le `snmpd` de la distribution est désactivé. |
| **Client DNS dynamique maison** (Python, bibliothèque standard) | GPL-3.0-or-later (projet) | Choisi à la place de **ddclient** (GPL-2.0, Perl), pour quatre raisons. 1) On maîtrise « HTTPS seulement, aucune redirection, aucun mandataire » : le pare-feu n'a pas à faire confiance à la configuration d'un outil tiers. 2) Le secret reste dans un fichier root 0600 séparé, jamais dans une configuration partagée. 3) La règle « une seule mise à jour par changement d'adresse » est prouvable sur le banc. 4) La même API sert au défi DNS-01. Environ 200 lignes. |
| **certbot** (dépôts de la distribution) | Apache-2.0 (compatible GPL-3.0) | Choisi à la place d'**acme.sh** (GPL-3.0), qui n'est **pas** dans les dépôts officiels : il faudrait télécharger et redistribuer un script, contre la règle « aucun binaire redistribué ». certbot reçoit les correctifs de sécurité de la distribution. Les crochets `--manual-auth-hook` donnent le DNS-01 par l'API du fournisseur, sans greffon tiers. |
| **WeasyPrint** (`python3-weasyprint`, facultatif) | BSD-3-Clause | PDF **sans navigateur**. Appelé **sans aucun accès réseau ni fichier** (`url_fetcher` qui refuse tout). Absent : HTML seul, imprimable en PDF depuis le navigateur. |
| **pebble** + **pebble-challtestsrv** (banc seulement) | MIT | Serveur ACME d'essai de Let's Encrypt, pour prouver la demande, le DNS-01 et la pose sans toucher aux serveurs réels. |

## 3. Fichiers

- `agent/ianpf_systeme.py` : logique root, validations, génération des configurations, relais, DNS dynamique, certificat, rapports, unités systemd (`installer-unites`).
- `ui/modules/systeme.py` : pages `/systeme`, `/systeme/journaux`, `/systeme/snmp`, `/systeme/ddns`, `/systeme/certificat`, `/systeme/rapports` et `/systeme/rapports/voir/<id>` (rapport imprimable). Le menu (mode avancé, groupe « Système ») a une seule entrée.
- `ui/gabarits/systeme.html`, `systeme_onglets.html`, `systeme_journaux.html`, `systeme_snmp.html`, `systeme_ddns.html`, `systeme_certificat.html`, `systeme_rapports.html`, `rapport.html` (gabarit autonome, partagé par l'interface et l'agent).
- `ui/statique/systeme.css`, `ui/statique/rapport.css` : aucun style en ligne, pour respecter la CSP. Le courriel et le PDF reçoivent les styles recopiés en ligne par l'agent.
- `ui/langues/systeme/<code>.json` : 24 langues, 288 clés. Les marqueurs sont vérifiés et le caractère « | » est absent.
- `banc/preuve-systeme.sh`, `banc/recepteur-syslog.py`, `banc/faux-ddns.py`.

Données sur le pare-feu :

| Chemin | Droits | Contenu |
|---|---|---|
| `/etc/ianpf/systeme.json` | root 0600 | réglages (aucun secret) |
| `/etc/ianpf/secrets/` (dossier 0700) | root 0600 | `ddns`, `snmp-auth`, `snmp-priv`, `syslog-pseudo`, `syslog-ca.pem` |
| `/etc/ianpf/snmp/snmpd.conf` | root 0600 | contient `createUser` : effacé quand SNMP est coupé |
| `/etc/rsyslog.d/ianpf/` | 0755 / 0644 | configuration de l'instance dédiée, autorité du serveur |
| `/var/lib/ianpf/systeme/` | 0750 root:ianpf-ui | états (`etat-*.json`), journal des envois, état du relais |
| `/var/lib/ianpf/rapports/` | 0750 root:ianpf-ui | 12 rapports au plus (JSON + PDF) |
| `/etc/ianpf/tls/autosigne/` | root 0700 | certificat d'origine gardé pour le repli |

## 4. Lignes à ajouter ailleurs (non modifiées par cette brique)

### `agent/ianpf_action.py`

Ajouter avant `# ---- LISTE FERMÉE` :

```python
# ------------------------------------------------------------------ brique « Système » (agent/ianpf_systeme.py)
def _systeme(p, ops):
    import ianpf_systeme as S
    if not isinstance(p.get("op"), str) or p["op"] not in ops(S):
        raise Refus("parametre")
    try:
        return S.action(p)                 # revalide tout ; écritures dans /etc/ianpf et /var/lib/ianpf seulement
    except S.Refus as e:
        raise Refus(e.code)


def a_systeme(p):
    return _systeme(p, lambda S: S.OPS_ECRITURE)


def a_systeme_lire(p):
    return _systeme(p, lambda S: S.OPS_LECTURE)
```

Dans `ACTIONS` : `"systeme": a_systeme, "systeme_lire": a_systeme_lire,`.
Dans `SENSIBLES` (code à 6 chiffres) : `"systeme": lambda p: p.get("op") in ("enregistrer", "snmp_secrets", "snmp_nouveaux_secrets"),`.
Dans `SILENCIEUSES` : `"systeme_lire"`.

`enregistrer` démarre ensuite `ianpf-systeme-appliquer.service` par `systemctl start --no-block`. Le service d'actions n'écrit jamais lui-même dans `/etc/rsyslog.d` ni `/etc/ianpf/snmp` (`ProtectSystem=strict`).

### `install.sh`

```bash
# 1/7 Paquets : ajouter à la liste apt-get install
  rsyslog rsyslog-gnutls snmpd certbot
# juste après (facultatif, PDF des rapports)
apt-cache show python3-weasyprint >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends python3-weasyprint >/dev/null || true
# services d'origine remplacés : ajouter snmpd à la boucle « systemctl disable --now », et
systemctl disable --now certbot.timer >/dev/null 2>&1 || true

# 5/7 Services : après la dernière unité, avant « systemctl daemon-reload »
python3 -I -B /opt/ianpf/agent/ianpf_systeme.py installer-unites >/dev/null || echo "  !! unités Système non posées"
# ianpf-ui.service, ianpf-portail.service, ianpf-ia.service : compléter InaccessiblePaths avec
#   -/etc/ianpf/secrets -/etc/ianpf/acme -/etc/ianpf/snmp -/etc/ianpf/systeme.json

# 7/7 Démarrage : après la boucle des services (réinstallation ou mise à jour : remet les fonctions actives)
[ -e /etc/ianpf/systeme.json ] && systemctl start ianpf-systeme-appliquer.service || true
```

`installer-unites` écrit 11 unités (`ianpf-systeme-appliquer`, `ianpf-syslog-relais`, `ianpf-syslog`, `ianpf-snmpd`, `ianpf-ddns` + `.timer`, `ianpf-certificat` + `.timer`, `ianpf-rapport@`, `ianpf-rapport-hebdo.timer`, `ianpf-rapport-mensuel.timer`). Il prend l'espace de noms du banc dans `ianpf.conf`, comme `$NSOPT` et `$DEP`. Il ajoute aussi à AppArmor (`/etc/apparmor.d/local/usr.sbin.rsyslogd`) la **lecture** des fichiers de l'instance dédiée ; rien n'est retiré. Il n'**active** aucune unité : c'est `appliquer` qui le fait quand une fonction est activée.

`ianpf-maj` (bascule A/B) doit rappeler `installer-unites` puis `ianpf-systeme-appliquer`, comme `install.sh`.
`ianpf-desinstaller` retire déjà toutes les unités `ianpf-*`. Il faut y ajouter : `rm -rf /etc/rsyslog.d/ianpf /var/lib/ianpf/syslog-file /var/log/ianpf/syslog-distant.log*`, et retirer le bloc « IA-N Pare-feu (debut)…(fin) » de `/etc/apparmor.d/local/usr.sbin.rsyslogd`.

### `outils/construire-version.sh` (liste `DEPS`, SBOM CycloneDX)

```
rsyslog	GPL-3.0-or-later AND Apache-2.0 AND LGPL-3.0-or-later	requis	journaux distants (instance dédiée, option coupée par défaut)
rsyslog-gnutls	GPL-3.0-or-later	requis	TLS des journaux distants (GnuTLS LGPL-2.1-or-later)
snmpd	Net-SNMP	requis	agent SNMP lecture seule (option coupée par défaut)
certbot	Apache-2.0	requis	certificat Let's Encrypt de l'interface (option coupée par défaut)
python3-weasyprint	BSD-3-Clause	optionnel	PDF des rapports (installé seulement s'il est disponible)
pebble	MIT	banc	serveur ACME d'essai (banc d'essai uniquement)
```

La vérification « tout paquet installé par `install.sh` est déclaré » couvrira ces lignes. `pebble` est installé par `banc/preuve-systeme.sh` seulement.

### `bin/ianpf-pare-feu` (chaîne `box`, dans le heredoc, après la ligne `iifname "wg-ianpf" …`)

```bash
$( /usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_systeme.py regle-snmp 2>/dev/null \
   | grep -E '^ip saddr [0-9./]+ ip daddr [0-9.]+ udp dport 161 accept comment "ianpf-systeme snmp"$' | sed 's/^/    /' )
```

Le script n'imprime **rien** si SNMP est coupé. La ligne se place **après** `meta mark & 0xf0 == 0x10 counter drop` : rien n'arrive jamais côté Internet. Le format est revérifié par `grep`. Entre deux rechargements, `appliquer` pose et retire la même règle (repérée par son commentaire), sans doublon.

### Page « Ce qui est envoyé » (`ui/gabarits/transparence.html`, refonte en cours)

Ajouter une carte d'une ligne qui renvoie vers `/systeme#envoye` : « Services système (journaux distants, DNS dynamique, certificat, rapports) : ce qui part et les derniers envois ». La page `/systeme` renvoie déjà vers `/transparence`.

## 5. RGPD

- **Base légale** : intérêt légitime (sécurité du système d'information, art. 6.1.f et art. 32). Chaque fonction est facultative et coupée par défaut.
- **Minimisation** : catégories au choix, pseudonymisation par défaut, jamais de contenu, d'URL ni de nom de fichier dans les journaux distants. La vue SNMP est restreinte. Le rapport cite des machines, jamais des contenus.
- **Ce qui part réellement vers le serveur de journaux distant** (audit SYS-2, `C.evenement_distant`) :

  | Champ | Pseudonymisé (défaut) | En clair (sur choix) |
  |---|---|---|
  | heure, gravité, type, clé du message (`msg.…`) | tels quels | tels quels |
  | texte en français | **jamais envoyé** | envoyé |
  | machine | pseudonyme `p-<12 hex>` (adresse) ou `n-<12 hex>` (nom) | en clair |
  | paramètres : nombres et codes | gardés | — |
  | paramètres : adresses internes (IPv4, IPv6) et matérielles | pseudonyme `p-<12 hex>` | — |
  | paramètres : tout autre texte (poste, compte VPN, utilisateur, fichier, processus, domaine, motif) | pseudonyme `n-<12 hex>` | — |
  | adresses d'Internet (hors préfixe de l'entreprise) | lisibles (sources d'attaque) | lisibles |
  | alertes Suricata | signature, catégorie, gravité, protocole, port ; `src`/`dst` comme ci-dessus ; jamais la charge utile ni les en-têtes | idem, adresses en clair |

  Pseudonymes : HMAC-SHA256 à clé locale (jamais envoyée), clé dérivée **renouvelée chaque jour UTC** (choix « stables » possible). **En clair** seulement si l'administrateur décoche « Pseudonymiser » ET coche l'accord (mention RGPD art. 28 ; auteur et date gardés, évènement `sys.msg.syslog_clair_accord`) ; case décochée sans accord = toujours pseudonymisé. Clé absente = rien n'est envoyé.
- **Relais** : avancement par fichier et position (jamais par l'horodatage) ; après une purge, reprise par empreintes des dernières lignes envoyées (ni doublon ni perte) ; ligne de plus de 4 Mo sautée avec un évènement ; recul de l'horloge signalé.
- **DNS dynamique** : un changement d'adresse publique n'est publié qu'une fois confirmé par une seconde source (adresse d'une carte, autre service accepté, ou seconde lecture concordante 5 min plus tard) ; évènement IMPORTANT avec l'ancienne et la nouvelle adresse.
- **Durées** : le fichier d'envoi tourne à 5 Mo (1 ancien gardé). La file rsyslog est bornée à 50 Mo et **effacée à la coupure**. Le journal des envois garde 200 lignes. 12 rapports au plus. Le serveur syslog du client devient destinataire : il doit être **inscrit à son registre**, avec sa propre durée de conservation (rappel dans l'interface).
- **Transferts hors UE** : DuckDNS, Dynu, No-IP, Cloudflare (DNS et détection) et ipify sont marqués « hors UE ». Ils exigent la case « J'accepte cet envoi hors de l'Union européenne », dont la date est gardée. OVH et la détection par le pare-feu restent dans l'UE. Pour Let's Encrypt (États-Unis), l'envoi du nom est dans la case d'acceptation des conditions ; l'interface rappelle la publication en Certificate Transparency.
- **Sous-traitants** : un serveur syslog hébergé par un prestataire demande un contrat de sous-traitance (art. 28) ; l'interface le rappelle.
- **Sécurité** (art. 32) : secrets en fichiers root 0600, jamais renvoyés à l'interface sauf les identifiants SNMP, demandés exprès avec le code (événement journalisé). TLS obligatoire hors réseau local. Aucun secret dans une URL journalisée. Code à 6 chiffres pour tout changement.
- **Registre / AIPD** : à compléter avec trois traitements possibles : envoi des journaux vers un SIEM, DNS dynamique, rapports par courriel.

## 6. Matériel

- **Petit matériel** (Celeron, 8 Go, sans carte graphique) : le relais fait une passe toutes les 2 s et ne lit que les **octets ajoutés** (position + inode) ; il est limité à 64 Mo et 10 % d'un processeur. rsyslog et snmpd prennent quelques Mo chacun. certbot tourne une fois par jour, quelques secondes. Le rapport est hebdomadaire, en priorité basse (`Nice=15`, E/S « idle »), avec un plafond de 384 Mo pour WeasyPrint. Aucune carte graphique n'est nécessaire.
- **Gros matériel** (i7, 32 Go) : rien de plus n'est pris. Les plafonds restent fixes.

## 7. Preuves

### Faites (hors pare-feu, Windows, Python 3.14)

- **105 essais de l'agent**, tous réussis :
  - format RFC 5424 (PRI, horodatage UTC, SD `ianpf@32473`, MSG en JSON ASCII), pseudonymisation stable, filtre des catégories, alertes Suricata réduites ;
  - configurations rsyslog (UDP, TCP octet-counted, TLS x509/name) et snmpd (aucune communauté, `rouser … priv`, injection refusée), règle nftables ;
  - validations : clair vers Internet refusé, pare-feu lui-même, bouclage, lien local, multidiffusion, `.local`, réseau d'administration 0.0.0.0/0 ou public ;
  - relais : rien du passé à l'activation, aucun doublon après une purge RGPD, **rien écrit sans clé de pseudonymisation** ;
  - **DNS dynamique contre un faux fournisseur HTTPS local** : 1 seule mise à jour tant que l'adresse ne change pas, 1 de plus au changement, redirection non suivie, pause après échec, jeton absent du journal, certificat non reconnu refusé ;
  - enregistrement : validation complète avant écriture, accord « hors UE », DNS-01 limité au nom DuckDNS ;
  - rapports : période lundi → dimanche, mois précédent, noms lisibles, **aucune adresse IP seule** (fr, de, ga), CSP respectée, conservation à 12 ;
  - unités.
- **53 essais de l'interface** (aperçu local et faux service) : 6 pages × 6 langues sans clé brute, rapport autonome, PDF, code à 6 chiffres puis demande rejouée, erreur rendue avec la saisie, CSRF refusé, secrets SNMP affichés après élévation.
- `py_compile` sur tous les fichiers Python ; `bash -n` sur `banc/preuve-systeme.sh`.

### Prêtes, à lancer sur le banc : `sudo /opt/ianpf/banc/preuve-systeme.sh`

J0 à J6 (syslog UDP, TCP et TLS reçus dans rp-net, mauvais nom TLS refusé, coupure), N0 à N11 (SNMPv3 réussi ; refus en v2c, avec un mauvais mot de passe, en authNoPriv, depuis Internet et hors de la vue ; écoute et règle), D0 à D5 (faux DuckDNS : 1 mise à jour, puis 1 au changement, redirection, jeton), L1 à L5 (pebble, sinon émission simulée ; interface servie ; repli auto-signé ; port 80 refermé), R1 à R4 (rapport, lisibilité, PDF, remise à Postfix).

### Non prouvé à ce jour

1. **Rien n'a tourné sur un vrai pare-feu ni sur le banc** : instance rsyslog dédiée sous AppArmor Ubuntu, snmpd SHA-256/AES de la distribution, unités durcies (droits, capacités), règle nftables.
2. **pebble** : on ne sait pas s'il est installable sur le banc (paquet `pebble` de la distribution). Le script bascule alors sur une **émission simulée**, qui prouve la pose, le suivi des liens certbot, le redémarrage de l'interface et le repli, mais pas le dialogue ACME.
3. **Fournisseurs réels** (DuckDNS, Dynu, No-IP, OVH, Cloudflare) : les formats viennent de leur documentation publique ; aucun appel réel n'a été fait.
4. **HTTP-01** : jamais essayé de bout en bout. Il demande que la box Internet du client redirige le port 80 vers le pare-feu.
5. **Courriel** : le banc prouve seulement la remise à Postfix. La distribution réelle dépend du relais SMTP du pare-feu, comme pour les alertes existantes.
6. **PDF** : dépend de WeasyPrint (non testé : absent du poste de développement).
7. **Repli sur expiration réelle** (moins de 7 jours) : couvert par la logique, pas par un essai (pebble délivre des certificats de 5 ans).
8. Les intégrations du § 4 (service d'actions, `install.sh`, SBOM, pare-feu, page « Ce qui est envoyé ») **ne sont pas faites**. Sans elles, l'interface affiche « service interne injoignable ».
