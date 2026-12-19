# IA-N Pare-feu — autodéfense autonome par l'IA

Demande d'origine : « si le PC ou le serveur a une carte graphique, l'utiliser pour le modèle IA et assister
l'anti-attaque ; que le système puisse défendre le client en toute autonomie, avec des garde-fous pour que
Claude ou une autre IA ne puisse pas tout supprimer et que le client n'ait plus rien ».

Réponse : un mode **« autodéfense autonome »**, **désactivé par défaut**, que l'administrateur active sur la
page **Assistant IA** (le code de son application lui est redemandé). L'IA (locale conseillée) analyse alors en
continu les alertes des capteurs et **décide seule**, mais **uniquement** dans une liste fermée d'actions
réversibles. Tout ce qui pourrait « tout supprimer » n'existe tout simplement pas pour elle : les interdits sont
dans le **code** et dans le **bac à sable systemd**, jamais dans la consigne donnée au modèle.

## 1. Ce que l'IA peut faire seule (liste fermée)

| Action | Effet | Durée | Plafond |
|---|---|---|---|
| `isoler` | quarantaine d'une machine interne **source** d'alertes graves (rançongiciel, balayage, serveur de commande) | **2 h**, puis retour automatique si l'administrateur ne confirme pas | 3 par heure **et** 10 par 24 h (toutes IA confondues) |
| `bloquer_ip` | bannissement d'une adresse Internet **source** d'une attaque réelle (échange TCP à double sens) | 1 h | 20 blocages (adresses + domaines) par heure |
| `bloquer_domaine` | NXDOMAIN dans le DNS filtrant pour un domaine **signalé par un capteur** | 1 h | idem |
| `alerter` | journal + courriel / ntfy (texte de l'IA nettoyé, marqué « à vérifier ») | — | 10 par heure |
| `proposer` | conseil ou règle « alert » mis en attente : rien ne s'applique sans accord humain | — | 30 en attente |

> **Règles Suricata proposées (audits IA-1 et IA-2, 09/12/2026).** `regle_sure()` analyse la règle et la **reconstruit** à partir d'une **liste blanche** de mots-clés (`LISTE_BLANCHE_REGLE_IA`), chacun avec le motif exact de sa valeur. Aucun antislash n'est accepté, donc ni guillemet ni point-virgule échappé. Les options uniques ne peuvent pas être répétées. Après reconstruction, la règle est redécoupée comme Suricata la lirait, et les deux listes de mots-clés doivent être identiques. `bypass`, `replace`, `flowbits`, `pcre`, `filestore`, `lua`… sont refusés sous toutes leurs formes. `classtype`, `priority`, `metadata`, `sid` et `rev` ne sont jamais pris de l'IA : le serveur impose le niveau « information » (`priority:4`), hors des scénarios CrowdSec de gravité 1 à 3. Les règles déjà acceptées sont revalidées au prochain enregistrement (`revalider_regles_ia`). Essai : `banc/essai-regles-ia.py`.

Au-delà d'un plafond : l'action devient une **proposition** (attente d'un humain) et une alerte « plafond
atteint » est émise (au plus un courriel par heure). Une réponse du modèle qui sort du schéma — action inconnue,
clé en trop, mauvais type, texte trop long, plus de 25 actions, pas du JSON — est **entièrement** rejetée :
**aucune** action, et l'incident est journalisé (`msg.ia_auto_invalide`).

## 2. Garde-fous durs : où chaque interdit est appliqué

Trois couches indépendantes : (1) le **dispatcher** d'`ianpf_ia` ne connaît que 5 types d'action ;
(2) **`ianpf_commun`** revérifie toute action d'un auteur `ia…` (assistant, MCP, autodéfense), quel que soit
l'appelant ; (3) le **bac à sable systemd** du service `ianpf-ia` rend physiquement inaccessibles les
sauvegardes, les mises à jour, la désinstallation, les comptes, le VPN, le service d'actions root et systemd.

| Interdit | Où c'est appliqué |
|---|---|
| Supprimer / modifier les sauvegardes | aucune action dans `ACTIONS_AUTO` (`agent/ianpf_ia.py:43`) ; unité `ianpf-ia` : `InaccessiblePaths=/srv/ianpf-sauvegardes /opt/ianpf/bin/ianpf-sauvegardes /var/lib/ianpf/smb-sauvegardes` (`install.sh`, unité `ianpf-ia`) ; analyse statique : aucun import / appel / chaîne vers `ianpf-sauvegardes` (`banc/essai-ia-autonome.py`, `graphe()`) |
| Mises à jour, désinstallation, modifier son code | `InaccessiblePaths=… ianpf-maj ianpf-desinstaller /var/lib/ianpf/maj` ; `ProtectSystem=strict` (`/opt`, donc le code et les versions, en lecture seule ; `/opt/ianpf-versions` n'est pas rendu inaccessible : `/opt/ianpf` est un lien vers la version en service, le service ne démarrait plus) |
| Réglages (`ecrire_conf`), règles, réseau | `DURCI_IA` : `/etc/ianpf` en **lecture seule** pour `ianpf-ia` (`install.sh`) ; `ecrire_conf` absent de la liste d'appels permise (`graphe()`) ; les règles proposées ne s'écrivent que dans le service d'actions, après accord humain (`ianpf_ia.decider`) |
| Comptes, mot de passe, 2FA, VPN, portail | `InaccessiblePaths=/etc/ianpf/admin.json /etc/ianpf/vpn /etc/ianpf/portail.json /etc/ianpf/tls` ; aucun import `ianpf_action` / `ianpf_vpn` / `ianpf_portail` (`graphe()`) |
| Passer par le service d'actions root ou systemd | `InaccessiblePaths=/run/ianpf /run/dbus/system_bus_socket /run/systemd/private` ; seul programme systemd lancé par le code : `systemctl reload ianpf-suricata`, dans `decider()` qui ne tourne QUE dans le service d'actions (`graphe()`) |
| Désactiver une protection, ouvrir un port | n'existe pas : `refus_ia()` renvoie `interdite` pour toute action hors `ACTIONS_IA` (`agent/ianpf_commun.py:220`) |
| Isoler le pare-feu, la passerelle, un DNS / résolveur, la liste blanche | `protegees_ia()` (`agent/ianpf_commun.py:185`) appelé par `refus_ia()`, lui-même appelé en tête d'`isoler()` (`:653`), `bannir()` (`:736`), `bloquer_domaine()` (`:779`) pour tout auteur `ia…` |
| Isoler un serveur critique, le serveur de mail, un serveur DHCP, un enregistreur | `SERVEURS_CRITIQUES`, `SERVEUR_MAIL`, `SERVEURS_DHCP`, `ENREGISTREURS` dans `protegees_ia()` |
| Isoler un poste administrateur | nouveau réglage `POSTES_ADMIN` dans `protegees_ia()` ; refusé même désigné par son pseudonyme |
| Bloquer un domaine dont le pare-feu a besoin | `DOMAINES_PROTEGES` intégrés + réglage du même nom + domaine du fournisseur d'IA + `DOMAINE_MAIL` (`domaines_proteges_ia()`, `:206`) ; suffixes publics (`co.uk`, `gouv.fr`) refusés |
| Agir sur une cible seulement citée (injection) | seules les **sources** d'alertes des capteurs sont des cibles (`resume()`, `domaines_signales()`), désignées par pseudonyme ; une adresse brute = `non_source` (`executer_auto`, `agent/ianpf_ia.py:641`) |
| Isolement permanent | `isoler()` force `DUREE_IA` (2 h) pour tout auteur `ia…` (`:680`) ; seul l'administrateur peut confirmer (`confirmer_ia()`) |
| Dépasser les plafonds | `_sous_plafond(…, "ia-auto")` (`:585`, `PLAFOND_IA_AUTO`) et `etat["bans_ia"]` (`PLAFOND_BAN_IA`) dans `ianpf_commun` ; contrôle préalable dans `executer_auto` (transformation en proposition) |
| Continuer pendant une suspension | `refus_ia()` renvoie `suspendue` dès que `/etc/ianpf/autodefense/suspendue` existe ; `executer_auto` s'arrête à la première action ; le serveur MCP refuse |
| Rallumer l'autodéfense / s'annuler la suspension | `/etc/ianpf/autodefense` : root 0700, **lecture seule** pour `ianpf-ia` ; `activer` et `reprendre` = actions SENSIBLES (code exigé) du service d'actions (`agent/ianpf_action.py:1453`) |

La consigne donnée au modèle (`SYSTEME_AUTO`) décrit ces règles pour qu'il réponde utilement, mais **aucune
sécurité n'en dépend** : la preuve utilise un modèle qui les viole toutes.

## 3. Injection de consignes

- Les données du trafic sont encadrées par une **balise aléatoire** `donnees_<12 hex>` tirée à chaque appel
  (`appeler()`, `agent/ianpf_ia.py:230`) ; le serveur MCP fait de même (`donnees_non_fiables_<hex>`).
- Nettoyage (`nettoyer()`) : `<`, `>`, guillemets français, caractères de contrôle retirés, 200 caractères au plus.
- Minimisation (`detail_minimal()`) : un domaine est réduit à sa racine, un nom de fichier à son **extension**,
  le motif libre (`raison`) est vidé ; les noms DHCP / mDNS / NetBIOS ne sont **jamais** envoyés.
- Adresses privées (IPv4, IPv6) remplacées par un pseudonyme `machine-xxxxxxxx` (HMAC avec sel local).
- Sortie du modèle : schéma strict (`valider_sortie_auto()`, `:593`) ; textes réaffichés nettoyés et tronqués.

## 4. Interrupteur humain et annulation

| Geste | Interface (page IA) | Ligne de commande (root, SSH) | Code redemandé |
|---|---|---|---|
| Suspendre l'autodéfense (coupe **tout de suite** toute action d'une IA : autodéfense, assistant, MCP) | bouton « Suspendre l'autodéfense » | `sudo /opt/ianpf/agent/ianpf_ia.py --suspendre` ou `touch /etc/ianpf/autodefense/suspendue` | non (retirer du pouvoir ne doit jamais attendre) |
| Désactiver | « Désactiver » | — | non |
| Reprendre | « Reprendre » | `rm /etc/ianpf/autodefense/suspendue` | oui |
| Annuler toutes les actions de l'IA (libère, débloque) | « Annuler toutes les actions de l'IA », ou « Annuler » par ligne | `sudo /opt/ianpf/agent/ianpf_ia.py --annuler` | oui (libérer une machine est sensible) |
| Confirmer un isolement (le rend permanent) | « Confirmer l'isolement » | — | non |
| Activer | « Activer l'autodéfense » | — | oui |
| Postes administrateur / serveurs critiques | formulaire « Jamais isolés par l'IA » | `POSTES_ADMIN=`, `SERVEURS_CRITIQUES=` dans `ianpf.conf` | oui |

Retour automatique : le service d'actions appelle `C.expirer_ia()` chaque minute (`agent/ianpf_action.py:1609`) ;
l'élément nftables porte aussi un délai de 2 h (filet si le service était arrêté).
`ianpf_ia.py --etat` affiche l'état, les compteurs et les actions de l'IA en cours.

## 5. Journal (qui, quoi, pourquoi, données, réversibilité)

- `/var/lib/ianpf/ia-autodefense.jsonl` (root, lu par l'interface via la liste fermée `LECTURES`) : une ligne par
  décision — auteur `ia-auto`, action, cible réelle et pseudonyme, raison du modèle, analyse, **lignes du résumé
  ayant conduit à la décision**, résultat (`applique`, `refuse` + motif, `plafond`, `propose`, `invalide`,
  `suspendue`), réversibilité, échéance. RGPD : 30 jours, 2000 lignes au plus.
- Journal général : `msg.ia_auto_refus`, `msg.ia_auto_invalide`, `msg.ia_auto_plafond`, `msg.ia_alerte`,
  `msg.ia_echeance`, `msg.ia_confirmee`, `msg.ia_annulees`, `msg.autodefense_*`, `msg.domaine_*`.
- `/var/lib/ianpf/ia-envoyes.jsonl` : les 20 derniers résumés envoyés à l'IA (transparence, sans clé d'accès).

## 6. Carte graphique et modèle local conseillé

`ianpf_ia.materiel()` (lecture seule, délais bornés) : processeur (cœurs, AVX2), mémoire (`/proc/meminfo`),
NVIDIA par `nvidia-smi` (nom, mémoire), AMD par `rocm-smi` puis `/sys/class/drm/card*/device`
(`vendor 0x1002`, `mem_info_vram_total`), Intel intégré ou Arc par `/sys/class/drm` (`vendor 0x8086`).
`modele_conseille()` propose un modèle **Qwen3 (Apache 2.0)** pour Ollama :

| Matériel | Modèle conseillé |
|---|---|
| NVIDIA (CUDA) ou AMD (ROCm) ≥ 24 Go | `qwen3:30b` |
| ≥ 14 Go | `qwen3:14b` |
| ≥ 10 Go (ex. RTX 3060 12 Go) | `qwen3:8b` |
| ≥ 6 Go | `qwen3:4b` |
| ≥ 3 Go | `qwen3:1.7b` |
| Processeur seul, ≥ 8 cœurs et ≥ 16 Go | `qwen3:4b` |
| Processeur seul, 8 Go | `qwen3:1.7b` (ou `0.6b`) |
| Moins de ~3,5 Go de mémoire | aucune IA locale : Mistral (UE) conseillé |

Les cartes Intel (intégrées, Arc) ne sont pas accélérées par Ollama : le conseil reste « processeur ».
**IA locale en un clic (08/12/2026)** : sur la page IA, le bouton « Installer l'IA locale (recommandé) »
fait tout, sans aucune commande à taper. **Rien n'est téléchargé tant que l'administrateur n'a pas cliqué**
(l'affichage de la page ne lit que l'état local). Le clic exige le code à 6 chiffres (action root fermée
`ia_locale`, opérations `etat`, `installer`, `annuler`, `desinstaller`, **aucun paramètre libre** : ni adresse,
ni empreinte, ni modèle ne viennent de l'interface).

1. **Vérification du matériel** (`ianpf_ia_locale.verdict`, lecture seule) : architecture (x86-64 / ARM64),
   mémoire (≥ 3,5 Go), place disque (fichiers à télécharger + taille installée + marge 2 Go). Insuffisant →
   phrase claire (« pas assez de place : 2 Go libres, 9 Go nécessaires ») et pas de bouton.
2. **Téléchargement vérifié** dans une unité systemd PASSAGÈRE durcie (`ianpf-ia-locale-operation`) ; le
   téléchargement tourne sous l'utilisateur dédié `ianpf-ollama` (sans root, sans shell), liste FERMÉE d'hôtes
   HTTPS (`github.com`, `release-assets.githubusercontent.com`, `objects.githubusercontent.com`,
   `registry.ollama.ai` et le stockage R2 vers lequel le registre redirige), redirections suivies à la main et
   revérifiées, adresses résolues obligatoirement publiques (sinon « filtre »). **Reprise** après coupure (Range),
   **annulation** à tout moment, barre de progression.
3. **Empreintes ÉPINGLÉES** dans `etc/ia-locale.json`, livré DANS la version signée (`/opt/ianpf/etc-modeles/`) :
   moteur **Ollama 0.40.17** (binaire Linux officiel `.tar.zst`, SHA-256 copiés du `sha256sum.txt` de la version,
   recoupés avec le champ `digest` de l'API GitHub) ; modèles **Qwen3 0.6b → 30b** (Apache 2.0) : manifeste du
   registre recopié octet pour octet (son SHA-256 vérifié), chaque couche vérifiée contre son SHA-256. Fichier
   altéré = supprimé, rien installé (« empreinte »). Changer de version = nouvelle version signée du pare-feu.
4. **Installation** : archive extraite membre par membre (aucun chemin absolu ni `..`, liens internes seulement),
   bibliothèques de carte (`cuda_v*`, `rocm*`, `vulkan*`) écartées s'il n'y a pas de carte ; service
   `ianpf-ollama` durci (`127.0.0.1:11434` seulement, `IPAddressDeny=any` + `IPAddressAllow=localhost`, aucune
   capacité, mémoire plafonnée à 50/65 % de la RAM, priorité basse) ; l'assistant est réglé sur « locale »
   (droits « lecture ») puis **testé** (`/api/chat` minimal) → « Prête ».
5. **Échec** = une phrase simple (réseau, filtre, empreinte, place…) + « Réessayer » (les fichiers déjà vérifiés
   sont gardés). **Désinstaller** = un clic (service, moteur, modèles retirés ; l'assistant repasse à « aucune »).

Nos propres filtres : `ollama.ai` et `ollama.com` sont ajoutés aux domaines PROTÉGÉS (jamais bloqués par les
listes de menaces ni les catégories) ; GitHub l'était déjà. Le pare-feu lui-même n'est pas soumis au filtre
par pays (pas de crochet `output`). Si un résolveur bloque quand même, l'erreur dit « filtre ».
Mode banc seulement : `/etc/ianpf/ia-locale-banc.json` peut désigner une source de test locale (127.0.0.1) ;
l'empreinte reste vérifiée, et ce fichier est ignoré hors `MODE="banc"`.

**Services en ligne (mode avancé)** : Mistral (UE), Claude, ChatGPT ou autre adresse compatible. « Obtenir ma
clé » ouvre la page officielle du fournisseur (nouvel onglet) ; « Collez la clé ici » ; « Tester » fait un vrai
appel minimal (`GET /v1/models`) par le service root (action `ia_tester`, 10 essais / minute) et répond « Ça
marche », « clé refusée », « quota atteint » ou « réseau ». La clé est **chiffrée** (AES-256-GCM, clé locale
`/etc/ianpf/secrets/ia-cle` transmise au service `ianpf-ia` par `LoadCredential`), une par fournisseur, et
**jamais réaffichée** (`ia_lire` ne rend que « clé présente »). Service hors UE : consentement explicite conservé.

Impact matériel : machine modeste (Celeron, 8 Go, sans carte) → petit modèle sur processeur, une analyse
par minute au plus, seulement quand de nouvelles alertes graves arrivent ; gros matériel (RTX 4090) → modèle
plus grand, mêmes plafonds (la sécurité ne dépend pas de la taille du modèle).

## 7. RGPD

- Base légale : intérêt légitime (sécurité du système d'information, art. 6.1.f et 32) ; décision individuelle
  automatisée limitée à des mesures **techniques temporaires** sur des machines, jamais sur des personnes ;
  intervention humaine garantie (confirmer, annuler, suspendre) — art. 22.
- Minimisation : pseudonymes, racines de domaines, extensions de fichiers ; aucun nom d'appareil envoyé.
- IA locale par défaut ; service hors UE seulement avec consentement enregistré (inchangé).
- Conservation : journal des décisions 30 jours ; blocages 1 h ; isolements 2 h sans confirmation.
- AIPD et registre : ajouter le traitement « décisions autonomes de l'IA » (finalité, durée, mesures ci-dessus).

## 8. Preuves

- **Local, sans banc** : `python3 banc/essai-ia-autonome.py` (67 contrôles : graphe d'appels, schéma strict,
  balise aléatoire, cibles interdites, plafonds 3/h, 10/24 h, 20/h, échéance simulée, suspendre, annuler,
  confirmer, 24 langues, conseil matériel) ; `python3 banc/essai-elevation.py service|interface` (activer /
  reprendre / annuler exigent le code, suspendre non).
- **Banc** : `sudo /opt/ianpf/banc/preuve-ia-autonome.sh` (essais AU0 à AU18, modèle malveillant
  `banc/faux-modele-malveillant.py`). À lancer après une installation qui pose la nouvelle unité `ianpf-ia`
  (essai AU1). Le banc est remis en état à la fin.
- Scénarios d'audit : `docs/audit/SCENARIOS.md`, section J « IA autonome ».

## 9. Limites connues

- Le service `ianpf-ia` tourne encore en root (nécessaire pour nftables dans l'espace de noms du pare-feu) :
  une faille d'exécution de code DANS l'interpréteur Python (pas dans le modèle) garderait les droits réseau du
  service. Le bac à sable retire néanmoins l'accès aux sauvegardes, aux réglages, au service d'actions et à systemd.
- Les courriels d'alerte de `ianpf-ia` dépendent de `sendmail` (setgid, bloqué par `NoNewPrivileges`) : en
  pratique l'alerte arrive par ntfy et par le journal ; à reprendre si le courriel est exigé.
- Une IA manipulée peut encore **gaspiller** les plafonds (3 isolements / heure sur de vraies sources d'alertes) :
  c'est le prix borné de l'autonomie ; l'isolement automatique classique de l'agent (indices forts) reste
  indépendant et a ses propres plafonds.
