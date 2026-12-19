# Nettoyeur de boîtes mail (Gmail, Outlook / Microsoft 365, tout IMAP)

**Statut : prototype. Règles, service et pages essayés en local (66 essais sur 66) ; PAS encore prouvé sur le banc.**
Ce qui reste à prouver est listé au § 10.

Ce lot **ne modifie aucun fichier existant**. Il ajoute :

| Fichier | Rôle |
|---|---|
| `agent/ianpf_courrier.py` | service `ianpf-courrier` : comptes, sondage des boîtes, analyse, rangement, résumé, purge |
| `agent/ianpf_courrier_regles.py` | règles anti-arnaque + OCR, **testables seules** (aucun réseau, aucun root) |
| `etc/courrier-marques.json` | 37 marques souvent imitées et leurs domaines légitimes (modifiable) |
| `ui/modules/courrier.py`, `ui/gabarits/courrier.html`, `courrier_compte.html`, `courrier_envoye.html` | pages `/courrier`, `/courrier/ajouter`, `/courrier/envoye` |
| `ui/langues/courrier/<code>.json` | 24 langues de l'UE (251 clés chacune) |
| `agent/ianpf_courrier_serveurs.py`, `ui/statique/courrier.js` | serveurs IMAP connus + normalisation de la saisie (partagé interface / service) ; remplissage facultatif pendant la saisie |
| `banc/courrier-essais/fabriquer.py`, `marques-banc.json` | jeu d'essai **synthétique** (images générées, faux logo texte) |
| `banc/essai-courrier.py` | essais unitaires locaux (sans boîte, sans réseau, sans root) |
| `banc/preuve-courrier.sh` | preuve sur le banc (Dovecot de test, compteurs nft, mesures) |

Les lignes à reporter dans `install.sh`, `agent/ianpf_action.py`, `outils/construire-version.sh` et `ui/ianpf_ui.py` sont au § 8.

## 1. Ce que fait le module

- Surveille les boîtes que **l'utilisateur de la boîte** a reliées, avec son consentement.
- Analyse **chaque nouveau message, sur le pare-feu** : Rspamd local, ClamAV local, règles anti-arnaque, lecture du texte des images (OCR Tesseract).
- Range les arnaques dans un dossier (IMAP, Outlook) ou un libellé (Gmail) **« IA-N : arnaques »**. **Jamais de suppression.**
- **Mode observation par défaut** les 7 premiers jours de chaque boîte : il signale, sans rien déplacer.
- Bouton **« Ce n'était pas une arnaque »** : remet le message dans la boîte de réception. L'expéditeur entre en liste blanche (adresse, ou tout le domaine au choix), et Rspamd apprend (`learnham`).
- Bouton **« C'en était une »** : range le message s'il était seulement signalé, et Rspamd apprend (`learnspam`).
- **Résumé quotidien** dans l'interface, et par courriel si on le demande (désactivé par défaut ; chiffres seulement).

Le module ne fait **pas** :

- il ne télécharge jamais une image distante et ne suit jamais un lien ;
- il ne fait aucune requête DNS ou RDAP pour juger un domaine ;
- il ne supprime rien et ne répond à personne ;
- il ne lit pas les anciens messages : seulement ceux qui arrivent après la liaison.

## 2. Architecture

```
navigateur ──HTTPS──> ianpf-ui (utilisateur ianpf-ui, sans root)
                        │  action « courrier » {op, p}      (socket /run/ianpf/action.sock)
                        v
                      ianpf-action (root, liste fermée)
                        │  revalide (ianpf_courrier.valider_requete)
                        │  code à 6 chiffres pour : ajouter une boîte, finir une autorisation, réglages
                        v  socket /run/ianpf-courrier/courrier.sock (appelant root SEUL, SO_PEERCRED)
                      ianpf-courrier (utilisateur ianpf-courrier, sans root, bac à sable systemd)
                        ├─ coffre AES-256-GCM : clé /etc/ianpf/courrier/cle (root 600) remise par LoadCredential
                        ├─ IMAP (TLS vérifié, IDLE) | API Gmail (historyId) | Microsoft Graph (delta)
                        ├─ ClamAV : protocole INSTREAM sur /run/clamav/clamd.ctl
                        ├─ Rspamd : http://127.0.0.1:11333/checkv2, modules réseau coupés (§ 4.3)
                        ├─ règles + OCR (agent/ianpf_courrier_regles.py ; Tesseract en sous-processus borné)
                        └─ /var/lib/ianpf-courrier : comptes.json (secrets chiffrés), journal.jsonl,
                           compteurs.json, resumes/, apprentissage.json, envois.jsonl, reglages.json
```

- **Interface et service d'actions.** L'interface ne parle jamais aux boîtes. Elle ne reçoit jamais de secret en retour.
- **Utilisateur dédié.** Le service tourne sous `ianpf-courrier`, pas sous root : il traite des messages hostiles, il ne doit rien pouvoir de plus.
- **Clé du coffre.** C'est un fichier root 600. Le service ne l'ouvre pas lui-même : systemd la lui remet par `LoadCredential=`.
- **Réglages du pare-feu.** Le service ne lit pas `/etc/ianpf/ianpf.conf` (fichier root:ianpf-ui 640). Au démarrage, `ExecStartPre=+` en recopie **seulement** `MODE`, `LANGUE` et `COURRIER_*` dans `/run/ianpf-courrier/conf`.
- **Listes de menaces et marques locales.** Elles sont montées en lecture seule par `BindReadOnlyPaths=` dans `/run/ianpf-courrier-listes/` : `/var/lib/ianpf` et `/etc/ianpf` ne sont pas traversables par cet utilisateur.
- **Banc.** Le service tourne dans l'espace réseau du pare-feu (`NetworkNamespacePath`, comme Unbound et Suricata). En production, le pare-feu est l'hôte.
- **Charge.** Une seule analyse à la fois (petite machine d'abord). Il y a un fil par boîte, 20 boîtes au plus.

## 3. Connexion aux boîtes : la réalité Google / Microsoft

Le service ne demande que le **minimum** : lire, ajouter ou retirer un libellé, déplacer.

- **Gmail** : portée `gmail.modify`. Il n'existe pas de portée plus étroite permettant de déplacer un message.
- **Microsoft** : permission **déléguée** `Mail.ReadWrite` + `offline_access`.

Aucune permission d'envoi, aucune suppression.

### 3.1 Google (Gmail API, portée `gmail.modify`)

`gmail.modify` est une portée **restreinte** chez Google. Concrètement :

- **Application publiée par l'éditeur et partagée par tous les pare-feu** (un seul « ID client » ElectroniSafe) :
  - **vérification de l'application** par Google : politique de confidentialité, domaine vérifié, vidéo de démonstration ;
  - **évaluation de sécurité annuelle CASA** (Cloud Application Security Assessment), par un laboratoire agréé. Elle est **payante**, de quelques centaines à plusieurs milliers de dollars par an selon le niveau et le laboratoire, et **à renouveler chaque année** ;
  - sans vérification : plafond de **100 utilisateurs** et écran « application non validée ».

  Pour un logiciel libre et gratuit, auto-hébergé, sans serveur central : **ce n'est pas réaliste**. Ce serait en plus un point central de confiance, contraire au principe du pare-feu.
- **En statut « Test »**, les jetons de rafraîchissement **expirent au bout de 7 jours**. L'utilisateur devrait réautoriser chaque semaine : inutilisable.
- **Flux « appareil » (device code)** : Google **n'accepte pas les portées Gmail** dans ce flux (il est réservé à quelques portées : profil, Drive pour l'application, YouTube…). Il ne peut donc pas servir ici.
- **Redirection vers le pare-feu** : un client OAuth « Web » exige une adresse de retour en HTTPS sur un vrai nom de domaine public. Une adresse IP du réseau local n'est pas acceptée.

**Solution retenue (réaliste pour un logiciel libre auto-hébergé) : chaque client crée SA propre application Google, pour son propre usage.**

1. console.cloud.google.com → nouveau projet → activer **Gmail API**.
2. Écran de consentement OAuth, selon le type de compte :
   - **compte Google Workspace** : type **« Interne »**. Pas de vérification, pas de plafond, pas d'expiration à 7 jours ;
   - **compte @gmail.com personnel** : type « Externe », ajouter la portée `gmail.modify`, puis **« Publier l'application »** (statut « En production ») **sans la soumettre à validation**. Google tolère l'usage personnel non vérifié : l'utilisateur voit « Google n'a pas validé cette application », clique « Continuer », et le jeton n'expire plus au bout de 7 jours.
3. Identifiants → « ID client OAuth » de type **Application de bureau**. Copier l'ID client et le code secret dans le pare-feu.
4. Le pare-feu ouvre la page Google (PKCE S256, `state` aléatoire, `access_type=offline`). Google renvoie vers `http://127.0.0.1:47321/?state=…&code=…` : l'adresse de retour en boucle locale est permise pour les applications de bureau. Cette page ne s'affiche pas, c'est voulu. L'utilisateur **copie l'adresse de la barre du navigateur et la colle dans le pare-feu** (valable 15 min).
5. Le pare-feu échange le code contre un jeton de rafraîchissement et le chiffre (AES-256-GCM).
   - « Retirer l'accès » le **révoque chez Google** (`oauth2.googleapis.com/revoke`) puis l'efface.

**Plus simple encore pour Gmail : IMAP + mot de passe d'application.**

- Il faut la validation en deux étapes ; le mot de passe se crée sur `myaccount.google.com/apppasswords`. IMAP n'est pas soumis à l'évaluation CASA.
- Limites : indisponible avec la « Protection avancée ». Un administrateur Workspace peut l'interdire.
- Google peut changer cette politique : à revérifier à chaque version.

### 3.2 Microsoft (Graph, `Mail.ReadWrite` délégué)

- **Outlook.com et Exchange Online n'acceptent plus les mots de passe en IMAP** :
  - authentification « de base » coupée pour Exchange Online depuis octobre 2022 ;
  - pour Outlook.com depuis septembre 2024.

  **OAuth est obligatoire** : l'IMAP par mot de passe d'application ne marche plus chez Microsoft.
- **Enregistrement d'application** dans Microsoft Entra : gratuit. Un compte Microsoft personnel peut devoir créer d'abord un annuaire Entra gratuit.
- **Vérification de l'éditeur (publisher verification)** :
  - elle ne sert que pour une application **multi-organisations** qu'on veut faire accepter par les utilisateurs d'autres organisations. Sans elle, beaucoup d'organisations bloquent le consentement ;
  - pour **sa propre** application : pas nécessaire. Cela vaut pour une application limitée à sa propre organisation et pour les comptes personnels, qui voient seulement un avertissement « non vérifiée ».
  - Dans une organisation Microsoft 365, **un administrateur peut devoir donner son accord** (selon la politique de consentement du locataire).
- **Flux « appareil » : accepté par Microsoft pour `Mail.ReadWrite`**, c'est celui qu'utilise le pare-feu. L'utilisateur ouvre `microsoft.com/devicelogin` sur n'importe quel appareil, tape le code affiché, accepte, et le pare-feu reçoit le jeton.
  - Il faut cocher **« Autoriser les flux clients publics »** dans l'application.
  - Une **stratégie d'accès conditionnel** de l'organisation peut bloquer ce flux (Microsoft recommande de plus en plus de le bloquer). Il faut alors l'autoriser pour cette application.
- **Révocation** : Graph n'offre pas de révocation d'un seul jeton de rafraîchissement. Les secrets sont effacés du pare-feu, et la page indique où retirer l'autorisation :
  - compte personnel : `account.live.com/consent/Manage` ;
  - compte professionnel : `myapps.microsoft.com`.
- Microsoft fait **tourner** les jetons de rafraîchissement : chaque nouveau jeton est rechiffré aussitôt.

**Solution retenue : chaque client enregistre SA propre application** (guide pas à pas dans la page `/courrier/ajouter`, 24 langues). Les identifiants sont fournis par le client et rien n'est partagé entre les pare-feu. ElectroniSafe n'a **aucun** accès aux boîtes.

### 3.3 IMAP générique

- Orange, Free, SFR, La Poste, Yahoo, serveur d'entreprise… : identifiant + **mot de passe d'application** quand le fournisseur en propose.
- **TLS obligatoire** : SSL/TLS sur le port 993, ou STARTTLS sur le port 143. Le certificat est vérifié, TLS 1.2 minimum.
- **Jamais d'identifiant en clair.** Un essai de connexion est fait **tout de suite** : si l'essai échoue, rien n'est gardé.
- Serveur refusé s'il se résout vers le pare-feu lui-même ou vers le lien local (`169.254.169.254`…).
- Un serveur du **réseau privé** est permis : c'est le serveur de messagerie de l'entreprise.

**Page « Relier une boîte » (refonte du 07/12/2026, retour client « pourquoi cette notice ? »).**

- Une seule méthode mise en avant : **mot de passe d'application en IMAP**, guide en 4 étapes, liens officiels
  (`myaccount.google.com/apppasswords`, validation en 2 étapes `myaccount.google.com/signinoptions/twosv`).
  Les méthodes par API (Google, Microsoft Graph) sont dans un volet replié, **fermé par défaut et absent en mode simple**
  (en mode simple, un bouton « Afficher les méthodes avancées » passe en mode avancé).
- **Outlook, Hotmail, Live, MSN : pas de mot de passe d'application en IMAP** (authentification de base coupée par
  Microsoft le 16/09/2024 ; souvent désactivée aussi en Microsoft 365 d'entreprise) : la page le dit sous le champ
  serveur et renvoie vers la méthode Microsoft.
- **Serveur rempli d'après le domaine** (`agent/ianpf_courrier_serveurs.py`, module pur partagé par l'interface et le
  service) : à l'envoi, côté pare-feu ; `ui/statique/courrier.js` (facultatif) l'affiche pendant la saisie.
  Domaines d'hébergeurs (IONOS, OVH, Zoho…) volontairement absents : l'adresse est sur le domaine du client.

  | Domaines | Serveur (port 993, SSL/TLS) | Source |
  |---|---|---|
  | gmail.com, googlemail.com | `imap.gmail.com` | aide Google (IMAP Gmail) |
  | yahoo.com/.fr/.de/.it/.es/.co.uk, ymail.com | `imap.mail.yahoo.com` | help.yahoo.com SLN4075 |
  | icloud.com, me.com, mac.com (identifiant : partie avant @) | `imap.mail.me.com` | support.apple.com/102525 |
  | gmx.com | `imap.gmx.com` | support.gmx.com (IMAP Server Data) |
  | gmx.net, gmx.de | `imap.gmx.net` | hilfe.gmx.net |
  | web.de | `imap.web.de` | hilfe.web.de |
  | aol.com | `imap.aol.com` | aide AOL |
  | orange.fr, wanadoo.fr · free.fr · sfr.fr · laposte.net | `imap.orange.fr` · `imap.free.fr` · `imap.sfr.fr` · `imap.laposte.net` | réglages publiés par les opérateurs, concordants dans leurs communautés d'assistance ; **page officielle non relue cette fois** |

- **Saisie tolérante** : mot de passe d'application collé avec ses espaces (« abcd efgh ijkl mnop »), insécables ou
  caractères invisibles → retirés ; un retour à la ligne AU MILIEU reste refusé (injection IMAP). Serveur collé avec
  `imaps://`, `:993` ou majuscules → nettoyé.
- **Erreurs précises sous le champ fautif** (plus de « Une valeur n'est pas valable » seul). Le service renvoie
  `ch_<champ>_<raison>` (jamais la valeur). Les valeurs saisies sont gardées **en mémoire dans la session**, jamais
  dans l'adresse de la page ; **le mot de passe n'est jamais renvoyé** (il faut le recoller).
- **« Tester la connexion »** (opération `tester_imap`, sensible = code à 6 chiffres) : TLS vérifié, LOGIN, boîte de
  réception en lecture seule, LOGOUT ; **rien n'est enregistré**. Codes : `imap_dns`, `imap_connexion_refusee`,
  `imap_delai`, `imap_injoignable`, `certificat`, `imap_tls`, `imap_identifiants`, `gmail_identifiants` (« mot de passe
  d'application, pas votre mot de passe habituel » + liens), `gmail_mdp_application`, `gmail_navigateur`,
  `microsoft_imap`, `imap_desactive`, `imap_boite`. Le texte du serveur n'est jamais affiché ni journalisé.

### 3.4 Secrets

- **Ce qui est chiffré** : mots de passe d'application, jetons de rafraîchissement et secrets clients.
- **Comment** : AES-256-GCM (`python3-cryptography`, déjà installé). L'identifiant du compte sert de donnée authentifiée : un secret recopié vers un autre compte ne se déchiffre pas.
- **Où** : dans `comptes.json`, droits 600, propriétaire `ianpf-courrier`.
- **La clé** : 32 octets aléatoires dans `/etc/ianpf/courrier/cle`, root 600.
- **Jeton d'accès** : en mémoire seulement.
- **Jamais de secret** dans un journal, dans une réponse à l'interface ou dans une ligne de commande. Le mot de passe IMAP ne passe que par la socket.
- **Limite honnête** : pendant la reconfirmation par code (5 min au plus), la demande, mot de passe compris, reste dans la mémoire du processus de l'interface. C'est le même mécanisme que les autres actions sensibles.

## 4. Analyse locale

### 4.1 Sondage

| Type | Comment | Effet |
|---|---|---|
| IMAP | `IDLE` (RFC 2177), renouvelé toutes les 9 min ; sans IDLE : toutes les 60 s | `BODY.PEEK[]` : le message reste « non lu » |
| Gmail | `history.list` depuis le dernier `historyId`, toutes les 60 s | message brut `format=raw` |
| Graph | requête `delta` sur la boîte de réception, toutes les 60 s | message MIME `/$value` |

La notification « push » (Pub/Sub Google, webhooks Graph) exigerait une adresse publique : elle est exclue.

Message de plus de 15 Mo : non analysé, compté « non analysé ».

### 4.2 Authentification (SPF / DKIM / DMARC) : seulement celle du fournisseur

- Le pare-feu lit le **premier** en-tête `Authentication-Results`, le plus récent, celui qu'ajoute le fournisseur de la boîte.
- Il ne le croit que si son identifiant (authserv-id) est attendu :
  - Gmail : `mx.google.com` ;
  - Microsoft : premier en-tête, qui n'a pas d'identifiant ;
  - IMAP : réglage `COURRIER_AUTHSERV` (ex. `mx.orange.fr`). Vide par défaut : aucune confiance.
- Un en-tête ajouté **par l'expéditeur** plus bas dans le message n'est jamais lu (essai C1).
- **Alignement « relâché » DMARC** :
  - DMARC pass pour le domaine de l'en-tête From ;
  - ou DKIM pass pour le même domaine d'organisation ;
  - ou SPF pass pour le même domaine d'organisation.
- **Domaine d'organisation** : liste publique des suffixes (paquet `publicsuffix`), sinon liste de secours intégrée.

### 4.3 Rspamd et ClamAV, sans réseau

- **ClamAV** : flux `INSTREAM` vers `clamd`, local.
- **Rspamd** : `checkv2` local, avec un en-tête `Settings` qui **désactive les groupes de modules réseau** : `rbl`, `surbl`, `url`, `dkim`, `spf`, `dmarc`, `arc`, `fuzzy` (empreintes envoyées à rspamd.com), `asn`, `hfilter`, `dcc`, `razor`, `pyzor`, `mx_check`, `emails`.
  - Les noms exacts de groupes dépendent de la version de Rspamd : la preuve banc **compte** les paquets DNS de Rspamd (essai M12).
- **Apprentissage** : `POST /learnham` ou `/learnspam` sur le contrôleur `127.0.0.1:11334`.
  - Pas de mot de passe depuis 127.0.0.1 : `secure_ip` par défaut. Sinon, crédential systemd `rspamd-controleur`.

### 4.4 Règles anti-arnaque (`ianpf_courrier_regles.py`)

| Signe | Points |
|---|---|
| Virus (ClamAV) | 100, catégorie « virus » (même d'un expéditeur en liste blanche) |
| Rspamd | score × 0,6, borné à [-3 ; +8] |
| Marque citée, domaine d'expéditeur hors de ses domaines légitimes : dans le **nom d'expéditeur** | +6 |
| … dans une **image** (texte OCR, attribut `alt`, nom du fichier du logo) | +5 |
| … dans l'**objet** | +2 |
| … dans le **corps** seulement | +1 (on garde l'endroit le plus fort) |
| + liens (au moins la moitié) vers des domaines sans rapport avec la marque, si elle est citée en position forte | +3 |
| Marque citée, **bon domaine** mais authentification **non alignée** (usurpation) | +10 |
| Lien vers un domaine des **listes de menaces du pare-feu** (zone RPZ d'Unbound : HaGeZi TIF, listes locales) | +8 |
| Texte du lien qui affiche un autre domaine que la vraie destination | +3 |
| Lien vers une adresse IP / avec « @ » dans l'adresse / punycode / raccourcisseur | +2 / +2 / +1 / +1 |
| Corps presque entièrement en images (texte visible < 150 caractères) | +3 |
| Objet « Fw: / TR: / WG: / RV: / I: … » sans `In-Reply-To` ni `References` **ni** historique cité | +3 |
| Nom d'expéditeur fait seulement de ponctuation (« . . . ») / vide | +3 / +1 |
| `Reply-To` vers un autre domaine | +1 |
| **Motif « kit »** : au moins 3 des 4 signes de structure (Fw sans historique, nom en ponctuation, corps en images, gros bouton vers un autre domaine) | +2 |

Deux règles passent avant le score :

- **Vraie marque** : marque citée + domaine légitime + authentification **alignée** → score 0, **protégé, jamais touché**.
  - Seule exception : un lien vers la liste de menaces.
- **Liste blanche apprise** → score 0, protégé.
  - Elle est **refusée si l'authentification du fournisseur échoue** : une adresse usurpée ne profite pas de la liste blanche.

**Seuils** :

- **≥ 10** : « arnaque », rangée ;
- **≥ 6** : « suspect », signalé seulement ;
- sévérité réglable de 6 à 30.

**Mots ambigus** (« orange », « free », « apple », « ups », « caf », « google ») : comptés seulement dans le nom d'expéditeur, l'objet et les images, jamais dans le corps (essai D5).

**Marques** : `etc/courrier-marques.json`, 37 marques, dont toutes celles demandées (Doctolib, Ameli/CPAM, impots.gouv, La Poste/Colissimo, Chronopost, DHL, UPS, banques françaises, Netflix, Microsoft, Apple, PayPal, Amazon, Orange, Free, SFR, EDF, Engie, CAF, ANTS, Crit'Air, Vinted, Leboncoin…).

- Ajouts locaux : `/etc/ianpf/courrier-marques-local.json`, même format, fusionné.
- **Liste à revérifier à chaque version** : les marques changent de domaines d'envoi.

**Domaine récent (RDAP) : volontairement non fait.** Une requête RDAP par domaine de lien serait une connexion sortante qui révèle les domaines reçus. La réputation reste locale : listes déjà téléchargées par le pare-feu (`ianpf-listes` : HaGeZi TIF, qui couvre l'hameçonnage) et heuristiques.

- URLhaus exige désormais une clé : à ajouter à `ianpf-listes` quand elle existe.
- PhishTank n'est pas téléchargé par le pare-feu aujourd'hui.

### 4.5 OCR (Tesseract, Apache-2.0, `fra+eng`)

**Quand :**

- seulement les **images jointes** au message ; les images distantes ne sont jamais téléchargées ;
- seulement si le texte visible fait moins de 400 caractères, ou s'il y a au moins 2 signes de structure.

**Plafonds** (petite machine), `PLAFONDS_OCR` :

- **3 images** par message, les plus grandes ;
- **1,5 Mo** par image ;
- réduite à **1600 px** et **4 Mpx**, en niveaux de gris ;
- images de moins de 120 × 40 px ignorées (pixels espions) ;
- annonce de plus de 40 Mpx refusée **avant décodage** (bombe de décompression, essai D7) ;
- **6 s** par image, **12 s** par message.

**Isolement de Tesseract :**

- lancé avec `OMP_THREAD_LIMIT=1` et `nice 10` ;
- limites : `RLIMIT_AS` 768 Mo, `RLIMIT_CPU` 15 s ;
- l'image passe par l'entrée standard : aucun fichier temporaire ;
- il hérite du bac à sable du service.

**Sans OCR** (OCR coupé dans les réglages, ou Tesseract absent) : les 5 variantes de l'arnaque sont **quand même rangées** par leur structure (motif « kit », essai B). L'OCR ajoute une marge et nomme la marque usurpée.

## 5. Le cas réel : « faux sondage Doctolib / Medicare Kit »

Jeu d'essai **synthétique** (`banc/courrier-essais/fabriquer.py`) :

- noms, adresses et domaines inventés ;
- faux logo **texte** « Doctolib » dessiné par Pillow, ou, sans Pillow, par une police matricielle intégrée ;
- aucun logo réel, aucune donnée personnelle.

| Messages | Attendu | Local (OCR simulé, DKIM réel) |
|---|---|---|
| 5 arnaques : `. . .` <contacto@ejemplo-….cl> (5 domaines .cl différents), « Fw: / FW: / TR: / Fwd: … », corps en image (« Doctolib », « Répondez au sondage et recevez un kit »), bouton vers un domaine sans rapport. La marque n'est que dans l'image pour 3 variantes | rangées | ✅ 5/5 (score 19 à 27 ; sans OCR 11 à 19) |
| 3 vrais rappels Doctolib (`notifications.doctolib.test`), signés DKIM, DMARC aligné | jamais touchés | ✅ 3/3 protégés |
| 1 transfert personnel « Fw: photos du week-end » avec historique cité | non touché | ✅ |
| 1 affiche d'association « TR: » en image (faux positif volontaire), puis la même le lendemain | rangée, puis appris → la 2e reste | ✅ |
| 1 usurpation « Doctolib » (bon domaine, DKIM/DMARC en échec) | rangée | ✅ |

**Clé DKIM de test (banc seulement).** Les vrais mails Doctolib du jeu d'essai utilisent le domaine **de test** `doctolib.test`. Ce domaine est ajouté à la marque Doctolib par `banc/courrier-essais/marques-banc.json`, copié dans `/etc/ianpf/courrier-marques-local.json` pendant la preuve puis retiré.

`fabriquer.py --livrer --cle-dkim F` fait ce que ferait le fournisseur de la boîte :

1. **génère** une clé RSA 2048 de test (fichier 600, dans le dossier temporaire du banc, effacé à la fin, **jamais dans l'arbre des sources** : `construire-version.sh` refuserait d'ailleurs tout `.pem`/`.key`) ;
2. **signe** les messages (dkimpy, sélecteur `essai`) ;
3. **vérifie réellement** la signature, avec la clé publique fournie localement, sans DNS ;
4. ajoute `Authentication-Results: mx.banc.test; dkim=pass header.d=doctolib.test; …`.

Le **SPF** reste **simulé** : il n'y a pas de session SMTP.

## 6. RGPD

- **Base légale** : **consentement** de l'utilisateur de la boîte (art. 6.1.a), donné en reliant la boîte, retiré d'un clic (« Retirer l'accès »).
  - Dans une entreprise, l'employeur reste responsable du traitement pour les boîtes professionnelles. Il doit informer les salariés.
- **Minimisation** :
  - le message est analysé **en mémoire**, puis oublié ;
  - seuls les messages douteux laissent une ligne au journal : date, compte, score, catégorie, codes des raisons, domaine **tronqué** (« ej….cl ») et empreinte salée ;
  - **jamais** l'objet, l'adresse, le nom de l'expéditeur ni le contenu (essais F6, M13) ;
  - les messages sains ne sont que **comptés**.
- **Liste blanche** : empreintes salées (SHA-256), pas d'adresses en clair.
- **Conservation** : 30 jours (journal, résumés, compteurs), purge chaque jour (essai F12).
  - Les identifiants et jetons sont effacés dès le retrait de l'accès.
  - La liste blanche (empreintes) reste jusqu'à ce que l'utilisateur la vide. *(Bouton « vider la liste blanche » : à ajouter.)*
- **Aucun envoi de contenu.** La page **« Ce qui est envoyé »** (`/courrier/envoye`) liste les seuls appels sortants (méthode, serveur, chemin aux identifiants masqués, statut, taille ; jamais le contenu ni les jetons). Ce sont les appels aux API Google / Microsoft du client, et le résumé par courriel s'il est activé.
- **Sous-traitants** : **aucun ajouté par le pare-feu.** Google / Microsoft sont déjà les fournisseurs de messagerie choisis par le client, sous son propre contrat. ElectroniSafe ne reçoit rien.
- **Registre des traitements** : la page « Ce qui est envoyé » donne la fiche prête à copier : finalité, base, données, personnes, destinataires, durée, sécurité, transferts, droits.
- **AIPD** : ce module traite des **communications électroniques**, pas la vidéo.
  - Il est fait pour protéger l'utilisateur et ne sert pas à surveiller des salariés.
  - S'il est déployé sur des boîtes professionnelles à grande échelle, l'entreprise doit évaluer le besoin d'une AIPD (art. 35).

## 7. Sécurité

- **Contenu hostile traité sans root** : utilisateur dédié, `NoNewPrivileges`, `ProtectSystem=strict`, `CapabilityBoundingSet=` vide, `SystemCallFilter=@system-service ~@privileged`, `MemoryDenyWriteExecute`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `MemoryMax=512M`.
- **Sorties en liste fermée** : HTTPS seulement vers `accounts.google.com`, `oauth2.googleapis.com`, `gmail.googleapis.com`, `login.microsoftonline.com`, `graph.microsoft.com`.
  - Aucune redirection suivie, aucun mandataire d'environnement, TLS 1.2 minimum, réponse bornée.
  - Tout autre hôte est refusé avant connexion (essai E11).
- **Socket du service** : propriété `ianpf-courrier` 600, appelant root seul.
- **Revalidation** : chaque paramètre est revalidé par le service d'actions **et** par le service.
  - Courriel, nom d'hôte, port entier, pas de retour à la ligne dans un mot de passe (injection IMAP, essai E4).
  - Le retour OAuth doit commencer par `http://127.0.0.1:47321/` et correspondre au `state` (essai E5).
- **Actions sensibles** (code à 6 chiffres) : ajouter une boîte, finir une autorisation Gmail, réglages.
  - **Retirer l'accès** se fait **sans** code : retirer un accès ne doit jamais être difficile.

## 8. Lignes à ajouter (fichiers existants non modifiés par ce lot)

### 8.1 `install.sh`

Paquets. Ajouter `tesseract-ocr tesseract-ocr-fra tesseract-ocr-eng python3-pil publicsuffix` à la ligne `apt-get install` principale (`python3-cryptography` y est déjà).

Banc seulement, dans le bloc `MODE=banc` :

```
DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends dovecot-imapd python3-dkim >/dev/null
```

Utilisateur, clé du coffre, marques locales, après la création de `ianpf-ui` :

```bash
# Nettoyeur de boîtes mail : utilisateur dédié sans droits ; clé du coffre root 600 (remise par LoadCredential)
id ianpf-courrier >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group ianpf-courrier
install -d -m 700 -o root -g root /etc/ianpf/courrier
[ -s /etc/ianpf/courrier/cle ] || ( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/ianpf/courrier/cle )
chown root:root /etc/ianpf/courrier/cle; chmod 600 /etc/ianpf/courrier/cle
[ -f /etc/ianpf/courrier-marques-local.json ] || printf '{"version": 1, "marques": []}\n' > /etc/ianpf/courrier-marques-local.json
chmod 644 /etc/ianpf/courrier-marques-local.json
install -d -m 755 /run/ianpf-courrier-listes
```

Unité, dans « 5/7 Services » :

```bash
cat > $UNITS/ianpf-courrier.service <<EOF
[Unit]
Description=IA-N Pare-feu - nettoyeur de boites mail (analyse locale, utilisateur ianpf-courrier)
After=network-online.target rspamd.service clamav-daemon.service
Wants=network-online.target
$DEP
[Service]
$NSOPT
User=ianpf-courrier
Group=ianpf-courrier
ExecStartPre=+/bin/sh -c 'grep -E "^(MODE|LANGUE|COURRIER_[A-Z_]+)=" /etc/ianpf/ianpf.conf > /run/ianpf-courrier/conf; chown ianpf-courrier /run/ianpf-courrier/conf; chmod 600 /run/ianpf-courrier/conf'
ExecStart=/usr/bin/python3 -I -B /opt/ianpf/agent/ianpf_courrier.py
LoadCredential=courrier-cle:/etc/ianpf/courrier/cle
StateDirectory=ianpf-courrier
StateDirectoryMode=0700
RuntimeDirectory=ianpf-courrier
RuntimeDirectoryMode=0700
BindReadOnlyPaths=-/var/lib/ianpf/rpz-menaces.zone:/run/ianpf-courrier-listes/rpz-menaces.zone
BindReadOnlyPaths=-/etc/ianpf/menaces-locales.txt:/run/ianpf-courrier-listes/menaces-locales.txt
BindReadOnlyPaths=-/etc/ianpf/courrier-marques-local.json:/run/ianpf-courrier-listes/marques-local.json
Restart=always
RestartSec=5
Nice=10
CPUWeight=20
MemoryMax=512M
TasksMax=32
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
InaccessiblePaths=-/etc/ianpf/admin.json -/etc/ianpf/ia.json -/etc/ianpf/portail.json -/etc/ianpf/tls -/etc/ianpf/vpn -/var/lib/ianpf/portail
[Install]
WantedBy=multi-user.target
EOF
```

Puis :

- ajouter `ianpf-courrier` à `LISTE` (services activés). Sans boîte reliée, il ne fait **aucune** connexion ;
- ajouter `ianpf-courrier` à la liste des services surveillés de l'interface si on veut le voir sur le tableau de bord (`SERVICES` de `ui/ianpf_ui.py`).

`/etc/ianpf/menaces-locales.txt` doit être lisible par tous (644) pour être lu à travers `BindReadOnlyPaths`. Sinon, le module se passe de cette liste.

### 8.2 `agent/ianpf_action.py` (service root)

```python
# ------------------------------------------------------------------ nettoyeur de boîtes mail (relais validé)
def a_courrier(p):
    """Relais vers ianpf-courrier (socket root seul). Paramètres revalidés ici (valider_requete) ;
    aucun secret ne revient jamais : le service ne renvoie que des états."""
    import ianpf_courrier as CO
    op = texte(p, "op", 32)
    q = p.get("p", {})
    if not isinstance(q, dict):
        raise Refus("parametre")
    try:
        q = CO.valider_requete(op, q)
    except ValueError:
        raise Refus("parametre")
    r = CO.appeler(op, q, delai=120 if op in ("ajouter_imap", "oauth_code", "decision", "resume") else 30)
    if not r.get("ok"):
        e = str(r.get("erreur", ""))
        raise Refus(e if re.fullmatch(r"[a-z_]{1,40}", e) else "courrier")
    r.pop("ok", None)
    return r
```

- Dans `ACTIONS` : `"courrier": a_courrier,`
- Dans `SENSIBLES` : `"courrier": lambda p: p.get("op") in ("ajouter_imap", "ajouter_oauth", "oauth_code", "reglages"),`
- `SILENCIEUSES` : ne pas ajouter `courrier` (les ajouts et retraits d'accès restent au journal du service).

### 8.3 `outils/construire-version.sh` (SBOM)

Dans le bloc `dependances.tsv` :

```
tesseract-ocr	Apache-2.0	requis	nettoyeur de boîtes mail : lecture du texte des images (OCR local)
tesseract-ocr-fra	Apache-2.0	requis	données de langue française (tessdata)
tesseract-ocr-eng	Apache-2.0	requis	données de langue anglaise (tessdata)
python3-pil	MIT-CMU	requis	Pillow : réduction des images avant OCR (licence HPND / MIT-CMU)
publicsuffix	MPL-2.0	requis	liste publique des suffixes (domaine d'organisation, alignement DMARC)
dovecot-imapd	LGPL-2.1-only AND MIT	banc	serveur IMAP de test, banc d'essai uniquement
python3-dkim	Zlib	banc	signature DKIM de test, banc d'essai uniquement (dkimpy)
```

`etc/courrier-marques.json` (GPL-3.0-or-later, fichier du projet) entre dans l'archive par le dossier `etc` comme les autres.

L'audit de licence modèle et FFmpeg est sans objet ici : aucun modèle ni binaire ajouté.

### 8.4 `ui/ianpf_ui.py` (facultatif, présentation)

Le module s'affiche déjà, en mode simple, dans le groupe « Système » avec une icône neutre. Pour le ranger dans « Protection » avec une icône d'enveloppe :

- `GROUPES_MENU` : ajouter `"/courrier"` au groupe `protection` ;
- `ICONES_MENU` : `"/courrier": "enveloppe"`, avec un symbole `enveloppe` à ajouter dans `statique/icones.svg` ;
- `SERVICES` : `("ianpf-courrier", "svc.courrier")`, avec la clé `svc.courrier` dans les langues.

## 9. Preuve sur le banc

```
sudo apt install dovecot-imapd python3-dkim tesseract-ocr tesseract-ocr-fra python3-pil   # banc
sudo /opt/ianpf/banc/preuve-courrier.sh            # -> /var/lib/ianpf/preuve-courrier.md
```

**Mise en place :**

- Dovecot de test dans `rp-srv` (10.99.0.30:993, certificat de test, compte « essai », **mot de passe aléatoire jamais affiché**) ;
- service lancé avec **la même unité** que le § 8.1, nommée `ianpf-courrier-preuve`. Seules différences : `IANPF_COURRIER_CA_BANC` (autorité de test, lue **seulement si MODE=banc**) et `IANPF_COURRIER_AUTHSERV=mx.banc.test` ;
- compteurs nft dans `rp-box`.

**Essais :**

| Essai | Vérifie |
|---|---|
| M1 – M5 | serveur joignable, signatures DKIM réelles, service non root, boîte reliée, mot de passe jamais en clair |
| M6 – M10 | 5 arnaques rangées, 3 Doctolib intacts, transfert intact, usurpation rangée |
| M11 | « Doctolib » lu par l'OCR réel dans les 5 images |
| M12 | **0 paquet sortant** du service (hors IMAP), de Rspamd (et 0 requête DNS de Rspamd), de ClamAV |
| M13 | journal sans fuite |
| M14 – M16 | faux positif remis, apprentissage Rspamd, mail suivant non déplacé, résumé |
| M17 | temps et CPU par message, Tesseract compris (cgroup) |
| M18 | la même analyse bridée à **25 % d'un cœur** (petite machine) |

**Dovecot 2.3 et 2.4 ont des syntaxes différentes.** Le script choisit selon `dovecot --version` et fait valider la configuration par `doveconf` avant de lancer : si le banc a une version intermédiaire, il s'arrête avec l'erreur.

## 10. Résultats locaux et ce qui reste NON PROUVÉ

**Local** (Windows, Python 3.14, Pillow 12, dkimpy 1.1.8 installé à part ; **sans** Tesseract, Rspamd, ClamAV ni boîte réelle) : `python banc/essai-courrier.py` → **66 réussis, 0 échoué** :

- jeu d'essai ;
- authentification (en-tête forgé ignoré, format Microsoft) ;
- liste blanche et usurpation ;
- virus, liens, mots ambigus, bombe d'image ;
- coffre, validation, liste fermée des hôtes ;
- service complet sur une boîte **simulée** : observation, rangement, boutons, journal sans fuite, résumé, purge, retrait d'accès ;
- rendu des 3 pages dans les 24 langues, sans clé manquante.

**07/12/2026 (soir)** : **110 réussis, 0 échoué**. En plus : I1-I13 (normalisation, serveurs connus, erreurs par champ,
classement des erreurs Gmail / Microsoft / réseau), J1-J13 (**faux serveur IMAP local en TLS** avec autorité d'essai :
test réussi avec mot de passe collé avec espaces, rien enregistré, identifiants refusés, IMAP désactivé, certificat non
reconnu, port fermé, serveur muet, DNS introuvable, boucle locale refusée, « Relier » chiffré, aucun mot de passe dans
l'état ni les journaux), K1-K8 (page réelle : test par le service, valeurs gardées sauf le mot de passe, erreur sous
le champ, Outlook, jeton expiré, modes simple / avancé). Toutes les pages : `python banc/essai-cles-brutes.py`.

Les pages ont aussi été servies par `outils/apercu-interface.py`.

**Temps des règles seules** : 12 ms en moyenne, 20 ms au plus par message (OCR **simulé**, sans Rspamd ni ClamAV).

**Non prouvé (à faire sur le banc, ou avec de vrais comptes) :**

1. **OCR Tesseract réel** :
   - lecture de « Doctolib » dans les images générées (M11) ;
   - temps par image sur le banc et à 25 % d'un cœur (M17, M18).

   **Plafonds proposés en attendant** : 3 images, 6 s par image, 12 s par message, 1 OCR à la fois.

   **Estimation non mesurée** : 1 à 3 s par image de 900 × 400 px sur un cœur moderne, 3 à 8 s sur un Celeron. Avec ~100 mails par jour dont peu en images, cela fait quelques minutes de CPU par jour. **À mesurer**, puis régler `PLAFONDS_OCR`.
2. **Rspamd sans réseau** : les noms des groupes coupés par `Settings` (M12 doit montrer 0 requête DNS). La note `learn_ham` sur un message presque sans texte peut être refusée par le bayésien (M14b, noté à part).
3. **Unité durcie** :
   - `BindReadOnlyPaths` vers `/run/ianpf-courrier-listes` (création du point de montage) ;
   - `MemoryDenyWriteExecute` avec Python + cryptography + Tesseract ;
   - `ExecStartPre=+` qui recopie la configuration.
4. **IMAP IDLE réel** (Dovecot) et `MOVE` / `COPYUID` : la boîte simulée des essais locaux ne les exerce pas.
5. **Gmail API et Microsoft Graph réels** : rien n'a été essayé avec un vrai compte. Il faut un compte de test et une application OAuth créée par nous selon le guide.

   Points à vérifier :
   - échange du code Gmail (adresse de retour 127.0.0.1) ;
   - libellé créé ;
   - `history.list` ;
   - flux appareil Microsoft, `delta` avec `$filter`, `move` qui change l'identifiant, rotation des jetons.

   **La procédure Google / Microsoft du § 3 vient de la documentation connue à ce jour** (règles CASA, 7 jours en « Test », portées refusées en flux appareil, fin de l'IMAP par mot de passe chez Microsoft) : **à revérifier** avant publication, ces règles changent.
6. **Service d'actions** : les lignes du § 8.2 ne sont pas posées. La page affiche « service non installé » tant qu'elles manquent.
7. **Courriel du résumé** par le relais local 127.0.0.1:25 : pas essayé.
8. **Charge** : 20 boîtes en même temps, IDLE longue durée, reconnexions après coupure réseau.

## 11. Mode « défi humain » (expéditeurs inconnus), désactivé par défaut

**Statut (07/12/2026, soir) : essayé en local sur un faux serveur IMAP et un faux serveur SMTP en TLS (L1-L51) ; PAS encore prouvé sur le banc (D1-D12 écrits dans `banc/preuve-courrier.sh`).**

Demande de l'éditeur : un système « type MailInBlack », mais **sans toucher aux DNS ni aux MX**. Tout passe par la boîte déjà reliée.

### 11.1 Principe

- Un message d'un expéditeur **inconnu** est déplacé dans le dossier **« IA-N - En attente »**. Le nom suit la langue de l'interface à sa création (clé `co.attente_nom`), puis ne change plus. **Rien n'est jamais supprimé.**
- Si l'expéditeur est **authentifié**, il reçoit **un** court courriel de défi : « répondez à ce message sans changer l'objet ». L'objet contient le code : `[IA-N 7F3K9Q] Confirmez l'envoi de votre message`. Authentifié veut dire : SPF / DKIM / DMARC alignés **d'après l'en-tête Authentication-Results du fournisseur**, avec la même logique que pour les marques (`alignement() == "aligne"`, DMARC pas en échec).
- Sa réponse est reconnue par IMAP (ou l'API) si elle remplit trois conditions : même expéditeur, **lui aussi authentifié** ; code valable ; 7 jours au plus. Alors :
  - ses messages en attente reviennent en boîte de réception ;
  - il entre en liste blanche ;
  - la réponse part dans la **corbeille** (suppression douce, récupérable). Sans corbeille, elle reste en boîte de réception, marquée lue.
- **Aucun port, aucun DNS, aucune page publique** dans la version gratuite.

Le défi part **du compte de l'utilisateur**, avec le même mot de passe d'application :

| Boîte reliée par | Envoi du défi |
|---|---|
| IMAP | SMTP du même fournisseur (tableau § 11.3) |
| Gmail (API) | `messages.send` ; la portée `gmail.modify` déjà demandée le permet |
| Microsoft (Graph) | `sendMail`, **seulement** si la case « Autoriser aussi l'envoi (Mail.Send) » a été cochée à la liaison. Sinon, aucun défi (`envoi_non_autorise`) et le message reste en attente. |

### 11.2 Garde-fous (anti-rétrodiffusion, anti-boucle)

| Cas | Effet |
|---|---|
| Expéditeur en liste blanche du défi ou du nettoyeur, authentification pas en échec | passe |
| Domaine d'une marque connue (`etc/courrier-marques.json`) **et** authentification alignée | passe |
| Domaine de la boîte elle-même : aligné / non aligné | passe / en attente **sans défi** (pas de boucle) |
| Liste de diffusion (`List-Id`, `List-Post`, `Precedence: bulk/list/junk`), `Auto-Submitted` ≠ `no`, `X-Autoreply`, `Return-Path: <>`, adresse « noreply / mailer-daemon / bounce… » | **jamais de défi**. Réglage « automatiques » : laissés en boîte de réception (défaut, pour ne pas bloquer codes et confirmations), ou en attente sans défi |
| Réponse de défi invalide (mauvais code, expéditeur non authentifié, délai dépassé) | en attente, **jamais de défi en retour** |
| Non authentifié, ou DMARC en échec (usurpation) | en attente **sans défi** : jamais de défi vers une adresse usurpée |
| Rangé ou signalé par le filtre anti-arnaque (ex. le faux Doctolib venu d'une boîte .cl piratée, pourtant « DMARC pass ») | arnaques / en attente, **sans défi** |
| Expéditeur « toujours refusé » | rangé dans « Arnaques », sans défi |

Autres garde-fous :

- **Plafonds réglables** :
  - **1 défi par expéditeur par période** (24 h par défaut ; un 2e message rejoint le défi en cours) ;
  - **10 par heure**, **30 par jour**.
  - Au-delà : en attente, avec la mention « plafond atteint ».
- **Défi lui-même** : `Auto-Submitted: auto-replied` (RFC 3834), `X-Auto-Response-Suppress: All`, `In-Reply-To` vers le message d'origine. Il est envoyé **à l'adresse From** (alignée), jamais à `Reply-To`.
- **Un défi réussi ne libère pas** ce qui a été mis de côté pour une raison grave : usurpation de cette adresse, message douteux, réponse invalide. Seul l'utilisateur peut le faire.
- **Messages libérés** : ils réapparaissent « nouveaux » (nouvel UID IMAP, nouvel identifiant Graph). Ils sont reconnus (`liberes`) et jamais remis en attente.

### 11.3 Serveurs SMTP (documentation officielle seulement, relevée le 07/12/2026)

| Domaines | Serveur | Source |
|---|---|---|
| gmail.com, googlemail.com | smtp.gmail.com 465 SSL (587 STARTTLS) | developers.google.com/workspace/gmail/imap/imap-smtp |
| yahoo.* , ymail.com | smtp.mail.yahoo.com 465 SSL | help.yahoo.com SLN4075 |
| icloud.com, me.com, mac.com | smtp.mail.me.com 587 STARTTLS, identifiant = **adresse complète** | support.apple.com 102525 |
| free.fr | smtp.free.fr 587 STARTTLS | assistance.free.fr/articles/609 |
| gmx.com | mail.gmx.com 587 STARTTLS | support.gmx.com/pop-imap/imap/server.html |
| aol.com | smtp.aol.com 465 SSL | help.aol.com |

**Orange, SFR, La Poste, web.de et gmx.net ne sont pas dans la table** : à cette date, ils ne sont confirmés que par des forums. L'utilisateur saisit alors son serveur SMTP (page « Boîtes mail », mode avancé, opération `defi_smtp`, code à 6 chiffres).

Côté connexion :
- TLS vérifié (STARTTLS obligatoire sur 587, jamais d'identifiants en clair) ;
- même contrôle d'hôte que l'IMAP : jamais le pare-feu lui-même ni le lien local.

**Gmail en IMAP** : `mx.google.com` est cru pour l'en-tête Authentication-Results (`AUTHSERV_IMAP`), comme pour l'API.

### 11.4 Liste blanche automatique (empreintes salées seulement)

Elle est construite à l'activation, puis refaite chaque semaine (bouton « Reconstruire maintenant »). Ses sources :

- **destinataires** (To / Cc / Bcc) du dossier **Envoyés** des 12 derniers mois : dossier trouvé par l'attribut SPECIAL-USE `\Sent` (RFC 6154), en-têtes seulement, 3 000 messages au plus. Les **copies de nos propres défis** (objet `[IA-N …]`, `Auto-Submitted`, `X-IANPF-Defi`) sont ignorées : Gmail garde une copie des envois SMTP ;
- **contacts** : Google People (`contacts.readonly`) ou Graph (`Contacts.Read`), **seulement si cette portée a été accordée**. Elle n'est pas demandée par défaut, donc les contacts sont ignorés ;
- **expéditeurs déjà lus** (`\Seen`, 12 mois), sauf ceux que le nettoyeur a déjà signalés ou rangés, et sauf les « noreply » ;
- **services connus** : les domaines de `etc/courrier-marques.json`, à condition que l'authentification soit alignée (vérifiée à chaque message) ;
- **ajouts à la main**, **défis réussis**, et la liste « ce n'était pas une arnaque » du nettoyeur.

Modifiable en un clic :
- sur un message en attente : « Libérer », « Toujours accepter », « Toujours refuser » ;
- sur une source : « Retirer cette source » ;
- par adresse ou @domaine : « Ajouter », « Retirer », « Toujours refuser ».

Ajouter ou reconstruire **affaiblit** le filtre : ces deux actions exigent le code à 6 chiffres.

### 11.5 Observation, libération, résumé

- **Mode « activé »** : chaque boîte passe d'abord **7 jours en observation**. Rien n'est déplacé ni envoyé, et la page montre ce qui **aurait** été mis en attente et à qui un défi **aurait** été envoyé (ou pourquoi pas). Le mode « observation seulement » observe sans fin.
- **Libération automatique** après N jours (0 à 60, **0 = jamais**, par défaut).
- **Résumé quotidien** dans l'interface. Par courriel s'il est demandé (désactivé par défaut) : envoyé **à la boîte elle-même**, par son propre compte, jamais à une autre adresse ; il liste la date et l'adresse de chaque message en attente.

### 11.6 Interface et service d'actions

**Page « Boîtes mail »** :
- section « Défi humain », visible quand le mode n'est pas « désactivé », ou en mode avancé ;
- liste « En attente » et liste « Observation », avec leurs boutons ;
- en mode avancé : liste blanche, serveur SMTP par boîte IMAP, réglages.

**Langues** : les 24 langues de l'UE (`ui/langues/courrier/<code>.json`, 105 clés en plus, textes du courriel de défi compris).

**Opérations de l'action root `courrier`** (revalidées par `ianpf_courrier_defi.valider`) :

| Opération | Code à 6 chiffres | Contenu |
|---|---|---|
| `defi_etat` | non | état |
| `defi_reglages` | **oui** | mode, plafonds, libération, signature, automatiques, résumé, lien |
| `defi_smtp` | **oui** | serveur d'envoi d'une boîte IMAP |
| `defi_liste` | **oui** pour `ajouter` et `reconstruire` ; non pour `retirer`, `refuser`, `vider_source` | liste blanche |
| `defi_decision` | non | « Libérer », « Toujours accepter », « Toujours refuser » sur un message |

Microsoft : champ `envoi` (« oui ») de `ajouter_oauth`, qui ajoute la portée `Mail.Send`. Les conditions de code sont aussi dans `ianpf_action.SENSIBLES["courrier"]` (contrôle avant toute validation) et sont vérifiées par `banc/essai-elevation.py`.

### 11.7 RGPD

| Rubrique | Contenu |
|---|---|
| Finalité | Protéger le titulaire de la boîte des courriels non sollicités, en vérifiant qu'un expéditeur inconnu est une personne qui répond |
| Base légale | Intérêt légitime du titulaire (art. 6.1.f), qui active le mode lui-même. Boîte professionnelle : intérêt légitime de l'employeur, avec information des salariés (`docs/RGPD-MODELE-CLIENT.md`, § 2.4 et § 4.4) |
| Données | **Liste blanche et liste noire** : empreintes salées seulement (`defi.json`). **Message en attente** : adresse de l'expéditeur et Message-ID **chiffrés** (AES-256-GCM, coffre du service), domaine tronqué, date, état ; **jamais** l'objet ni le contenu. **Code du défi** : empreinte HMAC seulement. **Plafonds** : horodatages et empreintes |
| Destinataires | L'expéditeur inconnu authentifié, et lui seul : il reçoit **un** courriel envoyé **par la boîte de l'utilisateur**, via son propre fournisseur. **Aucun tiers** dans la version gratuite |
| Durée | Entrées en attente et adresses chiffrées : effacées dès la décision, et **30 jours au plus** (le message reste dans le dossier). Liste blanche : jusqu'au retrait ou à « Retirer cette source » |
| Transparence | Page « Ce qui est envoyé » : chaque envoi y est noté (serveur, taille, statut), **jamais le destinataire** |
| Personnes | Le texte du défi est sobre, sans lien, signé du nom choisi par l'utilisateur. Il dit que c'est un message automatique du filtre de l'utilisateur. L'expéditeur n'a rien à installer ni à créer |

### 11.8 Variante « lien Je confirme » (service facultatif) : spécification de l'API portail

Le client est écrit côté pare-feu (`portail_jeton`, `portail_confirmes`, `https_portail`). Il est **inactif** tant que :
- `ROUTE_PORTAIL_PUBLIEE` vaut `False` ;
- `COURRIER_DEFI_PORTAIL_URL` et la clé de site (credential systemd `courrier-defi-portail`) ne sont pas remis au service.

**Rien n'est posé en production.**

- **Principe.** Le pare-feu tire un jeton aléatoire de 192 bits. Le **lien** `https://<portail>/confirmer/<jeton>` part dans le défi, sous le texte de réponse, qui reste valable. Le portail ne reçoit que **l'empreinte SHA-256** du jeton : aucune adresse, aucun objet, aucun contenu, aucun nom de boîte.
- **Authentification.** `Authorization: Bearer <clé de site>`. Il s'agit de la clé du site abonné, pas d'une clé de personne. TLS vérifié, aucune redirection.

API à exposer par le portail :

| Méthode et chemin | Corps | Réponse |
|---|---|---|
| `POST /api/ianpf/courrier/defi/v1/jetons` | `{"v": 1, "jeton_h": "<sha256 hex>", "expire": <epoch ≤ maintenant + 7 j>, "langue": "<code UE>"}` | `201` (créé) ; `409` (déjà là) ; `401` / `403` (clé invalide ou abonnement inactif) ; `429` (plus de 500 jetons par heure et par site) |
| `GET /confirmer/<jeton>` (page publique) | — | page dans la langue indiquée, **bouton** « Je confirme » (aucune confirmation sur simple ouverture, car les scanners de liens ouvrent tout) |
| `POST /confirmer/<jeton>` | jeton anti-CSRF de la page | le portail calcule `sha256(jeton)` et marque « confirmé » si non expiré. Réponse identique que le jeton existe ou non (pas d'oracle). Limite par IP |
| `POST /api/ianpf/courrier/defi/v1/confirmes` | `{"v": 1, "jetons_h": [≤ 500 empreintes]}` | `200 {"confirmes": [empreintes confirmées parmi celles-ci]}`. Une empreinte rendue est **effacée** du portail |

Conservation côté portail : empreinte, site, échéance, langue et confirmé (oui/non). Tout est effacé à l'échéance, 7 jours au plus. Pas de journal d'IP au-delà de la limite de débit (24 h).

**Côté pare-feu**, un jeton confirmé libère l'expéditeur comme une réponse au défi, et l'expéditeur entre en liste blanche. Une vérification reste nécessaire avant d'activer la route : le lien ne doit pas permettre de libérer un message **usurpé** (le défi ne part jamais vers un expéditeur non authentifié, donc seul le vrai expéditeur reçoit le lien).

### 11.9 Fichiers

| Fichier | Rôle |
|---|---|
| `agent/ianpf_courrier_defi.py` | classement, défi, adaptateurs IMAP / Gmail / Graph, SMTP, plafonds, liste blanche, entretien, client portail, opérations de l'interface |
| `agent/ianpf_courrier.py` | crochets : `traiter()` (après l'analyse anti-arnaque), `boucle_compte()` (entretien), `OPS` / `valider_requete` / `executer`, état ; portée Graph `Mail.Send` facultative ; portées accordées notées (`portees`) |
| `agent/ianpf_courrier_serveurs.py` | `SERVEURS_SMTP`, `serveur_smtp()`, `AUTHSERV_IMAP` |
| `agent/ianpf_action.py` | conditions « sensible » des opérations `defi_*` |
| `ui/modules/courrier.py`, `ui/gabarits/courrier.html`, `courrier_compte.html`, `courrier_envoye.html` | routes `/courrier/defi/{reglages,decision,liste,smtp}`, section « Défi humain », case Microsoft « envoi », « Ce qui est envoyé » |
| `banc/courrier-essais/faux_smtp.py` | faux serveur SMTP d'essai (TLS, garde sans relayer) |
| `banc/courrier-essais/fabriquer.py` | `fabriquer_defi()`, `reponse_defi()`, options `--defi` et `--reponse` |

### 11.10 Essais et ce qui reste à prouver

**Local** (`python banc/essai-courrier.py` → **166 réussis sur 166**, dont L1-L51 ; L51 : purge 30 jours même défi désactivé) :
- vrai `BoiteImap` sur un **faux serveur IMAP en TLS** (SPECIAL-USE, MOVE, COPYUID) ;
- vrai envoi SMTP sur le **faux serveur SMTP en TLS** ;
- défi désactivé par défaut ; observation sans action ;
- liste blanche depuis « Envoyés », copie d'ancien défi ignorée ;
- inconnu authentifié : en attente, puis 1 défi (expéditeur = la boîte, code, `Auto-Submitted`, sans lien) ;
- usurpé et non authentifié : aucun défi ; contact : passe ; liste / noreply / automatique : aucun défi ; faux Doctolib : arnaques, aucun défi ;
- 2e message : rattaché ; mauvais code ou fausse réponse : rien n'est libéré ;
- bonne réponse : libéré, réponse dans la corbeille, liste blanche ; pas remis en attente ensuite ;
- plafonds (heure, jour, expéditeur) ;
- langue : `Content-Language`, texte, ou FR + EN ;
- domaine propre : aucun défi ;
- boutons Libérer / Accepter / Refuser ; libération après N jours ; résumé à la boîte elle-même ;
- rien en clair ; « Ce qui est envoyé » sans destinataire ;
- portail inactif, et simulé : empreinte seulement ;
- validation ; opérations sensibles ; `Mail.Send` facultatif ; table SMTP ;
- adaptateurs Gmail / Graph simulés ;
- section de la page dans les 24 langues.

Aussi :
- `banc/essai-cles-brutes.py` : OK ;
- essai navigateur réel (Chrome, `banc/essai-navigateur.py --filtre courrier`, serveur `banc/apercu-essai.py` neuf) : **102 réussis sur 102**, 0 rejet à tort ; les 5 formulaires du défi (décision, liste, liste « ajouter » avec code, serveur SMTP avec code, réglages avec code) arrivent au service, y compris avec 2 onglets, après Ctrl+F5 et après attente.

**Sur le banc** (`banc/preuve-courrier.sh`, D1-D12) : Dovecot de test avec `Sent` / `Trash` en SPECIAL-USE, et faux SMTP dans rp-srv (10.99.0.30:465).

**Non prouvé :**
1. Banc D1-D12 : les blocs `namespace inbox { mailbox Sent { special_use … } }` de Dovecot 2.3 et 2.4, validés par `doveconf` au lancement.
2. **Vrais fournisseurs** :
   - Gmail SMTP avec mot de passe d'application ;
   - copie automatique dans « Envoyés » (ignorée par la liste) ;
   - en-tête `mx.google.com` en IMAP ;
   - iCloud (identifiant SMTP complet), Yahoo, Free, GMX, AOL.
3. **Gmail API** (`messages.send`, `trash`, recherche `in:sent`) et **Graph** (`sendMail` en MIME, `deleteditems`, `Mail.Send` accordée) avec de vrais comptes.
4. **Délivrabilité du défi** : un défi envoyé par la boîte de l'utilisateur peut tomber dans les indésirables du destinataire. À mesurer.
5. **Microsoft 365 d'entreprise** : `Mail.Send` peut exiger l'accord d'un administrateur.
6. **Charge** : construction de la liste sur une boîte de 50 000 messages (plafond de 3 000 en-têtes par source, à mesurer sur Celeron).
7. **Route du portail** (§ 11.8) : à construire et à faire auditer, puis passer `ROUTE_PORTAIL_PUBLIEE` à `True`.
