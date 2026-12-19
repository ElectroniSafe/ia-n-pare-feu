# Mode « postes isolés » sur un switch administrable

> IA-N Pare-feu — licence GPL-3.0-or-later

## La question

« Si les 32 PC sont sur un même switch, peuvent-ils se contaminer de PC en PC sans que le pare-feu
intervienne ? »

**Oui, tant que rien d'autre n'est fait.** Le pare-feu est un pont transparent posé **entre** le switch
des PC et le reste (Internet, serveurs, caméras). Le trafic d'un PC vers un autre PC du même switch
est commuté par le switch lui-même : il n'arrive jamais au pare-feu. Il ne le voit pas et ne peut pas
le bloquer. Il verra en revanche le PC infecté dès qu'il touchera un serveur placé sur un autre
port du pare-feu, un appât, ou Internet, et il l'isolera alors.

Pour couper la contamination PC ↔ PC, deux parades :

1. **Le mode « postes isolés » du switch** (ce document) : le switch lui-même refuse de faire passer
   le trafic d'un port PC vers un autre port PC.
2. **Le Pare-feu Windows de chaque poste** (voir [ISOLEMENT-POSTES.md](ISOLEMENT-POSTES.md)).

Les deux se cumulent. Le mode du switch protège aussi ce qui n'est pas un PC Windows (imprimantes de
bureau, NAS personnel, objets connectés branchés sur un port PC).

## Principe

Chaque port PC est déclaré « isolé » (ou « protégé ») : il ne peut parler **qu'aux ports non isolés**,
en pratique le **port montant** vers le pare-feu. Deux ports isolés ne se parlent jamais, même dans le
même VLAN.

```
        Internet / serveurs / caméras
                    |
           [ Pare-feu IA-N ]
                    |
           port montant (NON isolé)
        +-----------+-----------+
        |       switch PC       |
        +--+-----+-----+-----+--+
           |     |     |     |      ports PC : ISOLÉS
          PC1   PC2   PC3   ...     PC1 -> PC2 : coupé par le switch
                                     PC1 -> serveur : passe par le pare-feu (filtré, inspecté)
```

Le nom change selon les marques : *port isolation*, *protected ports*, *private VLAN edge*,
*traffic segmentation*, *port-based isolation*. **Les menus et commandes ci-dessous sont des
exemples génériques : selon le modèle et la version du micrologiciel, les intitulés diffèrent.
Toujours vérifier dans la notice du switch.**

## Avant de commencer

1. **Faire la liste des ports** : quels ports portent des PC, lesquels portent le lien montant vers
   le pare-feu, un autre switch, un serveur, une imprimante réseau, une borne Wi-Fi, un téléphone IP avec
   PC derrière.
2. **Sauvegarder la configuration** du switch (export du fichier de configuration).
3. Garder un accès d'administration au switch qui ne dépend pas d'un port qu'on va isoler (port
   console, ou poste d'administration branché sur un port **non isolé**).
4. Faire d'abord l'essai sur **deux ports** avec deux PC, puis généraliser.

Ne **jamais** isoler :

- le **port montant** vers le pare-feu (sinon plus personne ne sort) ;
- les ports vers un **autre switch** (lien inter-switch) ;
- les ports des **serveurs**, **imprimantes réseau**, **NAS**, **bornes Wi-Fi** et du **pare-feu**
  qui doivent être joints par tous les PC ;
- le port du **poste d'administration** s'il doit prendre la main sur les PC.

## Exemples par famille (génériques)

### TP-Link Omada (contrôleur) / JetStream (interface web)

- **JetStream, interface web** : *L2 FEATURES → Switching → Port Isolation* (ou *Port Isolation*
  sous *Port*). Pour chaque port PC : choisir le port, puis dans la liste « Forward Port List » ne
  cocher **que le port montant** (et les ports des serveurs/imprimantes s'ils sont sur ce switch).
  Appliquer, puis enregistrer la configuration (*Save Config*).
- **Omada** : selon la version du contrôleur, *Devices → switch → Ports → Profile / Edit* propose
  une option d'isolement de port (« Port Isolation ») ; à défaut, utiliser l'interface web du
  switch en mode autonome.
- Ligne de commande JetStream (selon modèle) :
  ```
  configure
  interface gigabitEthernet 1/0/1
    port isolation gi-forward-list 1/0/24
  ```
  (répéter pour chaque port PC ; 1/0/24 = port montant).

### Ubiquiti UniFi

- *UniFi Network → Ports* (ou *Devices → switch → Port Manager*), sélectionner les ports PC →
  activer **Port Isolation** (selon version : dans *Advanced* du profil de port). Appliquer.
- Les ports montants (vers le pare-feu, vers un autre switch UniFi) restent **sans** isolement.
- Vérifier qu'aucun profil global n'applique l'isolement à tous les ports (« All »).

### Cisco Business (CBS / Catalyst 1000-1300) et Catalyst (IOS / IOS-XE)

- **Catalyst, ligne de commande** : un port « protected » ne parle pas aux autres ports « protected »
  du même switch.
  ```
  configure terminal
  interface range GigabitEthernet1/0/1 - 22
    switchport protected
  end
  write memory
  ```
  Le port montant (ex. Gi1/0/24) ne reçoit **pas** `switchport protected`.
- **Cisco Business, interface web** : selon modèle, *Port Management → Port Settings → Protected
  Port* (cocher pour chaque port PC), ou *Security → Port Security / Protected Ports*.
- Sur les Catalyst, `switchport protected` ne vaut que **dans un même switch** : entre deux switchs,
  utiliser les *private VLAN* (selon modèle et licence) ou isoler aussi sur le second switch.

### HPE Aruba Instant On / ProCurve (Aruba OS-S)

- **Aruba Instant On** (application ou portail) : selon version, *Switch → Ports → Port Isolation*
  ou option d'isolement dans les paramètres du réseau filaire. Laisser le port montant non isolé.
- **ProCurve / Aruba OS-S, ligne de commande** : selon modèle, la fonction s'appelle
  *source-port filtering* ou *port isolation* :
  ```
  configure
  filter source-port 1-22 drop 1-22
  write memory
  ```
  (les ports 1 à 22 ne peuvent plus envoyer vers les ports 1 à 22 ; le port 24 reste libre).
  Certaines séries proposent aussi `port-isolation` (voir notice).

### Netgear (Smart / Managed, interface web)

- Selon gamme : *Security → Traffic Control → Protected Ports* (cocher les ports PC dans un groupe
  « protégé ») ou *Switching → Ports → Port Isolation / Traffic Segmentation*.
- Sur les modèles Insight : *Devices → switch → Ports → Port Isolation*, selon version.
- Laisser le port montant hors du groupe protégé ; enregistrer la configuration.

## Conséquences, à expliquer au client

- **Les PC ne se voient plus entre eux** :
  - le partage d'une imprimante **branchée en USB sur un PC** ne marche plus pour les autres PC
    (brancher l'imprimante sur le réseau, sur un port **non isolé**, ou passer par un serveur
    d'impression) ;
  - la **découverte réseau** (« Réseau » dans l'explorateur) ne montre plus les autres PC ;
  - les partages de dossiers **de PC à PC** et la prise en main à distance d'un PC par un autre
    sont coupés (sauf depuis un poste d'administration branché sur un port **non isolé**) ;
  - les logiciels qui se parlent de PC à PC (certains logiciels de caisse, jeux en réseau local,
    transfert local de mises à jour Windows « Optimisation de la distribution » en mode LAN) ne
    fonctionnent plus en direct.
- **Les serveurs, imprimantes réseau, NAS, bornes Wi-Fi et le pare-feu** doivent être sur des ports
  **non isolés** (ou derrière un autre port du pare-feu) : ils restent joignables par tous.
- **Wi-Fi** : faire l'équivalent côté borne (« isolement des clients » / *client isolation*) pour
  les postes sans fil.
- **Téléphones IP avec PC derrière** : le port reste un port PC (isolé) ; vérifier que la téléphonie
  parle bien à son serveur (port non isolé) et pas de téléphone à téléphone en direct (selon système).

## Et la charge du pare-feu ?

**Aucune charge en plus.** En mode transparent :

- le trafic **PC → serveur** passe déjà par le pare-feu si les serveurs sont sur un autre port du pare-feu
  (c'est la configuration recommandée) : rien ne change ;
- le trafic **PC ↔ PC** n'est pas renvoyé vers le pare-feu : il est **simplement coupé** par le switch.
  Le switch ne « remonte » pas ce trafic vers le port montant, il le jette.

Le pare-feu n'a donc pas plus de trafic à inspecter ; il n'a même plus besoin de voir le PC ↔ PC,
puisque celui-ci n'existe plus.

## Vérifier

1. Depuis PC1 : `ping <adresse de PC2>` doit **échouer** (sauf si PC2 est sur un port non isolé).
2. Depuis PC1 : `ping <adresse du pare-feu>` et l'accès aux partages du serveur doivent **réussir**.
3. Depuis PC1 : Internet doit fonctionner.
4. Depuis le poste d'administration (port non isolé) : prise en main de PC1 possible.

## En complément : coupure automatique du port par le pare-feu (option)

Quand le pare-feu isole une machine (rançongiciel, appât touché), il peut aussi, en option, **couper le
port du switch** de cette machine par SNMP, puis le rouvrir quand l'administrateur la libère. Voir
`agent/ianpf_switch.py` et les réglages `SWITCH_*` (désactivé par défaut). Le port montant n'est
jamais coupé.
