# Matériel du pare-feu — minimum MESURÉ

IA-N Pare-feu n'impose **aucun modèle de processeur**. Il tourne sur n'importe quel **PC x86-64** qui a au
moins **2 ports réseau** (Internet + réseau local). Ce document dit ce qui a été **mesuré**, comment, et ce qui ne
l'a **pas** été. Mesures du 8 décembre 2026 (débit refait le même jour après correction du goulet, § 4).

## 1. En bref

| | Minimum mesuré | Remarque |
|---|---|---|
| Processeur | **2 cœurs x86-64, génération 2010 ou plus récente** | mesuré sur Xeon L5639 (2010, 2,13 GHz, sans AVX), limité à 1, 2, 4, 6, 12 et 24 cœurs logiques |
| Mémoire | **4 Go** sans le nettoyeur mail ; **8 Go** avec | 2,6 Go utilisés au total (tout actif, au repos) ; 2,9 Go avec 13 catégories web ; chaque fil d'inspection ≈ 6 Mo |
| Disque | 32 Go conseillés (estimation) | données IA-N mesurées ≈ 0,6 Go (règles Suricata 133 Mo, bases ClamAV 108 Mo, listes et état 237 Mo, Rspamd 85 Mo…) + le système ; + un disque dédié aux sauvegardes intouchables (facultatif) |
| Ports réseau | **2** (Internet + local) ; 4 ou 8 pour séparer des zones | les cartes sont détectées seules |
| Débit **inspecté en entier** (Suricata IPS, ET Open complet, 100 % des paquets) | **≈ 0,12 Gb/s par cœur de 2010**, et il **monte avec les cœurs** : 0,25 Gb/s (2 cœurs), 0,50 (4), 0,72 (6), 0,90 (12 cœurs logiques), **1,42 Gb/s (24 cœurs logiques)** | § 4.2 ; TCP et HTTP en clair, trames ≤ 1 500 octets, 72 couples d'adresses |
| Trafic chiffré (HTTPS, SSH) | poignée de main inspectée, puis **contourné** : 2,4 Gb/s mesurés dès 1 cœur (limite du générateur du banc, pas du pare-feu) | § 4.3 : liste blanche, ce qui n'est pas vu, preuves |
| Latence ajoutée | **≈ +0,2 ms** hors charge | 116 ms (2 cœurs) à 198 ms (24 cœurs) quand l'inspection est saturée |
| Démarrage | **≈ 23 s** jusqu'à l'inspection effective (≈ 50 s au tout premier démarrage) | chargement des 53 699 règles ET Open + maison ; cache Hyperscan (corrigé le 08/12) |

**Phrase honnête** : « 2 cœurs x86-64 de 2010 ou plus récents, 4 Go de mémoire (8 Go avec le nettoyeur mail),
2 ports réseau. Un cœur de 2010 inspecte en entier environ 0,12 Gb/s, et le débit inspecté monte avec le nombre de
cœurs (1,4 Gb/s mesuré sur un serveur de 2010 à 24 cœurs logiques). Le trafic chiffré (HTTPS, SSH) n'est inspecté
que pendant sa poignée de main, puis il passe sans être renvoyé à l'inspection. Au-delà de la capacité
d'inspection, ou si Suricata s'arrête, le trafic passe SANS inspection de contenu (réglage d'origine depuis le
10/12/2026 ; le filtrage reste actif). L'option « inspection stricte » le ralentit ou le coupe à la place. »

**Mini-PC Core i5 récent à 2 ports 2,5 G : ESTIMATION, non mesurée** (§ 4.5) : **≈ 1 à 1,2 Gb/s inspectés en
entier**, plus le trafic chiffré contourné. Le seuil « ≥ 1 Gb/s inspecté » est donc **probable** mais pas prouvé
sur ce matériel : il l'est sur le Xeon de 2010 avec 12 cœurs physiques (24 logiques).

## 2. Profils conseillés

| Profil | Ports | Débit Internet | Matériel conseillé | Statut |
|---|---|---|---|---|
| **Petit bureau** | 2 (Internet + local) | 100 à 300 Mb/s | mini-PC i3/i5 à 2 ports 2,5 G, ou PC recyclé + carte réseau ; 8 Go | **couvert par la mesure** : 2 cœurs de 2010 = 0,25 Gb/s inspectés en entier, + le chiffré contourné ; un processeur récent fait mieux (§ 4.5) |
| **PME** | 4 (Internet, PC, caméras, serveurs) | 1 Gb/s | PC recyclé + carte 4 ports, ou mini-PC 4 ports ; **4 cœurs récents ou 8 cœurs anciens** ; 8 à 16 Go | **≥ 1 Gb/s inspecté en entier : mesuré** avec 24 cœurs logiques de 2010 (1,42 Gb/s ; 0,90 Gb/s avec 12) ; **estimé** (non mesuré) sur 4 à 6 cœurs récents. Avec ≈ 60 à 90 % de trafic HTTPS (Internet actuel), la charge réellement inspectée est bien plus faible |
| **Plus gros** | 8 (zones et VLAN) | 2,5 à 10 Gb/s | serveur 8 ports, 16 cœurs ou plus, cartes à files multiples (RSS) | **à prévoir** : 1,4 Gb/s inspecté en entier est le maximum mesuré ; au-delà, mesure à refaire sur le matériel visé |

Exemples de matériel : mini-PC Intel Core i3/i5 à 2 ports 2,5 G ; PC de bureau recyclé avec une carte
réseau 4 ports ; serveur 1U à 8 ports. Aucun n'est imposé : seuls comptent les cœurs, la mémoire et les ports.

## 3. Mémoire (mesurée)

Mémoire **PSS** (part réelle de chaque processus, pages partagées comptées une fois), services du pare-feu
seulement, sur le banc (`banc/mesure-materiel.sh`).

| Composant | Repos (défaut) | Après débit max | Lourd (13 catégories web) |
|---|---:|---:|---:|
| Suricata (ET Open complet, 53 689 règles) | 631 Mo | 655 Mo | 642 Mo |
| Unbound (DNS + catégories) | 461 Mo (250 834 domaines) | 461 Mo | **778 Mo (518 558 domaines)** |
| ClamAV (nettoyeur mail) | 960 Mo | 960 Mo | 960 Mo |
| Rspamd + Redis (nettoyeur mail) | 145 Mo | 148 Mo | 134 Mo |
| CrowdSec | 116 Mo | 125 Mo | 112 Mo |
| Services ianpf (Python : agent, interface, VPN, inventaire…) | 309 Mo | 309 Mo | 288 Mo |
| **Total services** | **2 626 Mo** | **2 662 Mo** | **2 918 Mo** |

- Sans le nettoyeur mail (ClamAV + Rspamd + Redis) : **≈ 1,5 Go**. Avec : ≈ 2,6 Go. Il faut ajouter le
  système (noyau, cache disque) : **4 Go suffisent sans le nettoyeur mail, 8 Go avec**, marge comprise.
- Catégories web : ≈ 1,2 Ko par domaine dans Unbound (mesuré : +317 Mo pour +268 000 domaines, cohérent avec
  la mesure W19 de 1 270 octets). La catégorie « adulte » (4,6 M domaines ≈ 6 Go) ne tient pas sur 8 Go : le
  Pare-feu la refuse seul (budget = 10 % de la mémoire) et le dit.
- Le **VPN** (WireGuard, noyau) ne coûte presque rien en mémoire ; ses services Python sont dans la ligne
  « services ianpf ».
- **Mémoire de Suricata selon le nombre de fils d'inspection** (mesurée, PSS) : 506 Mo (1 fil), 520 Mo (2),
  517 Mo (4), 538 Mo (6), 556 Mo (12), 596 Mo (24) : ≈ 6 Mo par fil. Le nombre de fils ne dépend donc pas de la
  mémoire. Sur une machine de 8 Go ou plus, les plafonds de Suricata (suivi des flux, réassemblage) sont relevés
  (× 2 dès 8 Go, × 4 dès 16 Go) : ce sont des **plafonds**, pas une consommation.

## 4. Processeur et débit inspecté (mesurés)

### 4.1 Le goulet trouvé (et levé)

Mesuré le 8 décembre 2026 (`perf`, `/proc/net/netfilter/nfnetlink_queue`, fils de Suricata) :

1. **Une seule file NFQUEUE, un seul fil.** La règle était `queue num 0 bypass` et Suricata lisait `-q 0` en mode
   `autofp` : **un** fil reçoit, **un** fil (« TX ») rend le verdict de **chaque** paquet. Ce fil de verdict était à
   **100 %** d'un cœur pendant que les autres cœurs attendaient : c'est le plafond de ≈ 25 000 paquets/s
   (≈ 0,2 Gb/s) quel que soit le nombre de cœurs. `perf` : 86 % de son temps dans `nfq_set_verdict` → noyau
   (réinjection du paquet, suite du pont, sortie) — le verdict porte toute la suite du trajet du paquet.
2. **Pourquoi l'essai « 4 files » de la veille n'avait rien donné** : (a) l'option `fanout` de nft répartit selon
   le **cœur** qui traite le paquet, pas selon la connexion : sur le banc, les générateurs tournaient sur les cœurs
   impairs, donc seules les files 1 et 3 (sur 4) recevaient du trafic, et les deux sens d'une connexion pouvaient
   tomber dans deux files différentes (mauvais pour le suivi des flux par Suricata) ; (b) un seul PC vers une seule
   adresse : sans `fanout`, le noyau répartit par **couple d'adresses IP** (hachage symétrique), donc un seul couple
   = une seule file ; (c) Suricata restait en `autofp`, avec ses fils de réception et de verdict uniques par file.
3. **Le « fail-open » cachait la saturation.** Avec `nfq.fail-open=yes`, un paquet qui arrive file pleine passe
   **sans inspection**, sans aucun compteur (le noyau ne le compte nulle part). Mesuré avec l'ancienne configuration
   sous un trafic réaliste (72 connexions, 72 couples d'adresses, 20 s, deux fois) : **1,7 à 1,9 Gb/s traversent
   le pont, mais 97 % des paquets ne sont PAS inspectés** (4,2 millions de paquets visés par la file, 104 000 lus
   par Suricata). La conclusion de la mesure précédente (« le débit mesuré est bien du débit inspecté ») ne valait
   que pour quelques connexions ; elle était fausse dès que la file débordait. Résultats bruts :
   `${IANPF_PREUVES:-/var/lib/ianpf-banc/preuves}/debit-mesure/avant2-resultat.txt`.

**Ce qui a changé** (code : `bin/ianpf-suricata-files`, `bin/ianpf-suricata-conf`, `bin/ianpf-pare-feu`,
`bin/ianpf-reseau`, unité `ianpf-suricata` et `ianpf-inspection-garde` dans `install.sh`) :

| Avant | Maintenant | Pourquoi |
|---|---|---|
| 1 file (`queue num 0`), Suricata `-q 0` | **N files** (`queue num 0-(N-1) bypass`, Suricata `-q 0 … -q N-1`), N = cœurs logiques en ligne (32 au plus ; réglage `SURICATA_FILES`) ; **une seule source** pour nft et Suricata : `ianpf-suricata-files` | le travail se répartit sur tous les cœurs |
| répartition — | **hachage symétrique des adresses** (pas `fanout`) | les deux sens d'une connexion dans la même file ; indépendant du cœur |
| `runmode autofp` | **`runmode workers`** | chaque fil reçoit, inspecte et rend le verdict de sa file : aucun passage de main |
| `nfq.fail-open=yes` (silencieux) | **`fail-open: no` le 08/12/2026, revenu à `yes` par défaut le 10/12/2026** | réglage d'origine : file pleine = le paquet **passe sans inspection de contenu**, pour ne pas couper Internet. Option « inspection stricte » (`fail-open: no`) : paquet **retardé ou jeté**, pertes comptées (`queue_dropped`) |
| file de 4 096 paquets | **1 024** (`max-pending-packets: 256`) | latence sous saturation divisée par 3 (2 cœurs : 376 → 116 ms), débit inchangé à ± 10 % |
| tout le trafic inspecté de bout en bout | **contournement** des seuls flux TLS et SSH **après** leur poignée de main (§ 4.3) | la suite est chiffrée : Suricata ne l'inspectait déjà plus (« track-only ») |
| aucune alerte | **garde `ianpf-inspection-garde`** chaque minute : file visée sans lecteur > 3 min → alerte critique ; files pleines et figées 20 s → Suricata relancé + alerte ; paquets jetés file pleine → alerte « inspection saturée » (1 fois par heure) | jamais de dégradation silencieuse |

Inchangé : si Suricata est **arrêté** (redémarrage ~50 s, panne), le drapeau `bypass` de nft laisse passer le trafic
sans inspection pour ne jamais couper le réseau — c'est voulu, et c'est maintenant **signalé** par la garde
au-delà de 3 minutes (preuve G2 de `banc/preuve-contournement.sh`).

### 4.2 Débit inspecté en entier, par nombre de cœurs (mesuré)

**Méthode** (`banc/mesure-debit.sh`, résultats bruts `${IANPF_PREUVES:-/var/lib/ianpf-banc/preuves}/debit-mesure/debit.txt`) : 3 PC du banc
(`rp-pc`, `rp-pc2`, `rp-pc3`) vers 24 adresses « Internet » ajoutées temporairement à `rp-net` = **72 couples
d'adresses**, une connexion par couple, 20 s par essai ; **délestages TSO/GSO coupés** sur les générateurs (trames
≤ 1 500 octets, comme sur un vrai câble) ; Suricata cantonné à N cœurs logiques pairs (nœud NUMA 0 ; jusqu'à 6 :
des cœurs physiques distincts ; 12 = ces 6 cœurs et leurs jumeaux « hyperthreading » ; 24 = toute la machine,
générateurs compris) avec N files ; générateurs sur les cœurs impairs. Règles ET Open complètes + règles maison
(53 699 signatures), configuration livrée. « Inspecté en entier » = protocole que la liste blanche ne contourne
pas : TCP inconnu (données aléatoires) et HTTP en clair, **100 % des paquets** passés par Suricata (colonne
« files lues » = N/N à chaque essai ; mesure faite avec `fail-open: no`, donc sans passage non inspecté).

| Cœurs logiques (files) | TCP inconnu | HTTP en clair | Paquets inspectés/s | Petits paquets UDP 200 o (reçus/s) | Mémoire Suricata |
|---|---:|---:|---:|---:|---:|
| 1 | 0,12 Gb/s | 0,12 Gb/s | 14 600 | 37 000 | 506 Mo |
| 2 | 0,25 Gb/s | 0,25 Gb/s | 29 000 | 77 000 | 520 Mo |
| 4 | 0,50 Gb/s | 0,50 Gb/s | 55 000 à 59 000 | 120 000 | 517 Mo |
| 6 | 0,72 Gb/s | 0,71 Gb/s | 79 000 à 85 000 | 153 000 (= tout ce qu'envoie le générateur) | 538 Mo |
| 12 (6 cœurs × 2) | 0,90 Gb/s | 0,88 Gb/s | 101 000 à 106 000 | 150 000 (générateur) | 556 Mo |
| 24 (toute la machine, réglage livré) | **1,42 Gb/s** | **1,38 Gb/s** | 156 000 à 161 000 | 106 000 (générateur) | 596 Mo |
| 24, délestages actifs (paquets de 64 Ko avant la file) | 1,59 Gb/s | — | 172 000 | — | — |

- **Linéaire jusqu'à 6 cœurs physiques : ≈ 0,12 Gb/s (≈ 14 000 paquets/s) par cœur de 2010.** Les jumeaux
  « hyperthreading » apportent ≈ + 25 % (6 → 12) ; à 24 cœurs, Suricata partage la machine avec les générateurs.
- **≥ 1 Gb/s inspecté en entier : atteint** sur le R610 (2 × Xeon L5639) avec la configuration livrée
  (1,38 à 1,42 Gb/s), 0,9 Gb/s avec 12 cœurs logiques.
- Petits paquets (UDP de 200 octets, débit maximal) : ≈ 37 000 paquets/s par cœur ; au-delà de 6 cœurs, c'est le
  générateur du banc qui plafonne. Les paquets en trop sont **jetés** file pleine (comptés), jamais passés.
- Avant correction, sur le même trafic : 0,2 Gb/s réellement inspectés quel que soit le nombre de cœurs, le reste
  passant sans inspection (§ 4.1).

**Mélange** (en même temps : 72 TCP inconnus + 72 HTTP + 72 HTTPS + 24 flux UDP de 200 o à 1 000 paquets/s) :

| Cœurs | TCP inconnu | HTTP | HTTPS (contourné) | UDP reçus / envoyés | Total | Part des octets contournés |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 0,00 | 0,03 | 1,76 | 22 100 / 24 000 /s | 1,8 Gb/s | 95 % |
| 2 | 0,02 | 0,14 | 1,77 | 23 100 / 24 000 /s | 1,9 Gb/s | 88 % |
| 4 | 0,21 | 0,22 | 1,64 | 23 800 / 24 000 /s | 2,1 Gb/s | 77 % |
| 6 | 0,39 | 0,30 | 1,65 | 23 900 / 24 000 /s | 2,3 Gb/s | 69 % |
| 12 | 0,44 | 0,45 | 1,56 | 23 900 / 24 000 /s | 2,5 Gb/s | 62 % |
| 24 | 0,61 | 0,49 | 1,28 | 23 900 / 24 000 /s | 2,4 Gb/s | 53 % |

Lecture : quand l'inspection est saturée, les flux inspectés se partagent ce qui reste (les TCP inconnus, qui
envoient sans arrêt, s'effacent devant HTTP sur 1 et 2 cœurs) ; le chiffré contourné, lui, ne coûte presque rien
(Suricata : 0,01 cœur pour 2,4 Gb/s d'HTTPS). Le débit HTTPS est limité par le **générateur** du banc (chiffrement en
Python), pas par le pare-feu.

### 4.3 Contournement : ce qui est inspecté, ce qui ne l'est pas, et pourquoi

Principe : **le début de chaque connexion est toujours inspecté.** Une connexion n'est contournée que si Suricata
lui-même la déclare terminée pour l'inspection, et seulement pour les protocoles de la **liste blanche** ci-dessous.
Il pose alors un repère sur le verdict (`nfq.bypass-mark 0x8000`) ; nftables le retient dans la connexion (chaîne
`contournement`, priorité 15 : `ct mark |= 0x8000`) et les paquets suivants de **cette** connexion ne sont plus
envoyés à Suricata (chaîne `inspection`, priorité 10 : `ct mark & 0x8000 → accept`). Le repère est posé par le
noyau à la demande de Suricata, jamais lu depuis le réseau : un paquet ne peut pas « demander » à être contourné.

**Liste blanche** (réglage `CONTOURNEMENT=oui`, défaut ; `non` = tout est inspecté de bout en bout) :

| Contourné | À partir de quand | Ce que Suricata voit encore | Ce qu'il ne voit plus | Pourquoi c'est acceptable |
|---|---|---|---|---|
| **TLS** (HTTPS, IMAPS, SMTPS, tout port où Suricata reconnaît TLS ; mesuré : preuves W1, D3) | fin de la poignée de main (mesuré : ≈ 4 Kio vus par connexion) | toute la poignée de main : nom du serveur (SNI), certificat (TLS 1.2), empreintes JA3/JA4, versions, anomalies du début | la suite chiffrée | elle est chiffrée : sans contournement, Suricata ne l'inspectait déjà plus (mode « track-only » par défaut : plus d'inspection du contenu) ; on perd seulement le suivi des anomalies du protocole TLS après la poignée de main et les mots-clés `tls.*` sur les messages suivants (renégociation) |
| **SSH** | fin de l'échange de clés | version, algorithmes, empreinte HASSH, anomalies du début | la suite chiffrée | même raison : chiffré, déjà non inspecté (« track-only » par défaut). Réglé, **non mesuré** sur le banc (pas de serveur SSH d'essai) |

**Pas contourné** (inspecté de bout en bout, à dessein) :

| Protocole | Pourquoi on ne le contourne pas |
|---|---|
| **HTTP en clair** | **mesuré** : une signature placée **après 2 Mio** d'une réponse HTTP est **vue** sans contournement (alerte 2100498, preuve D2) ; un contournement après 1 Mio (essayé ce jour : 22 Gb/s) la ferait manquer. Coût refusé. |
| TCP de protocole inconnu, UDP, ICMP | rien ne garantit qu'il n'y a plus rien à voir ; ce sont aussi les canaux préférés des logiciels malveillants « maison » |
| **SMB** (partages) | l'agent anti-rançon a besoin de **toutes** les opérations sur fichiers (renommages, notes de rançon) pendant toute la session |
| QUIC (HTTP/3, UDP 443) | Suricata n'a pas de réglage « chiffré → contourné » pour QUIC : inspecté, coût modéré (le navigateur retombe souvent sur TCP/TLS) |

**Profondeur de réassemblage (audit du chemin de filtrage, 08/12/2026, M5).** Les règles *applicatives* (HTTP, SMTP,
FTP… en clair) ne voient que la partie réassemblée de chaque sens d'une connexion : défaut de Suricata **1 Mio**. Une
attaque placée après un envoi de 3 Mio dans la même connexion persistante passait (les signatures de type paquet,
comme 2100498 de D2, ne sont pas concernées). Réglage généré par `bin/ianpf-suricata-conf` selon la mémoire :

| Mémoire | `stream.reassembly.depth` | Effet |
|---|---|---|
| ≥ 15 Go | 0 (sans limite, sous les plafonds `memcap`) | toute la connexion en clair est vue par les règles applicatives (preuve D4) |
| 7,5 à 15 Go | 16 Mio par sens | les 16 premiers Mio de chaque sens |
| < 7,5 Go | 1 Mio (défaut, LIMITE connue) | au-delà : signatures de type paquet, réputation (menaces, DNS filtrant), agent anti-rançon |

**Coût mesuré de la profondeur sans limite** (banc, 24 cœurs logiques de 2010, 46 Go, `banc/mesure-debit.sh`, configuration « auto », 09/12/2026) : TCP en clair **1,19 Gb/s** (1,42 avec 1 Mio), HTTP **1,04 Gb/s** (1,38), HTTPS contourné 2,34 Gb/s (2,40, inchangé), délestage actif 1,34 Gb/s (1,59). Soit −16 % (TCP) à −25 % (HTTP) sur le trafic en clair inspecté, écart attribué à ce réglage (les autres corrections de l'audit touchent peu le chemin inspecté ; pas de mesure A/B séparée). Le seuil « ≥ 1 Gb/s inspecté en entier » reste tenu sur ce matériel ; les chiffres « 1,42 Gb/s » de ce document sont ceux d'avant ce réglage.

**Limite MÉMOIRE du réassemblage (audit résilience, 09/12/2026).** Une profondeur « sans limite » (0) ne veut pas dire
mémoire sans limite : chaque plafond est calculé selon la RAM du PC par `agent/ianpf_resilience.py`
(`limites_suricata`, appelé par `bin/ianpf-suricata-conf`), jamais fixé pour une machine précise :

| Réglage | Formule | 4 Go | 8 Go | 16 Go | 32 Go |
|---|---|---|---|---|---|
| `flow.memcap` | 2 % de la RAM, entre 128 Mio et 2 Gio | 128 Mio | 163 Mio | 327 Mio | 655 Mio |
| `stream.memcap` | 2 % de la RAM, entre 64 Mio et 2 Gio | 81 Mio | 163 Mio | 327 Mio | 655 Mio |
| `stream.reassembly.memcap` | 6 % de la RAM, entre 256 Mio et 8 Gio | 256 Mio | 491 Mio | 983 Mio | 1 966 Mio |
| `stream.reassembly.depth` | selon la RAM (tableau ci-dessus) | 1 Mio | 16 Mio | 0 | 0 |

Total au plus ≈ 10 % de la RAM pour ces trois plafonds (4 Go : ≈ 465 Mio), le reste étant laissé au système, au DNS
filtrant et à l'agent. **Quand un plafond est atteint, le comportement est FERMÉ** : `stream.memcap-policy` et
`stream.reassembly.memcap-policy` = `drop-flow` (le flux est coupé, jamais laissé passer sans inspection),
`flow.memcap-policy` et `defrag.memcap-policy` = `drop-packet`. **Et il est VISIBLE** : Suricata écrit ses compteurs
toutes les 60 s dans `/var/log/ianpf/suricata/stats.json` (aucune donnée personnelle, 2 fichiers de 20 Mo au plus) ;
l'agent les lit et, si un compteur de dépassement monte (`tcp.ssn_memcap_drop`, `tcp.segment_memcap_drop`,
`flow.memcap`, `*memcap*`, `emerg_mode_entered`…), écrit l'évènement critique « Inspection : plafond mémoire de
Suricata atteint » (au plus 1 par heure, courriel / ntfy) et l'état `/var/lib/ianpf/suricata-compteurs.json`
(mémoire utilisée, dépassements sur 24 h) pour la page d'état. Des dépassements répétés = PC trop petit pour le
trafic en clair, ou attaque par saturation : des connexions légitimes peuvent alors être coupées (échec fermé). Essai :
`banc/essai-resilience.py` (M5).

Les flux TLS et SSH ne sont pas concernés (contournés après la poignée de main). Un redémarrage de Suricata coupe les
connexions TCP en clair déjà ouvertes (« stream midstream ») ; le trafic vers et depuis la box elle-même et le DNS
intercepté ne passent pas par la file d'inspection (constats bas de l'audit, documentés ici).

**Ce que le contournement ne retire JAMAIS** (appliqué par nftables à **chaque paquet**, contourné ou non, dans des
chaînes de priorité **plus basse** que l'inspection) :

| Protection | Où | Effet sur un flux déjà contourné | Preuve |
|---|---|---|---|
| Réputation (ensemble `menaces`, listes de menaces) et bannis de l'agent | `inet ianpf filtre`, priorité 0, **avant** `ct state established accept` | coupé dès que l'adresse entre dans la liste | M1 (flux HTTPS contourné coupé en moins de 1,5 s), M2 |
| Bannis CrowdSec | box elle-même : table du videur (`ip crowdsec` / `ip6 crowdsec6`, crochet input) ; trafic qui traverse : chaîne `ianpf_transit` (crochet forward, priorité −2, source ET destination) posée dans ces tables par `ianpf-pare-feu --crowdsec` après chaque démarrage du videur, reposée par la garde si elle manque | coupé dès que l'adresse entre dans la liste | à prouver au banc |
| Quarantaines (machines isolées), garde-routage, zones, VPN fermé par défaut | `bridge ianpf entree/sortie` (−300/−200), `inet ianpf filtre` (0), `ianpf_vpn_acces` (−5) | inchangé | preuves.sh, preuve-vpn |
| Blocage par pays | table `inet ianpf_pays` (prerouting / forward, avant l'inspection) | les **nouvelles** connexions vers ou depuis un pays bloqué sont refusées, contournement ou non (règle « nouvelles connexions », comme avant) | P1, P2 |
| DNS filtrant (RPZ, catégories, interception, DoH/DoT par adresse) | Unbound + `inet ianpf filtre` | inchangé : un domaine bloqué ne se résout pas, un contournement n'y change rien | N1 |
| Attaque au **début** d'une connexion | Suricata | toujours vue : le contournement n'arrive qu'après | D1 (HTTP), D3 (TLS : nom de serveur malveillant dans la poignée de main) |

Preuves : `banc/preuve-contournement.sh` (§ 6), 18 essais.

### 4.4 Saturation, latence, alertes

- **Mesures de ce paragraphe faites avec `fail-open: no`** (option « inspection stricte »). Avec le réglage d'origine,
  une file pleine laisse passer les paquets sans inspection de contenu.
- En mode strict, au-delà de la capacité d'inspection, la file se remplit puis **jette** (compteur noyau
  `queue_dropped`) : TCP ralentit, l'UDP perd des paquets. Rien ne passe sans inspection. La garde envoie l'alerte « Inspection saturée :
  N paquets retardés puis jetés » au plus une fois par heure (journal de la box + ntfy ; le courriel ne part pas en 0.4.3).
- Latence (25 pings vers la « box Internet ») :

| Situation | Aller-retour |
|---|---|
| sans Suricata (référence, `bypass`) | 0,13 ms |
| Suricata actif, hors charge (2 ou 24 cœurs) | **0,34 ms** (≈ + 0,2 ms) |
| inspection saturée, 2 cœurs (file de 1 024) | 116 ms (max 125 ms) |
| inspection saturée, 24 cœurs | 198 ms (max 303 ms) |
| ancienne configuration (file de 4 096 + fail-open), 24 cœurs, même charge | 99 à 118 ms, max 0,7 à 1,3 s — mais 97 % des paquets passaient sans inspection |

C'est la raison de dimensionner la machine du pare-feu **au-dessus** du débit **non chiffré** attendu.

### 4.5 Core i5 récent : ESTIMATION (non mesurée)

Aucun Core i5 n'a été mesuré. Estimation à partir des mesures par cœur ci-dessus, **à confirmer** sur le
matériel réel avant toute promesse :

- Mesuré : **0,12 Gb/s par cœur physique de 2010** (Westmere 2,13 GHz), linéaire jusqu'à 6 cœurs ; HT ≈ + 25 %.
- Hypothèse de vitesse par cœur (indices publics d'un seul fil) : cœur « P » d'un i5 de 12e/13e génération
  ≈ **2,5 à 3 ×** un cœur L5639 ; cœur « E » ≈ **1,5 à 2 ×**.
- Le banc est **pessimiste** sur un point : le fil de Suricata y porte aussi la livraison du paquet au destinataire
  virtuel (≈ 60 % de son temps dans le noyau, `perf`) ; une vraie carte réseau coûte moins. Il est **optimiste** sur
  un autre : pas d'interruptions de vraies cartes, pas de limite thermique d'un mini-PC à 15 W.
- Calcul : i5-1235U / 1335U (mini-PC 2 × 2,5 G, 2 P + 8 E) : 2 × 0,12 × 2,5 + 8 × 0,12 × 1,5 ≈ **2,0 Gb/s** brut ;
  i5-12400 (6 P) : 6 × 0,12 × 2,5 × 1,25 (HT) ≈ **2,3 Gb/s** brut. **Marge de 50 %** (cartes, chaleur, autres services
  de la box) → **≈ 1 à 1,2 Gb/s inspectés en entier**, plus le trafic chiffré contourné (qui ne coûte presque rien).
- Donc : « un mini-PC i5 à 2 ports 2,5 G devrait tenir ≈ 1 Gb/s inspecté en entier » est **plausible**, et
  **large** pour un accès Internet de 1 Gb/s où la majorité du trafic est chiffrée. Pas pour 2,5 Gb/s de trafic en
  clair. **À mesurer** avant de l'écrire dans une offre.

### 4.6 Repos et démarrage

- **CPU au repos** (tout actif, 60 s) : **≈ 8 % d'un cœur au total** (Suricata 0,6 %, Rspamd 0,6 %, services ianpf
  0,7 %, le reste surtout CrowdSec et Postfix). Identique avec 13 catégories web (7,6 %). Les fils d'inspection en
  attente ne consomment rien.
- **Démarrage** (redémarrage de toute la pile, mesure du 08/12 matin) : **≈ 51 s** jusqu'à « tous actifs et
  Suricata inspecte ». Suricata seul : **≈ 47 s** sans cache ; **23 s** depuis que son cache Hyperscan est enfin
  écrit (le dossier `/var/lib/suricata/cache/sgh` appartenait à root : Suricata, sans droits root, ne pouvait pas
  l'écrire ; corrigé dans `install.sh` le 08/12). ClamAV : 18 s. Pendant ces secondes, le trafic **passe sans
  inspection** (`bypass`) : le réseau n'est jamais coupé ; au-delà de 3 minutes, la garde alerte.
- **Rechargement des règles** (chaque nuit après `suricata-update`, et après une règle validée par l'IA) : il
  **échouait** jusqu'au 08/12 (« Operation not permitted » : le signal USR2 partait d'un root privé de CAP_KILL vers
  Suricata passé sous un autre compte) ; les règles mises à jour n'étaient donc chargées qu'au redémarrage suivant.
  Corrigé (`ExecReload=+…`). Ce correctif a révélé un second défaut, corrigé aussi : les fichiers de règles maison
  et de l'IA étaient donnés sur la ligne de commande (`--set rule-files.N`), que le rechargement ne relit pas — un
  rechargement ne gardait que les règles ET Open (constaté : « 1 rule files processed », alertes maison absentes).
  Ils sont maintenant dans `suricata.yaml` (`ianpf-suricata-conf`) : rechargement à chaud vérifié avec les
  3 fichiers et une règle maison qui alerte après coup (preuve R1), sans couper l'inspection.
- **OCR du nettoyeur mail** (Tesseract, image 900 × 400, 1 cœur) : **0,5 s** par image.

## 5. Limites de la mesure (à lire)

- **Banc virtuel** : le pont relie des interfaces virtuelles (veth), pas de vraies cartes réseau. Sur ce banc, le
  verdict de Suricata porte aussi la suite du trajet du paquet jusqu'au destinataire virtuel (pile TCP comprise) :
  le coût par paquet compté au pare-feu est **plus fort** que sur une vraie carte ; en revanche les interruptions
  des cartes ne sont pas simulées.
- **Un seul processeur mesuré** (Xeon L5639, 2010, Westmere, sans AVX). Les chiffres « N cœurs » sont ce même
  processeur bridé (`AllowedCPUs` du seul service Suricata), pas d'autres machines. Le Core i5 est **estimé** (§ 4.5).
- À 24 cœurs, Suricata partage la machine avec les générateurs : le 1,42 Gb/s est un **minimum**.
- **Générateurs en Python** : l'HTTPS (≈ 2,4 Gb/s) et l'UDP (≈ 150 000 paquets/s au plus) sont limités par eux.
- **Trafic d'essai** : données aléatoires (rien ne ressemble à une signature) ; un trafic réel déclenche plus
  d'analyse applicative (HTTP, DNS, SMB…) et peut coûter plus par paquet.
- **Premières connexions** : l'essai K3 de `preuve-contournement.sh` mesure le délai avant que les premières
  connexions HTTP/HTTPS passent : **1 s** (passages isolés, juste après un redémarrage de Suricata) ; une fois
  **21 s** juste après `banc/preuves.sh` (qui arrête et relance Suricata et le DNS filtrant, et dont l'agent isole
  des PC d'essai) : cause non tranchée, à surveiller sur le premier pare-feu réel.
- Mémoire système totale (`free`) ≈ 4 Go sur le banc, mais elle inclut des outils d'essai et d'autres espaces
  réseau : seuls les chiffres PSS par service sont attribués au pare-feu.

## 6. Refaire la mesure et les preuves

```
sudo banc/mesure-debit.sh /var/lib/ianpf/mesure-debit          # ~20 min : débit par nombre de cœurs (§ 4.2)
sudo COEURS="2" SURICATA_EXTRA="--set max-pending-packets=1024" banc/mesure-debit.sh /tmp/x   # comparer un réglage
sudo banc/preuve-contournement.sh                                # 18 essais : liste blanche, attaques, menaces, pays, DNS, garde
sudo LOURD=oui banc/mesure-materiel.sh /var/lib/ianpf/mesure-materiel   # mémoire, repos, démarrage (§ 3)
```

Tous remettent tout en état à la fin (cœurs, Suricata, règle nft, adresses temporaires, délestages, pays,
menaces). Résultats bruts du 08/12/2026 : `${IANPF_PREUVES:-/var/lib/ianpf-banc/preuves}/debit-mesure/` sur le serveur du banc (débit,
ancienne configuration, comparaison des longueurs de file). L'ancien essai `banc/mesure-multifile.sh` (« 4 files »
avec `fanout`, un seul couple d'adresses) est gardé pour mémoire : il ne mesure pas une situation réaliste (§ 4.1).
