# IA-N Pare-feu face à Sophos XGS et Fortinet FortiGate

Ce comparatif dit **ce qu'IA-N Pare-feu égale et ce qui lui manque**. Il ne dénigre personne : Sophos XGS et Fortinet FortiGate sont des produits complets, éprouvés et soutenus par de grandes équipes.

**À lire d'abord.**
- IA-N Pare-feu 0.4.0 est un **prototype prouvé sur un banc d'essai** : batterie d'essais complète réussie (104 séries, 0 échec, le 18/12/2026, rejouée les 19 et 20/12/2026) dans un réseau virtuel isolé, après un audit de sécurité contradictoire. Il **n'est pas encore en service** chez un client.
- Les fonctions des concurrents sont décrites en termes généraux. Elles **varient selon le modèle, la version et l'abonnement choisis** ; vérifiez toujours sur le site du fabricant.
- Aucun prix de concurrent n'est donné : il dépend du modèle, du revendeur et de l'offre.

## Tableau

Légende : **oui** = présent ; **partiel** = présent avec des limites ; **non** = absent ; **selon l'offre** = dépend du modèle ou de l'abonnement.

| Fonction | IA-N Pare-feu | Sophos XGS | FortiGate | Commentaire |
|---|---|---|---|---|
| **Pare-feu à états, zones** | oui (nftables, 4 zones : Internet, PC, caméras, serveurs) | oui | oui | Équivalent pour une PME. Les caméras sont privées d'Internet par défaut. Cartes détectées seules ; 2 ports suffisent. Faux serveurs DHCP, usurpation ARP et trames STP forgées sont bloqués sur les ports internes. |
| **Mise en place sans changer d'adresse** (pont transparent) | oui | oui | oui | Chez IA-N, c'est le mode par défaut. Retour automatique en 2 min si la box Internet ne répond plus. |
| **IPS** (détection et blocage d'intrusion) | partiel (Suricata 8, règles gratuites ET Open + règles maison) | oui | oui | En 0.4.3, les règles **signalent** sans couper : l'attaquant est banni ensuite, la première requête peut passer. Les règles gratuites sont **moins fraîches** que des règles commerciales payantes. |
| **Défense collaborative** (bannir les attaquants connus) | oui (CrowdSec, bannissement 4 h) | oui (renseignement maison) | oui (renseignement maison) | Listes publiques et communautaires chez IA-N, mises à jour chaque nuit ; listes propriétaires mises à jour en continu chez les autres. |
| **Filtrage DNS des menaces** | oui (Unbound + environ 135 000 domaines) | oui | oui | Chez IA-N, le DNS est intercepté même si un PC change de résolveur. Le DNS chiffré vers l'extérieur (port 853) est bloqué, ainsi que `use-application-dns.net` et une vingtaine de serveurs DoH connus. Limite : un DoH joint directement par son adresse IP reste possible. |
| **Filtrage web par catégories** (réseaux sociaux, jeux…) | oui (listes libres UT1 de l'université Toulouse Capitole, en option) | oui | oui | Listes libres, moins fines que des bases commerciales tenues à jour en continu. |
| **Inspection TLS** (déchiffrement HTTPS) | non (choix volontaire) | oui | oui | Choix assumé : intrusif pour la vie privée (RGPD) et source de pannes d'applications. Contrepartie : IA-N ne voit pas l'intérieur des connexions chiffrées. |
| **Passerelle mail** | partiel (Postfix + Rspamd + ClamAV) | selon l'offre | selon l'offre | Prouvé sur banc : virus refusé, pièce jointe déguisée (`.pdf.exe`) refusée, usurpation DMARC refusée, relais ouvert refusé. ClamAV détecte moins qu'un moteur commercial. **En 0.4.3, l'activer dans l'interface ne suffit pas** : la messagerie n'est pas configurée. |
| **Bac à sable** des pièces jointes | non | selon l'offre | selon l'offre | Compensé en partie : les exécutables et les doubles extensions sont refusés d'office. |
| **VPN d'accès distant** | oui (WireGuard, QR code pour téléphone) | oui | oui | Pas de VPN site à site documenté chez IA-N. |
| **Anti-rançon réseau** (isoler une machine qui chiffre) | oui, **sans logiciel sur les postes** | oui avec leur protection de poste (selon l'offre) | oui avec leur protection de poste (selon l'offre) | IA-N isole sur un indice fort (renommages en masse sur un partage, appât renommé ou chiffré, échange réel avec un serveur de commande confirmé) ; les indices faibles (note de rançon, balayage, DNS de commande…) alertent, et deux sortes différentes en 10 min isolent 4 h. Garde-fous contre les faux paquets : isolement de 4 h sur une signature seule, au plus 3 isolements « faibles » à la fois, passerelle et pare-feu jamais mis en quarantaine. L'isolement arrive après les premiers fichiers (25 sur 300 en laboratoire, 0.4.3). Limite : deux PC sur le même commutateur se parlent sans passer par le pare-feu. |
| **Protection sur chaque poste** (retour arrière des fichiers) | non | selon l'offre (produit de poste séparé) | selon l'offre (produit de poste séparé) | IA-N renvoie à Defender bien réglé (guide anti-rançon fourni). |
| **Sauvegardes intouchables** | oui (partage du pare-feu, instantané en lecture seule toutes les 15 min) | non (pas leur rôle) | non (pas leur rôle) | Sophos et Fortinet ne sont pas des produits de sauvegarde. Chez IA-N : restauration en un clic et purge gelée si un chiffrement massif est vu, même lent (cumul sur 24 h). Il faut un **disque dédié**. |
| **Inventaire des appareils** | oui (fabricant, zone, nouvel appareil signalé, zone « objets », essai des mots de passe d'usine à la demande) | selon l'offre | selon l'offre | IA-N ne vérifie **pas** si le micrologiciel d'une caméra a des failles connues. |
| **Console multi-sites** | oui, avec l'abonnement facultatif (espace client) | oui (console en ligne) | oui (console en ligne ou serveur dédié, selon l'offre) | Chez IA-N, la console de l'espace client montre l'état de chaque pare-feu relié, le nom du site et le dernier rapport. Elle ne sert pas à administrer les pare-feu à distance. |
| **Mises à jour** | oui, signées, bascule A/B, retour automatique (52 s sur banc) | oui | oui | Gratuites pour tous, installées **à la main**. Automatiques seulement avec l'abonnement facultatif. Clé principale révocable et remplaçable sur ordre signé par une clé de secours gardée hors ligne. La version 0.4.0 est signée par la clé des versions. |
| **SD-WAN** (plusieurs accès Internet) | non | oui | oui | Pas prévu à ce jour. |
| **Haute disponibilité** (deux pare-feu en secours) | non | oui | oui | Si le pare-feu s'arrête, on remet un seul câble (box Internet → commutateur). Si l'inspection s'arrête, Internet continue (prouvé sur banc). |
| **Débit garanti** | non (mesuré sur banc : 0,25 Gb/s inspectés avec 2 cœurs, 1,4 Gb/s avec 24 cœurs logiques d'un serveur de 2010) | annoncé par modèle | annoncé par modèle | Le débit dépend de la machine du client : voir [MATERIEL.md](MATERIEL.md). |
| **Certification** | non | selon le modèle et la version | selon le modèle et la version | Pour IA-N, le Cyber Resilience Act imposera une évaluation par un organisme notifié avant la vente du service payant. Elle n'est pas faite. |
| **Support** | communauté (même avec l'abonnement facultatif) ; assistance à distance payante à part (bientôt) | contrat de support (selon l'offre) | contrat de support (selon l'offre) | Pas d'assistance téléphonique, pas d'engagement de délai. |
| **Surveillance humaine 24 h/24** | non | selon l'offre | selon l'offre | IA-N propose un assistant IA au choix, avec garde-fous. Il **ne remplace pas** une équipe humaine. |
| **Interface** | 24 langues de l'UE, feu tricolore, récit « Que s'est-il passé ? » | oui | oui | Interface IA-N volontairement simple ; mode avancé replié. |
| **Administration sûre** | oui (pas de mot de passe par défaut, double authentification obligatoire, fermée côté Internet) | oui | oui | L'interface tourne **sans droits root** ; les actions sensibles passent par un petit service root à liste fermée. Compte verrouillé 15 min après 10 mauvais codes à 6 chiffres. Pas encore de clé d'accès (passkey). |
| **Prix** | logiciel **gratuit** (GPL-3.0) ; abonnement facultatif : mises à jour automatiques, sauvegarde chiffrée par le portail, alertes du portail, console multi-sites (tarifs affichés dans la page Abonnement) | matériel + abonnements (selon l'offre) | matériel + abonnements (selon l'offre) | Avec IA-N, le client fournit sa propre machine. Aucune fonction de sécurité n'est payante. |

## Ce qu'on égale

- Le **pare-feu à zones** et la pose en **pont transparent**, sans changer une seule adresse.
- Le **filtrage DNS** des domaines malveillants, y compris quand un PC essaie de le contourner.
- Le **VPN** d'accès distant (WireGuard).
- L'**isolement** d'une machine qui renomme en masse les fichiers d'un partage, **sans logiciel à installer sur les postes**, après les premiers fichiers touchés.
- Une **administration sûre** : pas de mot de passe par défaut, double authentification obligatoire, rien d'ouvert côté Internet.
- Des **mises à jour signées** avec retour automatique à la version précédente.
- En plus, deux choses que ces pare-feu ne font pas eux-mêmes : les **sauvegardes intouchables** et une **interface en 24 langues** pensée pour une personne non technicienne.

## Ce qui manque vraiment

- Le **blocage dès la première requête** d'une attaque connue, l'arrêt des essais de mot de passe et des balayages venus d'Internet, le contrôle des fichiers téléchargés par le web (prévus ou étudiés pour la 0.4.4 ; détail : [SECURITY.md](../SECURITY.md)).
- Les **listes de menaces propriétaires** mises à jour en continu et les **règles IPS commerciales**.
- Le **bac à sable** des pièces jointes et l'**inspection TLS** ; le filtrage par catégories repose sur des listes libres, moins fines.
- La **protection sur chaque poste** (retour arrière des fichiers chiffrés).
- La **surveillance humaine 24 h/24** et le **support contractuel**.
- La **haute disponibilité**, le **SD-WAN** et un **débit annoncé par modèle**.
- Une **certification**.
- Surtout : **un vrai déploiement**. Tout est prouvé sur un banc, rien encore chez un client.

Dans tous les cas, la parade la plus sûre contre les rançons reste une **sauvegarde hors ligne** et **Defender bien réglé** sur chaque PC (voir le guide anti-rançon du pare-feu).
