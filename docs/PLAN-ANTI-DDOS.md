# Plan anti-DDoS du portail ElectroniSafe (IA-N Pare-feu)

Rédigé le 07/12/2026. **Rien n'est activé** : les décisions, les comptes et les paiements reviennent à
l'éditeur. Le portail en production est géré par une autre session et **n'a pas été touché**.

## 0. Le principe : le pare-feu ne dépend pas de nos serveurs

Ce plan protège le **portail**, pas la protection des clients. Un pare-feu IA-N protège exactement
pareil quand le portail est en panne, saturé ou attaqué. Le banc l'a prouvé (`banc/preuve-resilience.sh`) :

- **Mises à jour :** le code vient de GitHub Releases, puis Codeberg et des miroirs, jamais du portail.
- **Listes de menaces :** elles viennent directement des sources communautaires (ET Open, CrowdSec, ClamAV,
  abuse.ch, HaGeZi, liste DROP des réseaux détournés).
- **Ce qui attend pendant une panne du portail :** seules les options de l'abonnement (console
  multi-sites, sauvegarde de configuration par le portail, alertes du portail sur le téléphone)
  attendent ; les alertes locales gratuites (courriel, ntfy) continuent. La file est bornée. Les nouvelles tentatives sont
  espacées de 15 min à 6 h, avec ±20 % de hasard.

Une attaque contre le portail retarde donc des **options de l'abonnement**, jamais la **sécurité**. L'enjeu du plan :
garder le site, l'espace client et les compteurs joignables, pour un coût faible.

## 1. Ce qu'il faut protéger (charge prévisible)

| Flux | Volume attendu | Sensibilité |
|---|---|---|
| Site vitrine (electronisafe.cloud) | Pics après la presse ou GitHub (le « succès » prévu par l'éditeur) | Image publique |
| Portail client (connexion, console) | Faible, mais attaques de mots de passe | Comptes, RGPD |
| API du connecteur (`/api/v1/rapport`, alertes, sauvegardes) | 1 rapport / 15 min / pare-feu payant : 10 000 pare-feu ≈ 11 requêtes/s | Service payant |
| Compteurs anonymes (`POST /api/ianpf/stats/v1`, ~300 octets) | 1 / jour / pare-feu, étalé sur 6 h : 100 000 pare-feu ≈ 5 requêtes/s en pointe | Aucune donnée perso ; route publique sans authentification |
| Téléchargements des versions | **0 sur nos serveurs** (GitHub/Codeberg) | — |

## 2. Comparatif des protections (sources officielles, consultées le 07/12/2026)

Prix tels que publiés. HT ou TTC n'est pas toujours précisé : à revérifier au moment de payer.

| Fournisseur (siège) | Couches | Inclus / payant | Prix relevés | Limites, RGPD |
|---|---|---|---|---|
| **Hostinger VPS** (Lituanie, VPS à Paris) | Filtrage DDoS (Wanguard) + pare-feu ; couches non détaillées par Hostinger (probablement 3/4) | Inclus | — | En cas d'attaque grave, l'IP est mise en **route nulle** : le portail devient injoignable. Hostinger conseille lui-même un CDN/WAF devant |
| **Bunny.net + Shield** (Slovénie, UE) | Couche 7 (inondations HTTP, WAF, bots, limites de débit) + volumétrique | Basic gratuit, paliers payants | Shield Basic **0 $** (25 M requêtes propres/mois, 2 règles de débit) ; Advanced **9,50 $/mois** (50 M, 10 règles) ; Business **99 $/mois** ; CDN Europe **0,01 $/Go**, minimum 1 $/mois | Entreprise de l'UE. Couches 3/4 peu détaillées |
| **OVHcloud Anti-DDoS** (France) | Couches 3/4 (VAC, Edge Network Firewall) | Inclus sur tous les produits, VPS compris | — | **Pas de couche 7**. Un WAF est en *Labs* (bêta, sans prix) |
| **Scaleway** (France) | Instances : pas de protection entrante documentée ; Dedibox : anti-DDoS inclus ; Edge Services : cache + WAF | Edge payant | Edge Starter 0,99 €/mois, Pro 12,99 €, Advanced 109,99 € ; WAF « à partir de 4 €/mois » (**à vérifier** : page tarifs inaccessible, chiffres tirés d'extraits) | Edge n'accepte comme origine qu'Object Storage ou un Load Balancer, pas un VPS externe |
| **Hetzner** (Allemagne) | Couches 3/4 (réflexion DNS/NTP, UDP, SYN) | Gratuit pour tous | — | Pas de couche 7. Capacité non chiffrée |
| **Myra Security** (Allemagne) | Couches 3 à 7, WAF, bots, CDN | Payant | **Sur devis** | Annonce ISO 27001 (IT-Grundschutz), BSI C5 Type 2 et prestataire DDoS qualifié BSI (affirmation de l'éditeur, liste BSI non vérifiée). Surdimensionné pour nous aujourd'hui |
| **Gcore** (Luxembourg, siège non vérifié) | CDN ; DDoS couches 3/4 pour réseaux propres (ASN) ; WAAP couche 7 | Payant | CDN : 1 To + 1 Md requêtes inclus, puis 0,01 €/Go et 0,75 €/M requêtes ; WAAP ~1-2 €/M requêtes (**non confirmé**) | Offre couches 3/4 sans objet pour un petit VPS |
| **Cloudflare** (États-Unis) | Couches 3/4/7, DDoS « non mesurée » sur toutes les offres, WAF | Free gratuit | Free **0 $** ; Pro **20 $/mois** (annuel) ou 25 $ ; Business **200 $/mois** | **Réserve RGPD** : entreprise américaine (transfert hors UE, cadre DPF à vérifier). Le maintien des métadonnées dans l'UE n'existe que dans l'offre Enterprise, sur devis. À n'utiliser qu'en dernier recours |

Sources :
- **Bunny :**
  - <https://bunny.net/shield/>
  - <https://bunny.net/docs/shield/pricing>
  - <https://bunny.net/pricing/cdn/>
  - <https://bunny.net/blog/three-months-of-bunny-shield-a-look-at-what-weve-launched-learned-and-just-introduced/>
- **OVHcloud :**
  - <https://www.ovhcloud.com/fr/security/anti-ddos/>
  - <https://www.ovhcloud.com/en/security/anti-ddos/>
- **Scaleway :**
  - <https://www.scaleway.com/en/pricing/network/>
  - <https://www.scaleway.com/en/docs/edge-services/reference-content/understanding-pricing/>
  - <https://www.scaleway.com/en/docs/edge-services/faq/>
  - <https://www.scaleway.com/en/docs/dedibox-network/reference-content/anti-ddos/>
- **Hetzner :** <https://www.hetzner.com/unternehmen/ddos-schutz/>
- **Myra :**
  - <https://www.myrasecurity.com/en/pricing/>
  - <https://www.myrasecurity.com/en/news/qualified-ddos-protection-myra-fulfills-37-bsi-requirements/>
- **Gcore :**
  - <https://gcore.com/pricing/cdn>
  - <https://gcore.com/pricing/security>
- **Cloudflare :**
  - <https://www.cloudflare.com/plans/network-cdn/>
  - <https://developers.cloudflare.com/waf/rate-limiting-rules/>
  - <https://developers.cloudflare.com/data-localization/metadata-boundary>
- **Hostinger :**
  - <https://www.hostinger.com/vps-hosting>
  - <https://www.hostinger.com/support/what-are-anti-ddos-events-in-hostinger-vps/>

## 3. Recommandation

**Bunny.net (CDN + Shield Advanced) devant le portail**, en gardant le VPS Hostinger. Pourquoi :

- c'est une entreprise de l'UE ;
- elle couvre la couche 7, qui manque à Hostinger, OVHcloud et Hetzner ;
- le prix est faible et prévisible ;
- il n'y a pas de transfert hors UE à justifier.

Si Bunny ne convenait pas, Myra Security (sur devis) est l'option « souveraine » haut de gamme.
Cloudflare Free reste une **roue de secours d'urgence** : il s'active en une heure. Sa réserve RGPD est
à inscrire au registre si on l'utilise.

### 3.1 Architecture cible : séparer pour pouvoir couper

| Nom | Rôle | Derrière Bunny | Coupable seul ? |
|---|---|---|---|
| `electronisafe.cloud` | Site vitrine (statique) | Oui, **mis en cache** (pages publiques servies par le CDN même si le VPS tombe) | — |
| `portail.electronisafe.cloud` | Portail client, connexion, console | Oui, sans cache, WAF + limites de débit | Non |
| `api.electronisafe.cloud` (à créer) | API du connecteur des pare-feu payants | Oui, sans cache, limites de débit | Oui : les pare-feu passent en mode dégradé, c'est prévu et prouvé |
| `stats.electronisafe.cloud` (à créer) | Compteurs anonymes seulement | Oui, limites strictes | **Oui, sans aucun effet** sur la protection ni sur le portail |

⚠️ **Le changement d'adresse doit être fait AVANT la publication sur GitHub.** Aujourd'hui, l'adresse par
défaut codée dans le pare-feu est `https://portail.electronisafe.cloud/api/ianpf/stats/v1`
(`agent/ianpf_stats.py`, `URL_DEFAUT`). Une fois des milliers de pare-feu dans la nature, on ne la change plus
qu'au rythme des mises à jour. Ordre à suivre :

1. créer `stats.electronisafe.cloud` (même service, même base) ;
2. changer `URL_DEFAUT` ;
3. publier.

Même chose pour l'adresse du connecteur, si on veut la sortir de `portail.`.

### 3.2 Origine protégée (sinon le CDN ne sert à rien)

- Sur le VPS, n'accepter les ports 80 et 443 **que depuis les adresses de Bunny** :
  - Bunny publie la liste de ses adresses de bord ;
  - on la met à jour par une tâche planifiée ;
  - on accepte aussi un en-tête secret ajouté par Bunny et vérifié par Caddy.
- Changer l'adresse IP du VPS au moment de la bascule : l'ancienne est connue publiquement (DNS
  historiques).
- SSH : seulement depuis les adresses de l'entreprise, ou derrière un VPN WireGuard.

### 3.3 Limites de débit (trois étages)

1. **Bunny Shield** (au bord, avant notre VPS) :
   - `stats.` : 60 requêtes / 10 min par IP ;
   - `portail.` connexion : 10 POST / min par IP ;
   - `api.` : 30 requêtes / min par IP ;
   - défi anti-robot automatique en cas de pic.
2. **Caddy sur le VPS** :
   - Caddy standard n'a pas de limite de débit : il faut une version construite avec le module
     `caddy-ratelimit` (`xcaddy build --with github.com/mholt/caddy-ratelimit`) ;
   - ou mettre nginx en frontal (`limit_req_zone $binary_remote_addr zone=stats:10m rate=6r/m;`
     + `limit_req zone=stats burst=20 nodelay;`, et `limit_conn` à 20 par IP) ;
   - dans les deux cas, prendre l'IP réelle dans l'en-tête de Bunny, **seulement si la connexion vient
     de Bunny** ;
   - dans tous les cas : délais courts (`read_header` 5 s, `read_body` 10 s), corps maximal 4 ko sur
     `stats.` ;
   - réponse `429` avec `Retry-After` : le pare-feu la respecte (prouvé, essai D0).
3. **Application** : ces bornes **existent déjà** sur `/api/ianpf/stats/v1`, il faut les garder :
   - 30 messages / 10 min et 5 nouveaux identifiants / 24 h par adresse ;
   - plafond de 100 000 par jour et par identifiant ;
   - dates monotones.

   Ajouter un **plafond global** de nouveaux identifiants par heure : il borne un gonflage venant de
   nombreuses adresses (botnet).

RGPD des limites par IP :

- l'adresse sert seulement en mémoire et quelques minutes (intérêt légitime : sécurité) ;
- elle n'est jamais écrite avec les compteurs ;
- journaux d'accès Bunny en mode **anonymisé** (option de Bunny) ou désactivés sur `stats.` ;
- dans Caddy, garder `skip_log` + `handle_errors` sur `/api/ianpf/*` (déjà en place) ;
- **contrat de sous-traitance (DPA) Bunny** à signer et inscrire au registre des traitements.

### 3.4 Pages publiques en cache, inscriptions en file

- Site vitrine en cache CDN (durée longue, purge à chaque publication) : un pic de visites ne touche
  pas le VPS.
- Page de téléchargement : elle **renvoie vers GitHub Releases**. Aucun fichier lourd n'est servi par
  nos serveurs.
- Inscriptions et demandes de licence en **file d'attente** :
  - le formulaire enregistre la demande et répond tout de suite (« reçu ») ;
  - un traitement en tâche de fond crée le compte et envoie le courriel, à débit borné ;
  - la preuve de travail et le défi anti-robot posés le 07/12 restent devant.
- Console et connexion : jamais en cache. Verrouillage de compte et 2FA déjà en place.

### 3.5 Ce que les pare-feu font déjà pour ne pas nous écraser (prouvé sur le banc)

- **Compteurs :**
  - 1 envoi par jour, à une heure tirée au hasard dans une plage de 6 h ;
  - 20 s au plus par envoi ;
  - en cas d'échec : 2 nouvelles tentatives seulement, après 10-30 min puis 1-2 h tirées au hasard ;
  - abandon jusqu'au lendemain ;
  - pas d'insistance sur un refus `4xx`.
- **Connecteur :**
  - après un échec : 15 min, 30 min, 1 h… jusqu'à 6 h, ±20 % de hasard ;
  - `Retry-After` respecté ;
  - alertes et sauvegardes suspendues pendant la panne ;
  - file bornée : 1 h, 20 alertes.
- **Effet :** même si 100 % des pare-feu perdent le portail en même temps, ils reviennent étalés et de
  moins en moins souvent. Il n'y a pas de « troupeau » au retour du service.

## 4. Coût mensuel estimé

| Poste | Estimation |
|---|---|
| Bunny Shield Advanced | 9,50 $ |
| Bunny CDN (site + portail, ~100 Go/mois en Europe) | ~1 $ (minimum facturé) |
| Hostinger VPS | inchangé |
| **Total ajouté** | **≈ 11 $/mois, soit environ 10 € HT** |

À partir de 50 M requêtes propres par mois, il faut compter 0,65 $ par million en plus.

**Sans couche 7 :** Shield Basic (0 $) + CDN, soit environ 1 $/mois. C'est déjà bien mieux
qu'aujourd'hui, mais il n'y a que 2 règles de débit.

## 5. Étapes de mise en œuvre (à décider et payer par l'éditeur ; rien n'est fait)

1. Sauvegarde complète du portail, avec copie sur le PC (règle du 08/11).
2. Créer un compte Bunny.net (l'éditeur), signer le DPA et l'inscrire au registre des traitements.
3. Créer les sous-domaines `stats.` et `api.` vers le même service. Changer `URL_DEFAUT` dans
   `agent/ianpf_stats.py` **avant la publication GitHub**.
4. Créer une Pull Zone Bunny par nom :
   - origine = IP du VPS ;
   - en-tête secret vers l'origine ;
   - cache seulement pour le site vitrine.
5. Activer Shield : WAF en mode « journal seulement » 48 h, puis en blocage. Poser les règles de débit
   du § 3.3.
6. Changer l'IP du VPS. Pare-feu : 80/443 seulement depuis Bunny ; SSH restreint.
7. Caddy : limites de débit (module ou nginx frontal), IP réelle prise seulement depuis Bunny,
   délais courts.
8. Bascule DNS : TTL court la veille, puis bascule.
9. Contrôle de non-régression, dans cet ordre :
   - banc du portail (75 essais) ;
   - essai de bout en bout des compteurs ;
   - `banc/preuve-resilience.sh` avec un 429 réel.
10. Mentions légales et registre : Bunny (Slovénie, UE) comme sous-traitant d'hébergement et de
    protection.
11. **Plan d'urgence écrit** pour une attaque massive :
    - couper `stats.` (effet nul sur les clients) ;
    - passer Shield en mode « défi » ;
    - en dernier recours, Cloudflare Free devant `portail.`, avec la réserve RGPD notée.
