# Schéma commun du réseau (mode routeur) — référence pour toutes les briques

Fichier : `/etc/ianpf/reseau.json` (root, 640 root:ianpf-ui). Il n'est écrit que par le service d'actions, toujours après validation. Le pare-feu, le DHCP, les règles, le VPN et l'interface le lisent.

```json
{
  "version": 1,
  "mode": "pont",                       // "pont" (transparent, défaut historique) ou "routeur"
  "wan": [                              // 1 ou 2 accès Internet (double WAN avec bascule)
    {"id": "wan1", "port": "eno1", "type": "dhcp",          // dhcp | statique | pppoe
     "adresse": "", "passerelle": "", "dns": [],
     "pppoe_utilisateur": "", "pppoe_secret": "/etc/ianpf/secrets/wan1.pppoe",   // fichier root 600
     "priorite": 1, "sonde": "9.9.9.9"}
  ],
  "zones": [                            // une zone = un port physique OU un VLAN sur un port
    {"id": "pc", "nom": "PC", "couleur": "#2563eb", "port": "eno2", "vlan": null,
     "adresse": "192.168.2.1/24",       // adresse du pare-feu dans la zone (passerelle des machines)
     "dhcp": {"actif": true, "debut": "192.168.2.100", "fin": "192.168.2.199", "bail_h": 24, "dns_local": true},
     "internet": true,                  // interrupteur « Accès Internet »
     "type": "lan"},                    // lan | cameras | serveurs | invites | dmz
    {"id": "cam", "nom": "Caméras", "couleur": "#d97706", "port": "eno3", "vlan": null,
     "adresse": "10.10.0.1/24", "dhcp": {"actif": true, "debut": "10.10.0.100", "fin": "10.10.0.199", "bail_h": 24},
     "internet": false, "type": "cameras"}
  ],
  "matrice": {                          // routage entre zones : "autorise" | "bloque" | ["service", ...]
    "pc>srv": ["fichiers", "web", "impression", "domaine", "bureau_distant"],
    "cam>srv": ["enregistreur"],
    "srv>pc": "bloque"
  }
}
```

Règles communes :
- **Identifiants** (`id`) : `[a-z][a-z0-9_]{0,15}`. Ils servent aussi de noms d'ensembles et de chaînes nftables.
- **Services nommés** : ils viennent de `/etc/ianpf/services.json`, liste d'objets réutilisables `{nom: [proto/port, …]}`, et reprennent les mots-clés existants de `PORTS_SERVEURS`.
- **Noms lisibles des machines** : `/var/lib/ianpf/noms.json` (`{adresse matérielle: nom}`), source unique.
- **Mode pont** : `zones` décrit les ports du pont (PORT_LAN, PORT_CAM, PORT_SRV), sans `adresse` ni `dhcp`. Le comportement actuel est inchangé.
- **Écriture** : pour tout changement de `reseau.json`, le pare-feu écrit d'abord une copie de l'ancien fichier, applique la nouvelle configuration, puis revient en arrière seul si le pare-feu ne joint plus sa passerelle ou l'interface en 90 s (même principe que `ianpf-activer-pont`).
- **Banc** : on n'y touche jamais `eno2` (port d'administration du serveur-1) ni au réseau du bureau. Sur le banc, les ports sont des interfaces virtuelles.
