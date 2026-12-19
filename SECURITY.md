# Sécurité — IA-N Pare-feu / Security policy

*English below.*

## Signaler une faille

Écrivez à **security@electronisafe.fr**. Merci de ne pas ouvrir de ticket public pour une faille.

Indiquez la version (fichier `VERSION`), le mode (pont ou routeur), les étapes pour reproduire et l'effet constaté. Nous accusons réception sous 5 jours ouvrés et vous tenons informé jusqu'à la correction. Nous vous créditons dans les notes de version si vous le souhaitez.

**Versions prises en charge :** seule la dernière version publiée reçoit les correctifs de sécurité.

## Signature des versions

Chaque version publiée est une archive signée en Ed25519. Le pare-feu refuse toute mise à jour dont la signature ne correspond pas à l'une des deux clés publiques livrées dans `etc/` :
- `etc/cle-versions.pem` : clé principale, empreinte SHA-256 `955f5d7c798493ef8f4f4ab570f2c8bc2df9dcbd3af9e2926128709d5b5da654` ;
- `etc/cle-versions-secours.pem` : clé de secours, empreinte SHA-256 `2a4c68fcf8d66b2ca11b806281467f0b726a1c5fdfd43c13bf39ad46436d75f6`.

Les clés privées vivent sur le serveur de l'éditeur (portail ElectroniSafe), chiffrées par la clé du serveur (systemd-creds). Elles ne sont déchiffrées qu'en mémoire, le temps d'une signature, et chaque signature est journalisée. Elles sont distinctes de la clé qui signe les licences.

- Les **étiquettes git** des versions (`v0.4.0`…) sont signées par une clé GPG distincte, `etc/cle-etiquettes-editeur.asc`, d'empreinte `FB434D1330D2090F4DFC6A4F6098CD9F21B1A258`. `install.sh --production` refuse d'installer un arbre qui n'est pas exactement une étiquette signée. Cette clé est gardée de la même façon, sur le même serveur, et a la même limite.

**Limite connue :** un attaquant qui prendrait le contrôle de ce serveur pourrait signer une version. Les deux clés sont gardées au même endroit : la clé de secours protège contre la perte de la clé principale, pas contre la compromission du serveur. Une clé de secours gardée hors ligne est prévue.

## Limites connues

Ces limites ont été relevées lors de la revue de sécurité faite avant publication. Elles sont jugées de gravité basse, ou dépendent d'une condition difficile à réunir. Elles seront traitées dans les prochaines versions.

1. **Portail de l'éditeur compromis.** Plusieurs protections reposent sur la confiance dans le portail de l'éditeur (liaison HTTPS, jeton propre à la box). Un portail compromis pourrait :
   - resservir une sauvegarde de configuration plus ancienne à une box nouvellement reliée ;
   - imposer une version plus ancienne, mais toujours signée par l'éditeur ;
   - afficher un lien de paiement trompeur dans la page Abonnement.

   Il ne peut **pas** faire installer de code non signé.
2. **Signature des licences.** Elle couvre la licence, l'offre, l'échéance et l'installation, mais pas l'état « active / suspendue ». Un portail compromis pourrait rejouer une réponse « active » pour une licence suspendue, jusqu'à l'échéance signée.
3. **Réponses du portail malformées.** Une réponse JSON très imbriquée provoque une erreur non rattrapée dans le connecteur du portail. Celui-ci redémarre, et les envois prévus à ce moment sont retardés. Rien n'est exécuté.
4. **DNS rebinding vers le réseau local.** Le résolveur de la box ne refuse pas encore les réponses DNS publiques qui pointent vers des adresses privées. Une page web pourrait ainsi joindre l'interface HTTP d'un équipement du réseau local (caméra, NAS) depuis le navigateur d'un poste. L'interface d'administration de la box n'est pas concernée.
5. **Enrôlement à la Console CrowdSec.** Pendant l'enrôlement, qui dure 1 à 2 secondes, la clé d'enrôlement figure dans la ligne de commande de `cscli`. Un compte local non administrateur de la box pourrait la voir dans `ps`. L'interface web ne la voit pas, et la box ne comporte pas de compte local ouvert aux utilisateurs.
6. **Bannissement CrowdSec sur une alerte Suricata.** Les scénarios Suricata de CrowdSec ne retiennent que des alertes TCP, ce qui écarte les paquets UDP falsifiés. Une signature de gravité maximale déclenchée par un seul paquet TCP à source falsifiée reste théoriquement possible. Elle entraînerait le bannissement temporaire de l'adresse usurpée, sans effet sur les adresses protégées de la box.

---

## Reporting a vulnerability

Email **security@electronisafe.fr**. Please do not open a public issue for a vulnerability.

Include the version (`VERSION` file), the mode (bridge or router), steps to reproduce and the observed effect. We acknowledge within 5 business days and keep you informed until the fix. We credit you in the release notes if you wish.

**Supported versions:** only the latest released version receives security fixes.

## Release signing

Every published release is an Ed25519-signed archive. The firewall refuses any update whose signature does not match one of the two public keys shipped in `etc/`:
- `etc/cle-versions.pem`: main key, SHA-256 fingerprint `955f5d7c798493ef8f4f4ab570f2c8bc2df9dcbd3af9e2926128709d5b5da654`;
- `etc/cle-versions-secours.pem`: backup key, SHA-256 fingerprint `2a4c68fcf8d66b2ca11b806281467f0b726a1c5fdfd43c13bf39ad46436d75f6`.

The private keys live on the publisher's server (ElectroniSafe portal), encrypted with the server's key (systemd-creds). They are only decrypted in memory for the duration of a signature, and every signature is logged. They are distinct from the key that signs licences.

- Release **git tags** (`v0.4.0`…) are signed by a distinct GPG key, `etc/cle-etiquettes-editeur.asc`, fingerprint `FB434D1330D2090F4DFC6A4F6098CD9F21B1A258`. `install.sh --production` refuses to install a tree that is not exactly a signed tag. This key is kept the same way, on the same server, with the same limitation.

**Known limitation:** an attacker who took control of that server could sign a release. Both keys are kept in the same place: the backup key protects against losing the main key, not against a compromise of the server. An offline backup key is planned.

## Known limitations

These limitations were found in the security review carried out before release. They are rated low, or depend on a condition that is hard to meet. They will be addressed in upcoming versions.

1. **Compromised publisher portal.** Several protections rely on trust in the publisher's portal (HTTPS link, per-box token). A compromised portal could:
   - serve an older configuration backup to a newly linked box;
   - impose an older version that is still signed by the publisher;
   - show a misleading payment link on the Subscription page.

   It **cannot** get unsigned code installed.
2. **Licence signature.** It covers the licence, offer, expiry date and installation, but not the "active / suspended" status. A compromised portal could replay an "active" answer for a suspended licence, up to the signed expiry date.
3. **Malformed portal replies.** A deeply nested JSON reply raises an uncaught error in the portal connector. The connector restarts, and sends due at that moment are delayed. Nothing is executed.
4. **DNS rebinding towards the local network.** The box resolver does not yet reject public DNS answers that point to private addresses. A web page could thus reach the HTTP interface of a local device (camera, NAS) from a workstation's browser. The box's own administration interface is not affected.
5. **CrowdSec Console enrolment.** During enrolment, which lasts 1 to 2 seconds, the enrolment key appears on the `cscli` command line. A local non-administrator account on the box could see it with `ps`. The web interface cannot see it, and the box has no local account open to users.
6. **CrowdSec ban on a Suricata alert.** CrowdSec's Suricata scenarios only take TCP alerts, which rules out spoofed UDP packets. A maximum-severity signature triggered by a single spoofed-source TCP packet remains theoretically possible. It would cause a temporary ban of the spoofed address, with no effect on the box's protected addresses.
