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

### Limites de protection de la 0.4.3

Mesurées en laboratoire le 23/12/2026 (un passage par attaque) ou lues dans le code. Corrections prévues en 0.4.4, sauf mention contraire.

7. **Les règles d'intrusion signalent, elles ne coupent pas.** Une attaque grave fait bannir son auteur, mais les premières requêtes peuvent atteindre la machine visée.
8. **Essais de mot de passe SSH et balayages depuis Internet** : signalés, pas bloqués. Un port IPv4 redirigé par la box Internet reste ouvert. Pour l'accès à distance, préférer le VPN.
9. **Rançongiciel sur un partage** : l'isolement arrive après les premiers fichiers (25 sur 300). Des documents remplacés sous le même nom, sans renommage, ne sont pas détectés par la box : 300 fichiers touchés sur 300 (un passage). Un partage SMB chiffré n'est pas visible.
10. **Rançongiciel sur un PC Windows** : s'il commence par les sous-dossiers, l'agent le détecte mais ne l'arrête pas (508 fichiers).
11. **Fichier malveillant téléchargé par le web** : non contrôlé. L'antivirus de la box ne voit que le courrier.
12. **Contenu chiffré** (HTTPS) : jamais déchiffré, donc jamais inspecté. C'est un choix qui reste.
13. **Balayage du réseau par une machine interne** : alerte ; isolement seulement si une autre sorte d'indice s'y ajoute.
14. **Inspection saturée ou arrêtée** : le trafic passe sans inspection de contenu, par défaut. Le filtrage (menaces, pays, DNS, quarantaines) reste actif. Le réglage « inspection stricte » coupe à la place. Le défaut restera « Internet d'abord ».
15. **Alertes par courriel** : elles ne partent pas, et le pare-feu ne le signale pas.
16. **Passerelle mail** : l'activer dans l'interface affiche une réussite, mais la messagerie n'est pas configurée et ne reçoit rien.
17. **Bannissement trop large** : une alerte grave sur la réponse d'un site peut faire bannir l'adresse de ce site pour tout le réseau, jusqu'à 4 h (lu dans le code et la configuration).
18. **Machines d'un même commutateur, appareils reliés au Wi-Fi de la box Internet** : leur trafic ne traverse pas le pare-feu. Cette limite reste.
19. **Mise à l'écart à tort** : un petit programme sain qui lit une page web peut faire isoler son PC (vu au laboratoire, un passage). Le PC se libère dans l'interface.
20. **Debian 13** : la 0.4.3 s'y installe, mais son moteur d'inspection (Suricata) refuse sa configuration et ne démarre pas. La box n'inspecte donc rien (constaté au laboratoire le 24/12/2026). À vérifier avec `systemctl status ianpf-suricata`. Utiliser Ubuntu 26.04, ou attendre la 0.4.4.
21. **Coupure d'Internet courte (0.4.0 à 0.4.3)** : après une coupure de 10 secondes, le DNS filtrant juge ses résolveurs hors service et ne les réessaie qu'environ 15 minutes plus tard. Les noms déjà en mémoire répondent, les autres échouent (879 s mesurées au laboratoire le 25/12/2026 sur la 0.4.3 ; mêmes réglages depuis la 0.4.0). Dépannage : `sudo systemctl restart ianpf-unbound`. Correction prévue en 0.4.4.
22. **Dossiers surveillés par l'agent Windows (0.4.0 à 0.4.3)** : L'agent surveille les dossiers Documents et Bureau de chaque utilisateur (OneDrive compris) et la racine des clés USB. Un rançongiciel qui chiffre un autre dossier du PC, par exemple Téléchargements ou `C:\Compta`, n'est ni signalé ni arrêté par l'agent : 505 documents perdus sur 505 dans Téléchargements, au laboratoire, le 25/12/2026, avec une version de développement qui surveille les mêmes dossiers. **En attendant :** rangez les documents de travail dans Documents ou sur le Bureau, et gardez une sauvegarde débranchée. Même dans ces dossiers, l'arrêt n'est pas garanti. Correction prévue en 0.4.4.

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

### Protection limits of 0.4.3

Measured in a lab on 23/12/2026 (one run per attack) or read in the code. Fixes planned for 0.4.4 unless stated otherwise.

7. **Intrusion rules flag, they do not cut.** A serious attack gets its source banned, but the first requests can reach the targeted machine.
8. **SSH password attempts and scans from the Internet**: flagged, not blocked. An IPv4 port forwarded by the Internet router stays open. For remote access, prefer the VPN.
9. **Ransomware on a share**: isolation comes after the first files (25 out of 300). Documents replaced under the same name, without renaming, are not detected by the box: 300 files hit out of 300 (one run). An encrypted SMB share cannot be seen.
10. **Ransomware on a Windows PC**: if it starts with the subfolders, the agent detects it but does not stop it (508 files).
11. **Malicious file downloaded from the web**: not checked. The box's antivirus only sees email.
12. **Encrypted content** (HTTPS): never decrypted, so never inspected. This choice stays.
13. **Network scan by an internal machine**: alert; isolation only if a different kind of sign is added.
14. **Inspection saturated or stopped**: traffic passes without content inspection by default. Filtering (threats, countries, DNS, quarantines) stays active. The "strict inspection" setting cuts instead. The default will remain "Internet first".
15. **Email alerts**: they are not sent, and the firewall does not report it.
16. **Mail gateway**: turning it on in the interface shows success, but the mail server is not configured and receives nothing.
17. **Ban too broad**: a serious alert on a website's reply can get that site's address banned for the whole network, for up to 4 hours (read in the code and configuration).
18. **Machines on the same switch, devices on the Internet router's Wi-Fi**: their traffic does not cross the firewall. This limit stays.
19. **PC cut off by mistake**: a small harmless program that reads a web page can get its PC isolated (seen in the lab, one run). The PC is released in the interface.
20. **Debian 13**: 0.4.3 installs there, but its inspection engine (Suricata) rejects its configuration and does not start. The box therefore inspects nothing (seen in the lab on 24/12/2026). Check with `systemctl status ianpf-suricata`. Use Ubuntu 26.04, or wait for 0.4.4.
21. **Short Internet outage (0.4.0 to 0.4.3)**: after a 10-second outage, the filtering DNS considers its resolvers down and only retries them about 15 minutes later. Names already in memory are answered, the others fail (879 s measured in the lab on 25/12/2026 on 0.4.3; same settings since 0.4.0). Workaround: `sudo systemctl restart ianpf-unbound`. A fix is planned for 0.4.4.
22. **Folders watched by the Windows agent (0.4.0 to 0.4.3)**: The agent watches each user's Documents and Desktop folders (OneDrive included) and the root of USB sticks. Ransomware that encrypts another folder of the PC, for example Downloads or `C:\Accounts`, is neither reported nor stopped by the agent: 505 documents lost out of 505 in Downloads, in the lab, on 25/12/2026, with a development version that watches the same folders. **In the meantime:** keep work documents in Documents or on the Desktop, and keep an unplugged backup. Even in these folders, stopping the attack is not guaranteed. A fix is planned for 0.4.4.
