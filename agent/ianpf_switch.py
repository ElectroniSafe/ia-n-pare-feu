#!/usr/bin/env python3
# IA-N Pare-feu — OPTION : coupure du port du switch d'une machine isolée (SNMP).
#
# Quand la box isole une machine (isolement durable : indices forts ou décision de l'administrateur),
# ce module retrouve le port du switch où est branchée la machine, par son adresse matérielle
# confirmée, et met ce port à l'arrêt (IF-MIB ifAdminStatus = down). Il le rouvre quand
# l'administrateur libère la machine.
#
# Garde-fous :
#  - désactivé par défaut (SWITCH_COUPURE=oui pour l'activer) ;
#  - lancé dans un processus détaché par ianpf_commun.isoler()/liberer() : il ne peut ni retarder
#    ni faire échouer l'isolement posé par la box ;
#  - JAMAIS sur un port montant : port où plus de SWITCH_MAX_MAC_PORT adresses matérielles sont
#    apprises (défaut 3), port déclaré protégé, port où est vu un équipement protégé
#    (box, passerelle, DNS, liste blanche) ; port ambigu (machine vue sur plusieurs ports « PC ») = refus ;
#  - jamais pour un isolement limité dans le temps (indices falsifiables) ni sans adresse matérielle
#    confirmée par controle_mac() ;
#  - au plus SWITCH_MAX_PORTS ports coupés en même temps (défaut 8) ;
#  - secrets SNMP jamais en ligne de commande (visibles par « ps ») : fichier snmp.conf temporaire
#    en 600 dans /run, effacé après chaque appel ; fichiers de secrets refusés s'ils ne sont pas
#    à root et en 600 ; jamais un secret dans un journal ni un événement (seulement adresse et motif).
#  - audit SYS-4 : écriture SNMP en SNMPv3 authPriv SEULEMENT (authentification SHA ou SHA-2, chiffrement AES) ;
#    v2c, authNoPriv, MD5 et DES refusés, sauf choix explicite SWITCH_SNMP_FAIBLE=oui (alors événement critique
#    « secret lisible sur le réseau » à chaque usage) ; plus aucune communauté en clair dans ianpf.conf (fichier
#    root 600 obligatoire) ; adresse matérielle du switch épinglée (option mac= ou première réponse) et vérifiée
#    avant chaque envoi : un poste qui répond à la place du switch ne reçoit aucun secret.
#  - audit SYS-5 : coupure seulement sur un port CONFIRMÉ : deux relevés espacés de la table du switch donnant le
#    même port, aucune autre place de cette adresse matérielle dans l'historique de la dernière heure (adresse qui
#    « bouge » = usurpation possible, refus + alerte) ; jamais pour un équipement déclaré (serveurs critiques, DHCP,
#    mail, enregistreurs, postes administrateurs, passerelle, DNS, pare-feu, serveurs de la page Postes Windows,
#    zone « serveurs » de l'inventaire) ni sur un port où l'un d'eux est vu, ni sur un port déclaré protégé
#    (liaisons montantes) ni sur le port du pare-feu ; « --couper-accord IP » = coupure décidée par
#    l'administrateur pour une machine déclarée (tous les autres contrôles restent).
#  - audit SYS-6 : un port d'accès connu qui porte soudain beaucoup d'adresses = alerte critique (contournement) ;
#    entretien (--entretien, minuterie de 5 min) : relevé de l'historique, nouvel essai de coupure d'une machine
#    toujours isolée (attente croissante), réouverture manquée retentée ; nom du port revérifié avant réouverture.
#
# Commandes : net-snmp (snmpget, snmpwalk, snmpset ; paquet « snmp »), sans shell, délais bornés.
#
# Réglages (/etc/ianpf/ianpf.conf, aucun secret) :
#   SWITCH_COUPURE=non              oui = couper le port du switch d'une machine isolée
#   SWITCH_SNMP=                    switchs SNMPv2c « adresse:/fichier_root_600 » séparés par des espaces (forme
#                                   ancienne ; v2c refusé sans SWITCH_SNMP_FAIBLE=oui ; préférer switchs.conf + SNMPv3)
#   SWITCH_SNMP_FAIBLE=non          oui = accepter v2c / authNoPriv / MD5 / DES (secret lisible sur le réseau)
#   SWITCH_MAX_MAC_PORT=3           au-delà de N adresses apprises sur un port : port montant, jamais coupé
#   SWITCH_PORTS_PROTEGES=          « adresse:port,port … » ports jamais coupés : numéro de port du pont, ifIndex, ou
#                                   nom d'interface (ifName/ifDescr, ex. Gi1/0/1, 1/0/1) ; règle unique
#                                   valider_port_switch(). Une valeur illisible protège TOUT le switch (prudence).
#   SWITCH_MAX_PORTS=8              plafond de ports coupés en même temps
# Fichier /etc/ianpf/switchs.conf (root, 600), une ligne par switch :
#   10.0.0.2  v3   utilisateur=ianpf auth=SHA mdp_auth=/etc/ianpf/sw1.auth priv=AES mdp_priv=/etc/ianpf/sw1.priv proteges=24,25
#   10.0.0.3  v2c  communaute=/etc/ianpf/sw2.commu max_mac=4        (refusé sans SWITCH_SNMP_FAIBLE=oui)
#   options : port=161 niveau=authPriv|authNoPriv contexte=… proteges=… max_mac=… mac=aa:bb:cc:dd:ee:ff
#   une valeur de secret qui commence par « / » est un fichier (root, 600), sinon la valeur elle-même.
# Garde ARP du switch (bin/ianpf-pare-feu --switchs-arp) : rechargée après chaque nouvel épinglage de l'adresse
# matérielle d'un switch et quand switchs.conf change (vu à l'entretien). Échec : évènement switch.garde_arp_refus,
# jamais bloquant, et demande déposée dans IANPF_SWITCH_GARDE_DEMANDE pour le service root.
#
# Usage : ianpf_switch.py --couper IP | --couper-accord IP | --rouvrir IP | --entretien | --chercher MAC | --verifier
# Licence : GPL-3.0-or-later
import ipaddress, json, os, posixpath, re, shutil, signal, stat, subprocess, sys, tempfile, time
try:
    import fcntl
except ImportError:
    fcntl = None
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C

SWITCHS_CONF = os.environ.get("IANPF_SWITCHS", "/etc/ianpf/switchs.conf")
ETAT_SW = os.environ.get("IANPF_SWITCH_ETAT", "/var/lib/ianpf/switch-ports.json")
PARE_FEU = os.environ.get("IANPF_PARE_FEU", "/opt/ianpf/bin/ianpf-pare-feu")
GARDE_DEMANDE = os.environ.get("IANPF_SWITCH_GARDE_DEMANDE", "/var/lib/ianpf/switch-garde.demande")
VERROU_SW = os.path.join(os.path.dirname(ETAT_SW), ".verrou-switch")
TEMP_SW = "/run/ianpf-switch"
CHEMINS = ("/usr/bin", "/bin", "/usr/local/bin")

OID_SYSUPTIME = ".1.3.6.1.2.1.1.3.0"
OID_FDB_PORT = ".1.3.6.1.2.1.17.4.3.1.2"          # BRIDGE-MIB dot1dTpFdbPort.<mac>
OID_QFDB_PORT = ".1.3.6.1.2.1.17.7.1.2.2.1.2"     # Q-BRIDGE-MIB dot1qTpFdbPort.<fdbId>.<mac>
OID_BASE_IFINDEX = ".1.3.6.1.2.1.17.1.4.1.2"      # BRIDGE-MIB dot1dBasePortIfIndex.<port>
OID_ADMIN = ".1.3.6.1.2.1.2.2.1.7"                # IF-MIB ifAdminStatus.<ifIndex> : up(1) down(2)
OID_IFNAME = ".1.3.6.1.2.1.31.1.1.1.1"            # IF-MIB ifName.<ifIndex>
OID_IFDESCR = ".1.3.6.1.2.1.2.2.1.2"              # IF-MIB ifDescr.<ifIndex> (repli si ifName absent)

DELAI_REQ = 2          # secondes par requête SNMP (net-snmp -t), 1 nouvel essai
DELAI_GET = 8          # plafond d'un snmpget / snmpset
DELAI_WALK = 30        # plafond d'un snmpwalk (table des adresses d'un gros switch)
DELAI_TOTAL = 240      # plafond du processus entier (2 relevés espacés de 10 s depuis SYS-5)
ESSAIS_INTROUVABLE = 3  # la machine peut ne pas avoir parlé depuis l'expiration de la table du switch
PAUSE_INTROUVABLE = 15

RE_SECRET = re.compile(r"^[!$%&()*+,\-./0-9:;<=>?@A-Z\[\]^_`a-z{|}~]{1,128}$")   # ni espace, ni « # », ni guillemets
RE_UTIL = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
RE_NOM_PORT = re.compile(r"[^A-Za-z0-9 ._/:-]")
AUTHS = {"MD5", "SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512"}
PRIVS = {"DES", "AES", "AES-192", "AES-256"}
AUTHS_FORTS = AUTHS - {"MD5"}       # audit SYS-4 : HMAC-SHA-1 reste sûr comme code d'authentification ; MD5 refusé
PRIVS_FORTS = PRIVS - {"DES"}
PAUSE_CONFIRMATION = 10   # audit SYS-5 : secondes entre les deux relevés qui doivent donner le même port
STABLE_S = 3600           # une adresse matérielle vue sur un autre port dans l'heure : pas de coupure (usurpation ?)
RELEVE_S = 300            # entretien : relevé de l'historique au plus toutes les 5 min
HISTO_MAX = 20000         # adresses gardées dans l'historique
HISTO_GARDE = 7 * 86400
REESSAIS = (300, 900, 2700, 8100, 21600)   # attente avant un nouvel essai de coupure (5 min … 6 h)
TRANSITOIRES = {"injoignable", "introuvable", "echec_coupure", "sans_ifindex", "instable", "outils_absents", "aucun"}


# ------------------------------------------------------------------ réglages
def _entier(v, defaut, mini, maxi):
    try:
        return max(mini, min(maxi, int(str(v).strip())))
    except (TypeError, ValueError):
        return defaut


RE_PORT_SWITCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9./:_-]{0,31}", re.ASCII)
PORTS_SWITCH_MAX = 64
ILLISIBLE = "*"           # marque d'une liste de ports protégés illisible : tout le switch est protégé


def valider_port_switch(x):
    """RÈGLE UNIQUE (module, service root ianpf_action.a_switchs, page ui/modules/switchs.py) d'UN port protégé :
    numéro (« 24 ») ou nom d'interface (« Gi1/0/1 », « 1/0/1 », « ge-0/0/1 »). Lettres, chiffres et . / : _ - ;
    1 à 32 caractères, commence par une lettre ou un chiffre. Refus : espace, saut de ligne, « ; », « , », « # »,
    « = », guillemets, caractère non ASCII. Renvoie la valeur (str) ou None."""
    if not isinstance(x, str) or not RE_PORT_SWITCH.fullmatch(x):
        return None
    return x


def valider_ports_switch(texte):
    """Liste « 24, Gi1/0/1, 1/0/1 » (virgules, espaces tolérés AUTOUR des virgules seulement, 64 ports au plus).
    Renvoie la liste des ports (str) ou None si une seule valeur est refusée. Vide -> []."""
    if not isinstance(texte, str) or len(texte) > PORTS_SWITCH_MAX * 34:
        return None
    if not texte.strip(" "):
        return []
    morceaux = [m.strip(" ") for m in texte.split(",")]
    if len(morceaux) > PORTS_SWITCH_MAX or any(valider_port_switch(m) is None for m in morceaux):
        return None
    return morceaux


def _ports(texte):
    """Ports protégés lus dans la configuration : entiers (numéro de port ou ifIndex) et noms (str, minuscules).
    Liste illisible : {ILLISIBLE} (tout le switch protégé, jamais un port coupé par erreur)."""
    if not (texte or "").strip(" "):
        return set()
    liste = valider_ports_switch(texte)
    if liste is None:
        return {ILLISIBLE}
    return {int(x) if x.isdigit() and len(x) <= 6 else x.lower() for x in liste}


def _fichier_sur(chemin):
    """Un fichier de secrets doit appartenir à root et n'être ni lisible ni modifiable par d'autres."""
    try:
        st = os.stat(chemin)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077


# V-M2 (vérification de 937cc39, 17/12) : dans /etc/ianpf, un secret de switch n'est lu que sous
# /etc/ianpf/switchs/<nom> ou /etc/ianpf/<nom>.auth|.priv|.commu (forme documentée) : jamais un autre secret du
# pare-feu (code d'installation, identifiant d'abonnement, jeton ntfy…) envoyé comme communauté SNMP. Lu sans suivre
# de lien. Ailleurs (choix de l'administrateur, ex. /root/…), inchangé.
RE_CHEMIN_SECRET = re.compile(r"/etc/ianpf/(?:switchs/[A-Za-z0-9._-]{1,64}|[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}\.(?:auth|priv|commu))")


def _secret(valeur, refus):
    if valeur.startswith("/"):
        # W-B6 (vérification de 732d921, 17/12) : chemin NORMALISÉ avant le contrôle (« /etc//ianpf/… » ne contourne plus
        # la forme admise) ; W-B9 : un secret rangé ailleurs sous /etc/ianpf est refusé ; l'évènement
        # switch.conf_refusee (24 langues) nomme le fichier ET les deux formes admises
        if valeur != posixpath.normpath(valeur) or valeur.startswith("//") or ".." in valeur:
            refus.append(valeur)
            return ""
        if valeur.startswith("/etc/ianpf/") and not RE_CHEMIN_SECRET.fullmatch(valeur):
            refus.append(valeur)
            return ""
        if not _fichier_sur(valeur):
            refus.append(valeur)
            return ""
        try:
            fd = os.open(valeur, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with C.fdopen_ordinaire(fd, "r", encoding="utf-8") as f:     # W-M2 : fstat AVANT fdopen
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise OSError(22, "pas un fichier ordinaire")
                valeur = f.read(4096).strip()
        except (OSError, ValueError):
            refus.append(valeur)
            return ""
    return valeur if RE_SECRET.match(valeur) else ""


RESEAUX_SWITCH = C.RESEAUX_SWITCH   # règle commune : C.adresse_switch_permise


def _adresse_ok(a):
    """Adresse d'administration d'un switch : IPv4 privée seulement (jamais de secret SNMP vers Internet)."""
    # W-B6 (vérification de 732d921, 17/12) : LISTE FERMÉE 10/8, 172.16/12, 192.168/16 (Python dit aussi « privées »
    # 192.0.2/24, 198.18/15, 240/4, 0.0.0.0… qui partiraient vers la passerelle)
    # vérification de 1c4adb8 (17/12) : règle commune C.adresse_switch_permise (RFC 1918, lien local 169.254/16,
    # 100.64/10 seulement s'il est déclaré réseau interne de la box)
    return C.adresse_switch_permise(a)


def charger_switchs(c=None):
    """Renvoie (switchs, refus). refus = fichiers de secrets ou lignes écartés (à signaler)."""
    c = c or C.lire_conf()
    faible_ok = c.get("SWITCH_SNMP_FAIBLE", "non") == "oui"
    max_mac = _entier(c.get("SWITCH_MAX_MAC_PORT"), 3, 1, 64)
    proteges_conf = {}
    for morceau in (c.get("SWITCH_PORTS_PROTEGES", "") or "").split():
        if ":" in morceau:
            a, p = morceau.split(":", 1)
            proteges_conf.setdefault(a, set()).update(_ports(p))
    sws, refus = [], []
    # 1. SWITCH_SNMP (v2c) dans ianpf.conf. audit SYS-4 : jamais la communauté elle-même (ianpf.conf est lu par des
    # services exposés) : un fichier root 600 seulement ; et v2c seulement avec SWITCH_SNMP_FAIBLE=oui. Les refus ne
    # citent JAMAIS la valeur (ce pourrait être un secret) : l'adresse et le motif seulement.
    for n, morceau in enumerate((c.get("SWITCH_SNMP", "") or "").split(), 1):
        if ":" not in morceau:
            refus.append(f"SWITCH_SNMP (entrée {n} illisible)"); continue
        a, s = morceau.split(":", 1)
        a_txt = a[:40] if _adresse_ok(a) else f"SWITCH_SNMP (entrée {n})"
        if not s.startswith("/"):
            refus.append(f"{a_txt} : communauté en clair dans ianpf.conf refusée (fichier root 600)"); continue
        com = _secret(s, refus)
        if not _adresse_ok(a) or not com:
            refus.append(f"{a_txt} : adresse ou secret invalide"); continue
        if not faible_ok:
            refus.append(f"{a_txt} : SNMPv2c refusé (secret lisible sur le réseau ; SNMPv3 authPriv requis)"); continue
        sws.append({"adresse": a, "port": 161, "version": "2c", "communaute": com, "max_mac": max_mac,
                    "proteges": proteges_conf.get(a, set()), "faible": "v2c", "mac": ""})
    # 2. /etc/ianpf/switchs.conf (prioritaire pour une même adresse)
    if os.path.exists(SWITCHS_CONF):
        if not _fichier_sur(SWITCHS_CONF):
            refus.append(SWITCHS_CONF)
        else:
            try:
                lignes = open(SWITCHS_CONF, encoding="utf-8").read().splitlines()[:200]
            except (OSError, ValueError):
                lignes = []
            for ligne in lignes:
                ligne = ligne.split("#", 1)[0].strip()
                t = ligne.split()
                if len(t) < 2:
                    continue
                a, ver, opts = t[0], t[1].lower().lstrip("v"), {}
                for o in t[2:]:
                    if "=" in o:
                        k, v = o.split("=", 1)
                        opts[k.lower()] = v
                sw = {"adresse": a, "port": _entier(opts.get("port"), 161, 1, 65535), "version": ver,
                      "max_mac": _entier(opts.get("max_mac"), max_mac, 1, 64),
                      "proteges": _ports(opts.get("proteges")) | proteges_conf.get(a, set()),
                      "contexte": opts.get("contexte", "") if RE_UTIL.match(opts.get("contexte", "") or "") else "",
                      "mac": (opts.get("mac") or "").lower() if C.RE_MAC.match((opts.get("mac") or "").lower()) else "",
                      "faible": ""}
                a_txt = a[:40] if _adresse_ok(a) else "switchs.conf (ligne invalide)"
                if not _adresse_ok(a) or ver not in ("2c", "3"):
                    refus.append(f"{a_txt} : adresse ou version invalide"); continue
                if ver == "2c":
                    sw["communaute"] = _secret(opts.get("communaute", ""), refus)
                    if not sw["communaute"]:
                        refus.append(f"{a_txt} : communauté invalide"); continue
                    sw["faible"] = "v2c"
                else:
                    niveau = opts.get("niveau", "authPriv")
                    auth, priv = opts.get("auth", "SHA").upper(), opts.get("priv", "AES").upper()
                    sw.update(utilisateur=opts.get("utilisateur", ""), niveau=niveau, auth=auth, priv=priv,
                              mdp_auth=_secret(opts.get("mdp_auth", ""), refus),
                              mdp_priv=_secret(opts.get("mdp_priv", ""), refus) if niveau == "authPriv" else "")
                    if (not RE_UTIL.match(sw["utilisateur"]) or niveau not in ("authPriv", "authNoPriv")
                            or auth not in AUTHS or len(sw["mdp_auth"]) < 8
                            or (niveau == "authPriv" and (priv not in PRIVS or len(sw["mdp_priv"]) < 8))):
                        refus.append(f"{a_txt} : réglages SNMPv3 invalides"); continue
                    sw["faible"] = ("v3 sans chiffrement" if niveau != "authPriv" else
                                    "MD5" if auth not in AUTHS_FORTS else "DES" if priv not in PRIVS_FORTS else "")
                if sw["faible"] and not faible_ok:
                    refus.append(f"{a_txt} : {sw['faible']} refusé (secret lisible ou falsifiable sur le réseau ; "
                                 f"SNMPv3 authPriv SHA + AES requis)")
                    sws = [s for s in sws if s["adresse"] != a]
                    continue
                sws = [s for s in sws if s["adresse"] != a] + [sw]
    return sws, refus


# ------------------------------------------------------------------ SNMP (net-snmp, sans shell)
def outil(nom):
    for d in CHEMINS:
        p = os.path.join(d, nom)
        if os.access(p, os.X_OK):
            return p
    return ""


def outils_presents():
    return all(outil(n) for n in ("snmpget", "snmpwalk", "snmpset"))


def _conf_snmp(sw):
    l = ["mibs :"]   # aucune MIB chargée : tout est numérique
    if sw["version"] == "2c":
        l += ["defVersion 2c", f"defCommunity {sw['communaute']}"]
    else:
        l += ["defVersion 3", f"defSecurityName {sw['utilisateur']}", f"defSecurityLevel {sw['niveau']}",
              f"defAuthType {sw['auth']}", f"defAuthPassphrase {sw['mdp_auth']}"]
        if sw["niveau"] == "authPriv":
            l += [f"defPrivType {sw['priv']}", f"defPrivPassphrase {sw['mdp_priv']}"]
        if sw.get("contexte"):
            l += [f"defContext {sw['contexte']}"]
    return "\n".join(l) + "\n"


def _dossier_temp():
    try:
        os.makedirs(TEMP_SW, mode=0o700, exist_ok=True)
        os.chmod(TEMP_SW, 0o700)
        return TEMP_SW
    except OSError:
        return None


_AUTHENTIQUES = {}   # adresse du switch -> (bool, détail) : une vérification par processus


def recharger_garde_arp(motif):
    """D-SYS-SW-3 : recharge la garde ARP des switchs (ensembles bridge ianpf switchs_ip / switchs_arp) par
    « ianpf-pare-feu --switchs-arp ». Jamais bloquant : un échec écrit l'évènement switch.garde_arp_refus (une fois
    jusqu'au prochain succès) et dépose une demande (GARDE_DEMANDE) que le service root peut traiter. Script absent :
    rien (développement). Renvoie True si la garde est à jour."""
    if not os.path.exists(PARE_FEU):
        return True
    try:
        p = subprocess.run([PARE_FEU, "--switchs-arp"], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=60)
        ok, detail = p.returncode == 0, ((p.stderr or "") + (p.stdout or "")).strip()
        detail = detail or f"code {p.returncode}"
    except (OSError, subprocess.TimeoutExpired) as x:
        ok, detail = False, type(x).__name__
    try:
        e = charger()
        if ok:
            e.pop("garde_arp_echec", None)
            try:
                os.remove(GARDE_DEMANDE)
            except OSError:
                pass
        else:
            try:
                with open(GARDE_DEMANDE, "w", encoding="utf-8") as f:
                    f.write(motif + "\n")
            except OSError:
                pass
            if not e.get("garde_arp_echec"):
                ev("important", "box", "switch.garde_arp_refus", motif=motif,
                   detail=RE_NOM_PORT.sub("", detail.splitlines()[-1] if detail else "")[:200])
            e["garde_arp_echec"] = int(time.time())
        sauver(e)
    except (OSError, ValueError):
        pass
    return ok


def empreinte_conf():
    """Empreinte de switchs.conf (inode, taille, date) : un changement déclenche le rechargement de la garde ARP."""
    try:
        st = os.stat(SWITCHS_CONF)
        return f"{st.st_ino}:{st.st_size}:{st.st_mtime_ns}"
    except OSError:
        return ""


def switch_authentique(sw):
    """Audit SYS-4 : l'adresse d'administration du switch répond-elle avec SON adresse matérielle ? (option mac= de
    switchs.conf, sinon celle épinglée à la première réponse, gardée dans l'état). Un poste qui répond à sa place en
    ARP ne reçoit ainsi aucun secret. Adresse matérielle introuvable (switch derrière un routeur) : seule l'option mac=
    peut l'exiger ; sans elle, l'envoi est permis et rien n'est épinglé."""
    a = sw["adresse"]
    if a in _AUTHENTIQUES:
        return _AUTHENTIQUES[a]
    vue = C.mac_de(a)
    attendue = sw.get("mac", "")
    if not attendue:
        e = charger()
        attendue = (e.get("macs_switch") or {}).get(a, "")
        if not attendue and vue:
            e.setdefault("macs_switch", {})[a] = vue
            try:
                sauver(e)
            except OSError:
                pass
            attendue = vue
            recharger_garde_arp("epinglage")   # sinon la garde ARP n'est active qu'au prochain chargement du pare-feu
    if attendue and vue != attendue:
        r = (False, "adresse matérielle du switch inattendue (usurpation ARP ?)")
        ev("critique", a, "switch.usurpation_switch", switch=a, attendue=attendue, vue=vue or "aucune")
    else:
        r = (True, "")
        if sw.get("faible"):
            ev("critique", a, "switch.snmp_faible", switch=a, mode=sw["faible"])
    _AUTHENTIQUES[a] = r
    return r


def snmp(sw, nom, args, delai):
    """Exécute snmpget/snmpwalk/snmpset. Renvoie (code, sortie, erreur courte)."""
    exe = outil(nom)
    if not exe:
        return 127, "", "commande absente"
    ok, detail = switch_authentique(sw)
    if not ok:
        return 125, "", detail
    rep = tempfile.mkdtemp(prefix="ianpf-snmp-", dir=_dossier_temp())
    try:
        fd = os.open(os.path.join(rep, "snmp.conf"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(_conf_snmp(sw))
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "SNMPCONFPATH": rep, "SNMP_PERSISTENT_DIR": rep,
               "MIBDIRS": rep, "HOME": rep, "LC_ALL": "C"}
        cmd = C.dans_netns([exe, "-On", "-Oq", "-Oe", "-t", str(DELAI_REQ), "-r", "1",
                            f"udp:{sw['adresse']}:{sw['port']}", *args])
        p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=delai, errors="replace")
        err = " ".join((p.stderr or "").split())[-200:]
        return p.returncode, (p.stdout or "")[:4_000_000], err
    except subprocess.TimeoutExpired:
        return 124, "", "délai dépassé"
    except OSError as e:
        return 126, "", str(e)[:200]
    finally:
        shutil.rmtree(rep, ignore_errors=True)


def _lignes(sortie, racine):
    """Lignes « OID VALEUR » -> {suffixe (tuple d'entiers): valeur texte}, sous la racine seulement."""
    out = {}
    pref = racine + "."
    for l in sortie.splitlines():
        m = re.match(r"^(\.[0-9.]+)\s+(.*)$", l.strip())
        if m and m.group(1).startswith(pref):
            try:
                out[tuple(int(x) for x in m.group(1)[len(pref):].split("."))] = m.group(2).strip()
            except ValueError:
                pass
    return out


def _int(v):
    m = re.fullmatch(r"-?\d+", (v or "").strip())
    return int(m.group(0)) if m else None


def get(sw, oid):
    code, out, err = snmp(sw, "snmpget", [oid], DELAI_GET)
    if code != 0:
        return False, None, err or f"code {code}"
    racine, _, dernier = oid.rpartition(".")
    v = _lignes(out, racine).get((int(dernier),))
    return True, v, ""


def walk(sw, oid):
    code, out, err = snmp(sw, "snmpwalk", [oid], DELAI_WALK)
    if code != 0:
        return False, {}, err or f"code {code}"
    return True, _lignes(out, oid), ""


def mac_oid(mac):
    return ".".join(str(int(x, 16)) for x in mac.split(":"))


def table_adresses(sw):
    """{mac: numéro de port du pont} (BRIDGE-MIB, sinon Q-BRIDGE-MIB). (ok, table, détail)"""
    ok, t, err = walk(sw, OID_FDB_PORT)
    if not ok:
        return False, {}, err
    lignes = t
    if not lignes:
        ok, lignes, err = walk(sw, OID_QFDB_PORT)
        if not ok:
            return False, {}, err
    table = {}
    for suf, v in lignes.items():
        p = _int(v)
        if len(suf) >= 6 and p and p > 0 and all(0 <= x <= 255 for x in suf[-6:]):
            table[":".join(f"{x:02x}" for x in suf[-6:])] = p
    return True, table, ""


def nom_port(sw, ifindex, port):
    ok, v, _ = get(sw, f"{OID_IFNAME}.{ifindex}")
    nom = RE_NOM_PORT.sub("", (v or "").strip('"'))[:40] if ok and v and "No Such" not in v else ""
    return nom or f"{port}"


INVENTAIRE = os.environ.get("IANPF_INVENTAIRE", "/var/lib/ianpf/inventaire.json")
REGLAGES_POSTES = os.path.join(os.environ.get("IANPF_POSTES_ETC", "/etc/ianpf/postes"), "reglages.json")


def _fiches():
    try:
        d = json.load(open(INVENTAIRE, encoding="utf-8"))
        d = d.get("appareils", d) if isinstance(d, dict) else {}
        return {m: a for m, a in d.items() if C.RE_MAC.match(str(m)) and isinstance(a, dict)}
    except (OSError, ValueError, AttributeError):
        return {}


def ips_protegees(c):
    """Audit SYS-5 : adresses dont le port n'est JAMAIS coupé automatiquement : protegees() (pare-feu, passerelle,
    DNS, liste blanche) + protegees_ia() (serveurs critiques, DHCP, mail, enregistreurs, postes administrateurs) +
    serveurs de la page Postes Windows + fiches de la zone « serveurs » de l'inventaire."""
    out = {p for p in C.protegees() if C.ipv4(p)}
    try:
        out |= {i for i in C.protegees_ia(c) if C.ipv4(i)}
    except Exception:
        pass
    try:
        r = json.load(open(REGLAGES_POSTES, encoding="utf-8"))
        out |= {i for i in (r.get("serveurs") or []) if isinstance(i, str) and C.ipv4(i)}
    except (OSError, ValueError, AttributeError):
        pass
    out |= {a.get("ip") for a in _fiches().values() if a.get("zone") == "serveurs" and C.ipv4(a.get("ip") or "")}
    return out


def macs_protegees(c, prot=None):
    """Adresses matérielles des équipements protégés (ips_protegees, pare-feu, zone « serveurs »)."""
    t = C.tables_l2(c)
    prot = prot if prot is not None else ips_protegees(c)
    out = {m for i, m in t["voisins"].items() if i in prot}
    out |= {m for m, i in t["inventaire"].items() if i in prot}
    out |= {m for i, m, _ in t["liens"] if i in prot}
    if C.RE_MAC.match(t.get("brmac", "") or ""):
        out.add(t["brmac"])
    out |= {m for m in (t.get("brmacs") or ()) if C.RE_MAC.match(m or "")}
    out |= {m for m, a in _fiches().items() if a.get("zone") == "serveurs"}
    return out


def localiser(sw, mac, prot_macs, tables=None, histo=None):
    """Où est la machine sur ce switch ? Renvoie un dict ; « etat » :
    injoignable | absente | montant | acces_sature | protege | equipement | sans_ifindex | ok
    tables (dict) reçoit la table lue, pour l'historique. histo : état (ports d'accès connus, audit SYS-6)."""
    r = {"switch": sw["adresse"], "etat": "absente"}
    ok, table, err = table_adresses(sw)
    if not ok:
        r.update(etat="injoignable", detail=err); return r
    if tables is not None:
        tables[sw["adresse"]] = table
    port = table.get(mac)
    if not port:
        return r
    sur_port = {m for m, p in table.items() if p == port}
    r.update(port=port, nb_mac=len(sur_port))
    if len(sur_port) > sw["max_mac"]:
        # audit SYS-6 : un port d'ACCÈS connu (peu d'adresses jusqu'ici, et cette machine y était déjà) qui en porte
        # soudain beaucoup : la machine émet sans doute avec plusieurs adresses pour passer pour une liaison montante
        pn = ((histo or {}).get("ports_acces") or {}).get(f"{sw['adresse']}|{port}") or {}
        vu = ((histo or {}).get("vus") or {}).get(mac) or {}
        if pn and vu.get("sw") == sw["adresse"] and vu.get("port") == port:
            r["etat"] = "acces_sature"; return r
        r["etat"] = "montant"; return r
    if sur_port & prot_macs:
        r["etat"] = "equipement"; return r
    ok, v, err = get(sw, f"{OID_BASE_IFINDEX}.{port}")
    ifindex = _int(v) if ok else None
    if not ifindex or ifindex <= 0:
        r.update(etat="sans_ifindex", detail=err or "dot1dBasePortIfIndex absent"); return r
    r["ifindex"] = ifindex
    prot = sw["proteges"]
    if ILLISIBLE in prot:
        r.update(etat="protege", detail="liste de ports protégés illisible"); return r
    if port in prot or ifindex in prot:
        r["etat"] = "protege"; return r
    noms = {x for x in prot if isinstance(x, str)}
    if noms:
        # nom d'interface (ifName, sinon ifDescr) lu sur le switch pour CET ifIndex ; illisible = protégé (prudence)
        lus = set()
        for oid in (OID_IFNAME, OID_IFDESCR):
            ok, v, _e = get(sw, f"{oid}.{ifindex}")
            if ok and v and "No Such" not in v:
                lus.add(RE_NOM_PORT.sub("", v.strip().strip('"')).strip().lower()[:64])
        lus.discard("")
        if not lus:
            r.update(etat="protege", detail="nom d'interface illisible, ports protégés par nom"); return r
        if lus & noms:
            r["etat"] = "protege"; return r
    r["etat"] = "ok"
    return r


def poser_admin(sw, ifindex, valeur):
    """ifAdminStatus = valeur (1 up, 2 down), puis relecture. (ok, détail)"""
    code, _, err = snmp(sw, "snmpset", [f"{OID_ADMIN}.{ifindex}", "i", str(valeur)], DELAI_GET)
    if code != 0:
        return False, err or f"code {code}"
    ok, v, err = get(sw, f"{OID_ADMIN}.{ifindex}")
    if not ok or _int(v) != valeur:
        return False, err or f"relu {v!r}"
    return True, ""


# ------------------------------------------------------------------ état (ports coupés par la box)
def charger():
    try:
        e = json.load(open(ETAT_SW, encoding="utf-8"))
        return e if isinstance(e, dict) and isinstance(e.get("ports"), dict) else {"ports": {}}
    except (OSError, ValueError):
        return {"ports": {}}


def sauver(e):
    tmp = ETAT_SW + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(e, f, ensure_ascii=False, indent=1)
    os.replace(tmp, ETAT_SW)


class VerrouSwitch:
    def __enter__(self):
        os.makedirs(os.path.dirname(VERROU_SW), exist_ok=True)
        self.f = open(VERROU_SW, "a")
        if not C.flock_borne(self.f, C.VERROU_SECONDAIRE_S):   # Y-M1 : attente bornée
            self.f.close()
            raise C.verrou_secondaire_tenu("switchs")
        return self

    def __exit__(self, *a):
        if fcntl:
            fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def isolement_durable(ip):
    """L'isolement de « ip » est-il en cours, sans limite de durée ? Renvoie l'entrée ou None."""
    v = C.charger_etat()["isolees"].get(ip)
    if not v:
        return None
    if v.get("jusqu") and v["jusqu"] <= time.time():
        return None
    return v


def ev(gravite, machine, cle, **p):
    try:
        C.evenement(gravite, "switch", machine, cle, auteur="box", **p)
    except Exception as e:   # le journal ne doit jamais faire tomber le module
        print("journal impossible :", e, file=sys.stderr, flush=True)


# ------------------------------------------------------------------ historique des emplacements (audit SYS-5 / SYS-6)
def noter_tables(e, tables, sws, t=None):
    """Met à jour l'historique : adresse matérielle -> (switch, port, depuis, vu, avant) ; ports d'accès connus."""
    t = t or time.time()
    vus = e.setdefault("vus", {})
    acces = e.setdefault("ports_acces", {})
    maxs = {s["adresse"]: s["max_mac"] for s in sws}
    for a, table in tables.items():
        compte = {}
        for p in table.values():
            compte[p] = compte.get(p, 0) + 1
        for p, n in compte.items():
            if n <= maxs.get(a, 3):
                acces[f"{a}|{p}"] = {"t": int(t), "n": n}
        for mac, p in table.items():
            h = vus.get(mac)
            if not h or (h.get("sw"), h.get("port")) != (a, p):
                nouveau = {"sw": a, "port": p, "depuis": int(t), "vu": int(t)}
                if h:
                    nouveau["avant"] = {"sw": h.get("sw"), "port": h.get("port"), "jusqu": int(t)}
                vus[mac] = nouveau
            else:
                h["vu"] = int(t)
    for mac in [m for m, h in vus.items() if t - (h or {}).get("vu", 0) > HISTO_GARDE]:
        vus.pop(mac)
    for k in [k for k, x in acces.items() if t - (x or {}).get("t", 0) > HISTO_GARDE]:
        acces.pop(k)
    if len(vus) > HISTO_MAX:
        for mac, _h in sorted(vus.items(), key=lambda x: x[1].get("vu", 0))[:len(vus) - HISTO_MAX]:
            vus.pop(mac)


def deplacee_recemment(e, mac, sw_adr, port, t=None):
    """L'adresse matérielle a-t-elle été vue AILLEURS dans la dernière heure ? (usurpation possible). « » sinon."""
    t = t or time.time()
    h = (e.get("vus") or {}).get(mac) or {}
    av = h.get("avant") or {}
    if av and t - av.get("jusqu", 0) < STABLE_S and (av.get("sw"), av.get("port")) != (sw_adr, port):
        return f"{av.get('sw')} port {av.get('port')}"
    if h and (h.get("sw"), h.get("port")) != (sw_adr, port) and t - h.get("vu", 0) < STABLE_S:
        return f"{h.get('sw')} port {h.get('port')}"
    return ""


def _echec(ip, motif, code=1):
    """Retient le motif d'une coupure non faite (l'entretien ne retente que les motifs passagers)."""
    try:
        e = charger()
        x = e.setdefault("essais", {}).get(ip) or {}
        e["essais"][ip] = {"t": int(time.time()), "n": min(int(x.get("n", 0)) + 1, 99), "motif": motif}
        sauver(e)
    except OSError:
        pass
    return code


# ------------------------------------------------------------------ actions
def couper(ip, accord=False):
    """accord=True : coupure décidée par l'administrateur (« --couper-accord ») pour une machine déclarée ; tous les
    autres contrôles restent (port confirmé, port protégé, liaison montante, autre équipement protégé sur le port)."""
    c = C.lire_conf()
    if c.get("SWITCH_COUPURE", "non") != "oui" or not C.ipv4(ip):
        return 0
    v = isolement_durable(ip)
    if not v:
        return 0
    if v.get("jusqu"):
        ev("info", ip, "switch.limite", ip=ip); return 0
    mac = v.get("mac", "") or ""
    if not C.RE_MAC.match(mac):
        ev("important", ip, "switch.sans_mac", ip=ip); return 0
    prot_ips = ips_protegees(c)
    if ip in prot_ips and not accord:
        # audit SYS-5 : un poste qui se fait passer pour un serveur ne fait jamais couper le port du serveur
        ev("critique", ip, "switch.refus_serveur", ip=ip)
        return _echec(ip, "serveur")
    if not outils_presents():
        ev("important", ip, "switch.outils_absents"); return _echec(ip, "outils_absents")
    sws, refus = charger_switchs(c)
    for f in sorted(set(refus)):
        ev("important", ip, "switch.conf_refusee", fichier=f)
    if not sws:
        ev("important", ip, "switch.aucun", ip=ip); return _echec(ip, "aucun")
    e = charger()
    if any(x.get("switch") for x in e["ports"].get(ip, [])):
        return 0   # déjà coupé
    deja = sum(len(x) for x in e["ports"].values())
    plafond = _entier(c.get("SWITCH_MAX_PORTS"), 8, 1, 256)
    if deja >= plafond:
        ev("important", ip, "switch.plafond", ip=ip, n=plafond); return _echec(ip, "plafond")
    prot_macs = macs_protegees(c, prot_ips - ({ip} if accord else set()))
    if accord:
        prot_macs.discard(mac)
    elif mac in prot_macs:
        ev("critique", ip, "switch.refus_serveur", ip=ip)
        return _echec(ip, "serveur")
    tables = {}
    for essai in range(ESSAIS_INTROUVABLE):
        res = [localiser(sw, mac, prot_macs, tables, e) for sw in sws]
        if any(r["etat"] != "absente" for r in res) or essai == ESSAIS_INTROUVABLE - 1:
            break
        time.sleep(PAUSE_INTROUVABLE)
        if not isolement_durable(ip):
            return 0
    for r in res:
        if r["etat"] == "injoignable":
            ev("important", ip, "switch.injoignable", switch=r["switch"], detail=r.get("detail", ""))
        elif r["etat"] == "sans_ifindex":
            ev("important", ip, "switch.echec_coupure", switch=r["switch"], port=r.get("port", "?"), ip=ip,
               detail=r.get("detail", ""))
    candidats = [r for r in res if r["etat"] == "ok"]
    if not candidats:
        motifs = [r for r in res if r["etat"] in ("montant", "protege", "equipement", "acces_sature")]
        for r in motifs:
            if r["etat"] == "acces_sature":
                ev("critique", ip, "switch.contournement", switch=r["switch"], port=r["port"], ip=ip, n=r.get("nb_mac", 0))
                C.prevenir(f"{C.nom_machine(ip)} : port du switch non coupé",
                           f"La machine isolée {C.nom_machine(ip)} est sur un port d'accès qui porte soudain "
                           f"{r.get('nb_mac', 0)} adresses matérielles : elle tente sans doute d'échapper à la coupure. "
                           f"Débranchez-la ou coupez ce port à la main.")
            else:
                ev("important", ip, f"switch.refus_{r['etat']}", switch=r["switch"], port=r["port"], ip=ip,
                   n=r.get("nb_mac", 0))
        e = charger()
        noter_tables(e, tables, sws)
        sauver(e)
        if not motifs and all(r["etat"] == "absente" for r in res):
            ev("important", ip, "switch.introuvable", ip=ip)
            return _echec(ip, "introuvable")
        if motifs:
            return _echec(ip, motifs[0]["etat"])
        return _echec(ip, "injoignable")
    if len(candidats) > 1:
        ev("important", ip, "switch.ambigu", ip=ip, n=len(candidats)); return _echec(ip, "ambigu")
    r = candidats[0]
    sw = next(s for s in sws if s["adresse"] == r["switch"])
    # audit SYS-5 : port CONFIRMÉ. (1) aucune autre place de l'adresse dans l'heure (historique), (2) 2e relevé
    # identique après une pause : une adresse qui passe d'un port à l'autre (usurpation en cours) n'est jamais coupée
    ailleurs = deplacee_recemment(e, mac, sw["adresse"], r["port"])
    e = charger()
    noter_tables(e, tables, sws)
    sauver(e)
    if ailleurs:
        ev("critique", ip, "switch.refus_deplacee", switch=sw["adresse"], port=r["port"], ip=ip, ailleurs=ailleurs)
        C.prevenir(f"{C.nom_machine(ip)} : port du switch non coupé",
                   f"L'adresse matérielle de {C.nom_machine(ip)} a été vue sur deux ports du switch dans l'heure "
                   f"({ailleurs}, puis port {r['port']}) : une autre machine l'usurpe peut-être. Aucun port n'est "
                   f"coupé ; vérifiez les deux prises.")
        return _echec(ip, "deplacee")
    time.sleep(PAUSE_CONFIRMATION)
    if not isolement_durable(ip):   # libérée pendant la recherche
        return 0
    tables2 = {}
    r2 = localiser(sw, mac, prot_macs, tables2, e)
    e = charger()
    noter_tables(e, tables2, sws)
    sauver(e)
    if r2.get("etat") != "ok" or (r2.get("port"), r2.get("ifindex")) != (r["port"], r["ifindex"]):
        ev("important", ip, "switch.refus_instable", switch=sw["adresse"], port=r["port"], ip=ip,
           detail=f"{r2.get('etat')} {r2.get('port', '-')}")
        return _echec(ip, "instable")
    nom = nom_port(sw, r["ifindex"], r["port"])
    ok, detail = poser_admin(sw, r["ifindex"], 2)
    if not ok:
        ev("important", ip, "switch.echec_coupure", switch=sw["adresse"], port=nom, ip=ip, detail=detail)
        return _echec(ip, "echec_coupure")
    e = charger()
    e["ports"].setdefault(ip, []).append({"switch": sw["adresse"], "port": r["port"], "ifindex": r["ifindex"],
                                          "nom": nom, "ts": time.time(), "accord": bool(accord)})
    (e.get("essais") or {}).pop(ip, None)
    sauver(e)
    ev("critique", ip, "switch.port_coupe", switch=sw["adresse"], port=nom, ip=ip)
    return 0


def rouvrir(ip, forcer=False):
    """Rouvre les ports coupés pour « ip », sauf si la machine est de nouveau isolée."""
    e = charger()
    entrees = e["ports"].get(ip, [])
    if not entrees:
        return 0
    if isolement_durable(ip) and not forcer:
        return 0
    sws = {s["adresse"]: s for s in charger_switchs()[0]}
    restent, code = [], 0
    for x in entrees:
        sw = sws.get(x.get("switch"))
        ifindex = x.get("ifindex")
        if sw and isinstance(ifindex, int):
            ifindex, detail = _ifindex_actuel(sw, x)
            ok, detail = poser_admin(sw, ifindex, 1) if ifindex else (False, detail)
        else:
            ok, detail = False, "switch absent des réglages"
        if ok:
            ev("important", ip, "switch.port_rouvert", switch=x.get("switch"), port=x.get("nom", ifindex), ip=ip)
        else:
            restent.append(x); code = 1
            ev("critique", ip, "switch.echec_reouverture", switch=x.get("switch"), port=x.get("nom", ifindex),
               ip=ip, detail=detail)
    e = charger()
    if restent:
        e["ports"][ip] = restent
    else:
        e["ports"].pop(ip, None)
    sauver(e)
    return code


def _ifindex_actuel(sw, x):
    """Audit SYS-6 : après un redémarrage, un switch peut renuméroter ses interfaces. Avant de rouvrir, le nom du
    port mémorisé est revérifié ; s'il a changé, l'interface est recherchée par son nom. (ifindex ou None, détail)"""
    ifindex, nom = x.get("ifindex"), x.get("nom") or ""
    if not nom or nom == str(x.get("port")):
        return ifindex, ""   # nom inconnu à la coupure : ifIndex mémorisé (comportement d'avant)
    ok, v, err = get(sw, f"{OID_IFNAME}.{ifindex}")
    actuel = RE_NOM_PORT.sub("", (v or "").strip('"'))[:40] if ok and v and "No Such" not in v else ""
    if actuel == nom:
        return ifindex, ""
    ok, noms, err2 = walk(sw, OID_IFNAME)
    if not ok:
        return None, err or err2 or "switch injoignable"
    trouves = [suf[0] for suf, val in noms.items() if len(suf) == 1 and RE_NOM_PORT.sub("", val.strip('"'))[:40] == nom]
    if len(trouves) == 1:
        return trouves[0], ""
    return None, f"port « {nom} » introuvable (interfaces renumérotées ?)"


def entretien(releve=True):
    """Rouvre les ports de machines qui ne sont plus isolées (libération manquée, isolement expiré).
    Audit SYS-6 (minuterie de 5 min) : relevé de l'historique des emplacements, nouvel essai de coupure d'une machine
    toujours isolée dont la coupure a échoué pour un motif passager (attente croissante, 5 min à 6 h), premier essai
    pour une machine isolée durablement dont le crochet de coupure s'est perdu."""
    code = 0
    e = charger()
    emp = empreinte_conf()
    if emp != e.get("conf_empreinte", "") or e.get("garde_arp_echec"):
        e["conf_empreinte"] = emp
        try:
            sauver(e)
        except OSError:
            pass
        recharger_garde_arp("switchs.conf" if not e.get("garde_arp_echec") else "nouvel_essai")
    for ip in list(charger()["ports"]):
        if not isolement_durable(ip):
            code |= rouvrir(ip)
    c = C.lire_conf()
    if c.get("SWITCH_COUPURE", "non") != "oui" or not outils_presents():
        return code
    t = time.time()
    e = charger()
    if releve and t - e.get("releve_ts", 0) >= RELEVE_S:
        sws, _refus = charger_switchs(c)
        tables = {}
        for sw in sws:
            ok, table, _err = table_adresses(sw)
            if ok:
                tables[sw["adresse"]] = table
        e = charger()
        noter_tables(e, tables, sws, t)
        e["releve_ts"] = int(t)
        sauver(e)
    isolees = C.charger_etat().get("isolees", {})
    for ip, x in list((e.get("essais") or {}).items()):
        if ip not in isolees or not isolement_durable(ip):
            e = charger()
            (e.get("essais") or {}).pop(ip, None)
            sauver(e)
            continue
        if x.get("motif") not in TRANSITOIRES or any(p.get("switch") for p in e["ports"].get(ip, [])):
            continue
        attente = REESSAIS[min(max(int(x.get("n", 1)) - 1, 0), len(REESSAIS) - 1)]
        if t - x.get("t", 0) >= attente:
            code |= couper(ip)
    e = charger()
    for ip, v in isolees.items():
        if (C.ipv4(ip) and isinstance(v, dict) and not v.get("jusqu") and C.RE_MAC.match(v.get("mac", "") or "")
                and ip not in (e.get("essais") or {}) and not e["ports"].get(ip)
                and t - float(v.get("ts", t) or t) > RELEVE_S):
            code |= couper(ip)
            e = charger()
    return code


def verifier():
    sws, refus = charger_switchs()
    for f in refus:
        print(f"REFUSÉ : {f}")
    if not outils_presents():
        print("commandes SNMP absentes : installer le paquet « snmp »"); return 1
    code = 0
    for sw in sws:
        ok, v, err = get(sw, OID_SYSUPTIME)
        joignable = ok and v and "No Such" not in v
        faible = f" (FAIBLE : {sw['faible']})" if sw.get("faible") else ""
        print(f"{sw['adresse']} v{sw['version']}{faible} : {'joignable' if joignable else 'INJOIGNABLE ' + err}")
        code |= 0 if joignable else 1
    return code if sws else 1


def main(argv):
    signal.signal(signal.SIGALRM, lambda *a: sys.exit(3))
    signal.alarm(DELAI_TOTAL)
    if len(argv) < 2:
        print(__doc__ or "usage : --couper IP | --rouvrir IP | --entretien | --chercher MAC | --verifier")
        return 2
    action, arg = argv[1], (argv[2] if len(argv) > 2 else "")
    if action == "--verifier":
        return verifier()
    if action == "--chercher":
        mac = arg.lower()
        if not C.RE_MAC.match(mac):
            print("adresse matérielle invalide"); return 2
        sws, _ = charger_switchs()
        prot = macs_protegees(C.lire_conf())
        print(json.dumps([localiser(sw, mac, prot, None, charger()) for sw in sws], ensure_ascii=False))
        return 0
    if action in ("--couper", "--couper-accord", "--rouvrir") and not C.ipv4(arg):
        print("adresse IP invalide"); return 2
    with VerrouSwitch():
        code = entretien()
        if action == "--couper":
            return couper(arg) | code
        if action == "--couper-accord":
            return couper(arg, accord=True) | code
        if action == "--rouvrir":
            return rouvrir(arg) | code
        if action == "--entretien":
            return code
    print("action inconnue"); return 2


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_switch.py")
    sys.exit(main(sys.argv))
