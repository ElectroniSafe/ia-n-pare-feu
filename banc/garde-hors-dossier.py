#!/usr/bin/env python3
# IA-N Pare-feu — GARDE « HORS DOSSIER » des essais lancés en root (17/12/2026).
# Cas réel : banc/essai-maj-adapter.sh, joué en root par la porte, a posé des fichiers d'ajout dans le VRAI
# /etc/systemd/system du serveur de banc. Cet outil relève l'état de dossiers système AVANT et APRÈS un essai et
# REFUSE (code 1) si l'essai y a ajouté, modifié ou supprimé quoi que ce soit, en nommant l'essai et chaque chemin.
# Il ne corrige JAMAIS rien : aucun fichier n'est retiré, remis ou réécrit dans les dossiers relevés (détecter et
# refuser seulement ; la remise en état reste une décision humaine).
#   python3 -I banc/garde-hors-dossier.py instantane [--exceptions <f>] <sortie> <racine>...
#       une ligne par entrée : chemin, type (f d l autre absent), mode (octal), propriétaire (uid:gid), contenu
#       (sha256 d'un fichier, cible d'un lien, « - » sinon), TRACE (X-B12 : inode, nombre de liens, ctime en ns, et
#       pour un dossier son mtime en ns) ; liens jamais suivis, montages non traversés. Entrée exceptée : ni lue ni
#       empreinte (image de sauvegarde de plusieurs Go).
#   python3 -I banc/garde-hors-dossier.py comparer [--niveau trace|contenu|hors-produit] <essai> <avant> <apres> [exc]
#       0 = rien n'a changé ; 1 = changement(s) (lignes « HORS-DOSSIER <essai> : ... ») ; 2 = usage ou exceptions
#       invalides. Niveau « trace » (porte, par défaut) : la trace compte aussi (un fichier posé puis retiré change
#       le mtime de son dossier ; modifié puis remis, son ctime). Niveau « contenu » (séries de la batterie qui
#       changent PUIS REMETTENT) : type, droits, propriétaire et contenu seulement (une remise exacte ne peut pas
#       remettre un ctime). Empreintes affichées : 12 caractères d'un HMAC à clé aléatoire jetée (jamais l'empreinte
#       brute d'un secret court de /etc/ianpf dans un journal).
#       Exceptions (banc/garde-hors-dossier-exceptions.txt), chemins absolus précis, raison obligatoire :
#         chemin <p> <raison>          l'entrée p ignorée (ni motif, ni dossier relevé entier, ni parent)
#         sous <p> <raison>            tout ce qui est SOUS p ignoré ; p lui-même reste comparé (hors sa trace)
#         dossier-vivant <p> <raison>  seule la trace du dossier p ignorée (le produit installé y écrit par
#                                      renommage) ; chaque entrée de p reste comparée une à une
#         serie <série> <raison>       série de la batterie non gardée ; une même raison pour plus de 3 séries est
#                                      REFUSÉE (X-B13 : une raison propre à chaque exemption)
#   python3 -I banc/garde-hors-dossier.py exceptions <fichier>   (contrôle seul du fichier d'exceptions)
# LIMITES (documentées, X-B12) : outil contre les ACCIDENTS, pas contre un essai hostile (un essai root peut changer
# la garde) ; effets sans fichier non vus (daemon-reload, service relancé, règles nftables, profil AppArmor rechargé,
# unités transitoires de /run) ; course : une écriture différée tombe après le relevé de fin (imputée à l'essai
# suivant), une écriture du produit installé hors exceptions est imputée à l'essai en cours ; fichier temporaire
# d'une écriture atomique du produit présent à l'instant du relevé ; attributs étendus et ACL non relevés.
# Licence : GPL-3.0-or-later
import hashlib
import os
import re
import stat
import sys

# Dossiers relevés : ceux que le produit, l'adaptateur et la restauration écrivent en root (liste fixe ; la porte et la
# batterie passent EXACTEMENT ces chemins, l'essai de la garde passe des copies temporaires).
# X-B12 (vérification de 1c4adb8, 17/12) : + /etc/apparmor.d (l'adaptateur écrit local/usr.sbin.unbound) et
# /var/lib/ianpf (l'adaptateur y crée portail/ et y retire portail-envoyes.jsonl ; ce que le produit installé y écrit
# normalement est excepté chemin par chemin dans le fichier d'exceptions)
# X-B12 repris (vérification de 30a9359) : + /run/systemd/system (unités posées à chaud, hors de /etc)
# Z-B10 (vérification de c287570) : + « systemd:unites » : état des fichiers d'unités ianpf-* (activée, désactivée,
# masquée, statique…) relevé par « systemctl list-unit-files 'ianpf-*' » : un essai qui active ou masque une unité sans
# toucher un fichier relevé est vu. (L'état « en marche » varie avec les minuteurs : non relevé.)
UNITES = "systemd:unites"
RACINES = ("/etc/systemd", "/etc/tmpfiles.d", "/etc/ianpf", "/etc/apparmor.d", "/var/lib/ianpf",
           "/var/lib/ianpf-adapter", "/var/lib/ianpf-restauration", "/run/systemd/system", UNITES)


def etat_unites():
    """Lignes « systemd:unites/<unité> unite <état> - - » ; systemctl absent ou en échec : une ligne qui le dit
    (comparée comme les autres : un relevé possible avant et impossible après est vu)."""
    import subprocess
    try:
        r = subprocess.run(["systemctl", "list-unit-files", "--no-legend", "--no-pager", "ianpf-*"],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ["\t".join((UNITES, "illisible", "-", "-", "-"))]
    if r.returncode not in (0, 1):   # 1 : aucune unité ianpf-* (machine sans le produit)
        return ["\t".join((UNITES, "illisible", "-", "-", str(r.returncode)))]
    out = ["\t".join((UNITES, "unites", "-", "-", "-"))]
    noms, permanents = set(), []
    for l in (r.stdout or "").splitlines():
        m = l.split()
        # AA-B7 (vérification de 9646e3b) : unités passagères (systemd-run du produit en marche) et générées : ni
        # fichier ni geste, jamais relevées (elles vont et viennent seules)
        if len(m) >= 2 and m[0].startswith("ianpf-") and m[1] not in ETATS_PASSAGERS:
            out.append("\t".join((propre(UNITES + "/" + m[0]), "unite", m[1], "-", "-")))
            noms.add(m[0])
            if m[0].endswith(".service") and "@" not in m[0] and m[1] == "enabled":
                permanents.append(m[0])
    # AA-B7 : « en marche » des services PERMANENTS (activés, sans minuteur) : un essai qui laisse ianpf-agent arrêté
    # est vu
    for u in permanents:
        if u[:-len(".service")] + ".timer" in noms:
            continue
        try:
            a = subprocess.run(["systemctl", "is-active", u], capture_output=True, text=True, timeout=10)
            etat = (a.stdout or "").strip() or "inconnu"
        except (OSError, subprocess.SubprocessError):
            etat = "illisible"
        if etat in ("activating", "reloading", "deactivating"):
            etat = "active" if etat != "deactivating" else "inactive"   # passage d'un état à l'autre : pas un geste
        out.append("\t".join((propre(UNITES + "/" + u + ":marche"), "marche", etat, "-", "-")))
    return out


ETATS_PASSAGERS = ("transient", "generated")
RAISON_MIN = 10
SERIES_PAR_RAISON_MAX = 3
TYPES_EXC = ("chemin", "sous", "dossier-vivant", "trace-vivante", "passager")   # Y-B8 : trace-vivante = fichier (verrou)
# AA-B5 (vérification de 9646e3b) : « chemin » = CONTENU seulement : création et suppression sont refusées, comme un
# changement de type, de droits, de propriétaire ou de nombre de liens. « passager » = fichier que le produit en marche
# crée ET retire lui-même (import, purge) : présence libre en plus ; jamais pour etat.json ni les « jamais exceptés ».
# etat.json et sa copie : leur SENS est comparé (isolées, bannies, exceptions ; horloge_max et historique libres).
ETAT_SENS = ("/var/lib/ianpf/etat.json", "/var/lib/ianpf/etat.json.secours")
CLES_SENS = ("isolees", "bannies", "exceptions", "domaines")   # AB-B4 : noms bloqués pour tout le réseau compris


def sens_etat(chemin):
    import json
    try:
        fd = os.open(chemin, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            e = json.loads(f.read(64 << 20).decode("utf-8"))
    except (OSError, ValueError) as x:
        return "sens:illisible:%s" % (getattr(x, "errno", None) or type(x).__name__,)
    if not isinstance(e, dict):
        return "sens:pas-un-etat"
    d = {k: e.get(k) for k in CLES_SENS}
    return "sens:" + hashlib.sha256(json.dumps(d, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def empreinte(chemin):
    try:
        fd = os.open(chemin, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        return "illisible:%s" % (e.errno,)
    try:
        h = hashlib.sha256()
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
        return h.hexdigest()
    except OSError as e:
        return "illisible:%s" % (e.errno,)
    finally:
        os.close(fd)


def propre(texte):   # un nom avec tabulation ou fin de ligne ne casse pas le format (affiché échappé)
    return texte.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def trace(st):
    t = "%d:%d:%d" % (st.st_ino, st.st_nlink, st.st_ctime_ns)
    return t + (":%d" % st.st_mtime_ns if stat.S_ISDIR(st.st_mode) else "")


def ligne(chemin, st, lire_contenu=True):
    m = st.st_mode
    if chemin in ETAT_SENS and stat.S_ISREG(m) and not lire_contenu:
        contenu, typ = sens_etat(chemin), "f"   # AA-B5 : excepté pour l'octet près, jamais pour le sens
    elif not lire_contenu:
        contenu, typ = "-", ("d" if stat.S_ISDIR(m) else "l" if stat.S_ISLNK(m) else "f" if stat.S_ISREG(m) else "autre")
    elif stat.S_ISLNK(m):
        try:
            contenu, typ = os.readlink(chemin), "l"
        except OSError as e:
            contenu, typ = "illisible:%s" % (e.errno,), "l"
    elif stat.S_ISREG(m):
        contenu, typ = empreinte(chemin), "f"
    elif stat.S_ISDIR(m):
        contenu, typ = "-", "d"
    else:
        contenu, typ = "-", "autre"
    return "\t".join((propre(chemin), typ, "%o" % stat.S_IMODE(m), "%d:%d" % (st.st_uid, st.st_gid), propre(contenu),
                      trace(st)))


def ignore(chemin, exc):
    """Vrai si l'entrée est exceptée (chemin précis, ou sous un dossier « sous »). Y-B7 (vérification de 30a9359) :
    exceptée = son CONTENU et sa présence peuvent changer ; type, droits et propriétaire restent comparés."""
    if "chemin" in exc.get(chemin, {}) or "passager" in exc.get(chemin, {}):
        return True
    d = chemin
    while "/" in d.strip("/"):
        d = d.rsplit("/", 1)[0]
        if "sous" in exc.get(d, {}):
            return True
    return False


def instantane(racines, exc=None):
    exc = exc or {}
    lignes = []
    for r in racines:
        if r == UNITES:
            lignes.extend(etat_unites())
            continue
        r = r.replace("\\", "/").rstrip("/") or "/"
        try:
            st0 = os.lstat(r)
        except FileNotFoundError:
            lignes.append("\t".join((propre(r), "absent", "-", "-", "-")))
            continue
        lignes.append(ligne(r, st0, not ignore(r, exc)) + ("\texc" if ignore(r, exc) else ""))
        if not stat.S_ISDIR(st0.st_mode):
            continue
        pile = [r]
        while pile:
            d = pile.pop()
            try:
                noms = sorted(os.listdir(d))
            except OSError as e:
                lignes.append("\t".join((propre(d) + "/", "illisible", "-", "-", str(e.errno))))
                continue
            for n in noms:
                p = d + "/" + n
                try:
                    st = os.lstat(p)
                except FileNotFoundError:
                    continue   # retiré pendant le relevé : vu absent par l'instantané suivant
                # Y-B7 : excepté = relevé SANS contenu (ni lu, ni empreinte) mais type, droits et propriétaire
                # gardés, et descendu (chaque entrée sous un dossier « sous » reste relevée de même)
                ex = ignore(p, exc)
                lignes.append(ligne(p, st, not ex) + ("\texc" if ex else ""))
                if stat.S_ISDIR(st.st_mode) and st.st_dev == st0.st_dev:
                    pile.append(p)
    return sorted(lignes)


def lire(f):
    with open(f, encoding="utf-8", errors="surrogateescape") as fh:
        return {l.split("\t", 1)[0]: l.rstrip("\n") for l in fh if l.strip()}


def produit_actif():
    """Y-B7 : le produit tourne-t-il sur cette machine ? (GARDE_HD_PRODUIT_ACTIF=1|0, sinon systemctl is-active
    ianpf-agent). Produit arrêté : AUCUNE exception de /var/lib/ianpf (personne d'autre n'y écrit : toute écriture est
    celle de l'essai)."""
    v = os.environ.get("GARDE_HD_PRODUIT_ACTIF", "")
    if v in ("0", "1"):
        return v == "1"
    # Z-M3 (vérification de c287570) : évalué UNE fois par passage (garde-hors-dossier.sh l'exporte au chargement) ;
    # ici, une fois par processus : un essai qui arrête l'agent ne fait pas tomber les exceptions entre deux relevés
    if "actif" not in _PRODUIT:
        try:
            import subprocess
            _PRODUIT["actif"] = subprocess.run(["systemctl", "is-active", "--quiet", "ianpf-agent.service"],
                                               timeout=10).returncode == 0
        except (OSError, ValueError, Exception):
            _PRODUIT["actif"] = False
    return _PRODUIT["actif"]


_PRODUIT = {}


ETAT_PRODUIT = "/var/lib/ianpf"
# Y-B7 : écrits seulement sur un GESTE (ou une fois) : jamais exceptés, même produit en marche
# Z-H2 (vérification de c287570) : etat.json et sa copie de secours SONT réécrits par l'agent toutes les 5 minutes
# (reappliquer -> sauver_etat) : exception « contenu seulement » (droits, propriétaire, type comparés), plus jamais
# refusée. Z-M3 : dossiers écrits sur un geste : ni le dossier, ni « sous » ; dans portail/ (service du portail relié,
# boucle de 30 s ; import des évènements par l'agent), des FICHIERS nommés seulement.
JAMAIS_EXCEPTES = ("/var/lib/ianpf/auth-verrou.json", "/var/lib/ianpf/ia-sel", "/var/lib/ianpf/vpn-utilisateurs.json")
JAMAIS_DOSSIERS = ("/var/lib/ianpf/portail", "/var/lib/ianpf/maj", "/var/lib/ianpf/vpn",
                   "/var/lib/ianpf/sauvegardes-avant-restauration")
# « chemin <dossier>/<fichier> » permis ici seulement, et pour CES noms seulement (AA-B5 : liste fermée)
FICHIERS_NOMMES_PERMIS = {"/var/lib/ianpf/portail": ("etat.json", "envoyes.jsonl", "evenements-service.jsonl")}


def lire_exceptions(f, racines=RACINES, actif=None):
    """Rend {chemin: {type: raison}} ; lève ValueError si une exception est large, floue ou sans raison, ou si une raison sert à plus de 3 séries."""
    exc, raisons_series = {}, {}
    actif = produit_actif() if actif is None else actif
    if not f:
        return exc
    with open(f, encoding="utf-8") as fh:
        for no, l in enumerate(fh, 1):
            l = l.strip()
            if not l or l.startswith("#"):
                continue
            mots = l.split(None, 2)
            if mots[0] == "serie":   # séries de la batterie non gardées : lues par banc/batterie.sh, contrôlées ici
                if len(mots) < 3 or len(mots[2]) < RAISON_MIN or not all(c.isalnum() or c == "-" for c in mots[1]):
                    raise ValueError("ligne %d : série sans nom valide ou sans raison : %s" % (no, l))
                raisons_series.setdefault(mots[2], []).append(mots[1])
                if len(raisons_series[mots[2]]) > SERIES_PAR_RAISON_MAX:
                    raise ValueError("ligne %d : même raison pour plus de %d séries (exemption en bloc refusée, une "
                                     "raison propre à chaque série) : %s" % (no, SERIES_PAR_RAISON_MAX,
                                                                            " ".join(raisons_series[mots[2]])))
                continue
            if mots[0] not in TYPES_EXC or len(mots) < 3 or len(mots[2]) < RAISON_MIN:
                raise ValueError("ligne %d : attendu « chemin|sous|dossier-vivant <chemin absolu> <raison> » : %s"
                                 % (no, l))
            c = mots[1]
            absolu = c.startswith("/") or (os.name == "nt" and len(c) > 2 and c[1:3] == ":/")
            if not absolu or any(x in c for x in "*?[]{}") or "/../" in c + "/" or "/./" in c + "/" \
                    or c.endswith("/") or "//" in c:
                raise ValueError("ligne %d : chemin imprécis (motif, relatif ou non normalisé) : %s" % (no, c))
            if any(c == j or c.startswith(j + "/") for j in JAMAIS_EXCEPTES) or any(
                    c == j or (c.startswith(j + "/") and not (mots[0] in ("chemin", "passager")
                                                              and c[len(j) + 1:] in FICHIERS_NOMMES_PERMIS.get(j, ())))
                    for j in JAMAIS_DOSSIERS):
                raise ValueError("ligne %d : écrit sur un geste, jamais excepté (Y-B7) : %s" % (no, c))
            if mots[0] == "passager" and c in ETAT_SENS:
                raise ValueError("ligne %d : l'état de la box n'est jamais « passager » (sa suppression est vue) : %s"
                                 % (no, c))
            if mots[0] not in ("dossier-vivant", "trace-vivante") and not re.match(r"(?i)^écrit par \S", mots[2]):
                raise ValueError("ligne %d : raison sans le programme qui écrit (« écrit par <programme> … ») : %s"
                                 % (no, l))
            if (c == ETAT_PRODUIT or c.startswith(ETAT_PRODUIT + "/")) and not actif:
                continue   # produit arrêté : l'exception ne vaut pas
            for r in racines:
                # « dossier-vivant » d'un dossier relevé : sa seule trace (chaque entrée reste comparée) ; sinon,
                # jamais un dossier relevé entier ni un parent
                if (c == r and mots[0] not in ("dossier-vivant", "trace-vivante")) or r.startswith(c + "/"):
                    raise ValueError("ligne %d : exception LARGE (dossier relevé entier ou parent) refusée : %s" % (no, c))
            exc.setdefault(c, {})[mots[0]] = mots[2]
    return exc


def series_exclues(f):
    out = {}
    with open(f, encoding="utf-8") as fh:
        for l in fh:
            m = l.strip().split(None, 2)
            if len(m) == 3 and m[0] == "serie":
                out[m[1]] = m[2]
    return out


# Y-B8 : clé PAR PASSAGE de la porte (GARDE_HD_CLE, 64 chiffres hexadécimaux tirés au début du passage, jamais écrite)
# : deux essais d'un même passage se comparent ; sinon tirée par processus. Jamais devinable hors ligne.
_CLE_ENV = os.environ.get("GARDE_HD_CLE", "")
_CLE_AFFICHAGE = bytes.fromhex(_CLE_ENV) if re.fullmatch(r"[0-9a-f]{64}", _CLE_ENV) else os.urandom(32)


def _liens(champs):
    """Nombre de liens de la trace (« inode:liens:ctime[:mtime] »), ou None."""
    t = champs[4].split(":") if len(champs) > 4 else []
    return t[1] if len(t) >= 2 else None


def montrer(champs):
    """Champs affichés (sans le chemin) : empreinte réduite à 12 caractères d'un HMAC à clé aléatoire."""
    import hmac
    champs = list(champs)
    if len(champs) > 3 and len(champs[3]) == 64 and all(x in "0123456789abcdef" for x in champs[3]):
        champs[3] = "h:" + hmac.new(_CLE_AFFICHAGE, champs[3].encode(), hashlib.sha256).hexdigest()[:12]
    return " ".join(champs)


# p32n1 (batterie du 17/12 sur 51ff652) : X-B12/X-B13 (30a9359) gardaient les PREUVES de la batterie sur l'état du
# produit installé (/etc/ianpf, /var/lib/ianpf, unités ianpf-*) : 27 séries en refus pour des changements VOULUS
# (réglages, unités du produit activées ou réécrites par ses propres commandes) ou faits par ses minuteries
# (sauvegardes-index.nom toutes les 15 min). Niveau « hors-produit » (séries de la batterie) : l'état du produit n'est
# PAS comparé ; tout le reste (unités d'autres logiciels, fichiers d'ajout hors ianpf-*, /etc/tmpfiles.d,
# /etc/apparmor.d, unités du BANC ianpf-banc*) l'est au niveau « contenu ». La porte garde TOUT (niveau « trace »).
DOSSIERS_PRODUIT = ("/etc/ianpf", "/var/lib/ianpf", "/var/lib/ianpf-adapter", "/var/lib/ianpf-restauration")
RE_UNITE_PRODUIT = re.compile(r"ianpf-(?!banc)[^/]+")


def etat_produit(chemin):
    """Vrai pour l'état du produit installé : ses dossiers, et ses unités (fichier d'unité, lien d'activation, fichier
    d'ajout, état « systemctl ») : composant ianpf-* (jamais ianpf-banc*) sous un dossier « systemd »."""
    c = chemin.replace("\\", "/")
    if any(c == d or c.startswith(d + "/") for d in DOSSIERS_PRODUIT):
        return True
    parts = c.split("/")
    for i, p in enumerate(parts):
        if p in ("systemd", UNITES):
            return any(RE_UNITE_PRODUIT.fullmatch(x.split(":")[0]) for x in parts[i + 1:])
    return False


def comparer(essai, avant, apres, exc, niveau="trace"):
    a, b = lire(avant), lire(apres)
    produit_libre = niveau == "hors-produit"
    if produit_libre:
        niveau = "contenu"
    exc_p = {propre(k): v for k, v in exc.items()}
    sans_trace = {k for k, v in exc_p.items() if "dossier-vivant" in v or "trace-vivante" in v}
    sous = [k for k, v in exc_p.items() if "sous" in v]
    msgs = []
    for c in sorted(set(a) | set(b)):
        if a.get(c) == b.get(c):
            continue
        if produit_libre and etat_produit(c):
            continue
        ca = a[c].split("\t")[1:] if c in a else None
        cb = b[c].split("\t")[1:] if c in b else None
        if ignore(c, exc_p):
            # Y-B7 (vérification de 30a9359) : contenu libre ; type, droits, propriétaire comparés.
            # AA-B5 (vérification de 9646e3b) : création et suppression VUES (sauf « passager » et entrées sous un
            # dossier « sous ») ; nombre de liens comparé ; etat.json : sens comparé (sens_etat)
            present_a = ca is not None and ca[0] != "absent"
            present_b = cb is not None and cb[0] != "absent"
            libre_presence = "passager" in exc_p.get(c, {}) or "chemin" not in exc_p.get(c, {})
            if not (present_a and present_b):
                if libre_presence or (not present_a and not present_b):
                    continue
            elif ca[:3] == cb[:3] and _liens(ca) == _liens(cb) and (c not in ETAT_SENS or ca[3] == cb[3]):
                continue
        if ca is not None and cb is not None:
            # dossier vivant / trace vivante / dossier « sous » : la trace (dernier champ) ne compte pas ;
            # Y-B8 (vérification de 30a9359) : niveau « contenu » : dates et inode ignorés, NOMBRE DE LIENS gardé
            # (un lien dur ajouté vers un fichier sensible reste vu)
            if (c in sans_trace or c in sous) and ca[:4] == cb[:4]:
                continue
            if niveau == "contenu" and ca[:4] == cb[:4] and _liens(ca) == _liens(cb):
                continue
        if ca is None:
            quoi, detail = "ajouté", montrer(cb)
        elif cb is None:
            quoi, detail = "supprimé", montrer(ca)
        else:
            quoi, detail = "modifié", "%s -> %s" % (montrer(ca), montrer(cb))
        if quoi == "modifié" and a[c].split("\t")[1] == "absent":
            quoi = "ajouté"
        elif quoi == "modifié" and b[c].split("\t")[1] == "absent":
            quoi = "supprimé"
        msgs.append("HORS-DOSSIER %s : %s %s (%s)" % (essai, quoi, c, detail))
    return msgs


def main(a):
    for f in (sys.stdout, sys.stderr):   # -I ignore PYTHONIOENCODING : sortie toujours en UTF-8
        try:
            f.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    exc_inst = {}
    if len(a) >= 5 and a[0] == "instantane" and a[1] == "--exceptions":
        try:
            exc_inst = lire_exceptions(a[2])
        except (OSError, ValueError) as e:
            print("instantané : exceptions refusées (%s)" % e, file=sys.stderr)
            return 2
        a = [a[0]] + a[3:]
    if len(a) >= 3 and a[0] == "instantane":
        lignes = instantane(a[2:], exc_inst)
        with open(a[1], "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write("".join(l + "\n" for l in lignes))
        return 0
    niveau = "trace"
    if len(a) >= 3 and a[0] == "comparer" and a[1] == "--niveau":
        niveau = a[2]
        if niveau not in ("trace", "contenu", "hors-produit"):
            print("niveau inconnu : %s" % niveau, file=sys.stderr)
            return 2
        a = [a[0]] + a[3:]
    if len(a) in (4, 5) and a[0] == "comparer":
        try:
            exc = lire_exceptions(a[4] if len(a) == 5 else "")
        except (OSError, ValueError) as e:
            print("HORS-DOSSIER %s : exceptions refusées (%s)" % (a[1], e))
            return 2
        msgs = comparer(a[1], a[2], a[3], exc, niveau)
        for m in msgs:
            print(m)
        if msgs:
            print("HORS-DOSSIER %s : %d changement(s) hors du dossier de l'essai — REFUS ; rien n'a été remis ni "
                  "retiré (à examiner à la main)" % (a[1], len(msgs)))
        return 1 if msgs else 0
    if len(a) == 2 and a[0] == "exceptions":
        try:
            n = len(lire_exceptions(a[1])); s = len(series_exclues(a[1]))
        except (OSError, ValueError) as e:
            print("exceptions refusées : %s" % e)
            return 2
        print("exceptions : %d chemin(s) précis, %d série(s) de la batterie non gardée(s)" % (n, s))
        return 0
    print(__doc__ or "usage : instantane | comparer | exceptions", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
