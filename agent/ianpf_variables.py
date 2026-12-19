# IA-N Pare-feu — variables « IANPF_* » des ESSAIS retirées dans un processus root de production.
# Licence : GPL-3.0-or-later
#
# Y-B5 (vérification de 30a9359) puis Z-B4/Z-B5 (vérification de c287570, 17/12/2026) : règle UNIQUE, dans un module
# léger (os, re, sys) importé EN PREMIER par chaque programme Python du produit qui lit une variable IANPF_* (avant :
# ianpf_commun seulement, importé trop tard ou jamais par plusieurs modules ; une copie à part dans la garde du gel).
# Production = root, DANS une unité systemd du produit (ianpf-*, hors ianpf-banc*), /etc/ianpf/ianpf.conf à root et
# sans MODE=banc. Gardées : les variables que le PRODUIT pose lui-même (unités, programmes qui en lancent d'autres),
# celles qui désignent un chemin SEULEMENT à leur valeur (ou forme) de production. Les autres sont RETIRÉES avant
# toute lecture (valeurs de production prises), une ligne sur la sortie d'erreur. Même règle : bin/ianpf-conf.sh.
import os, re, sys

# posées par le produit, valeur libre (texte d'un message, réglage passé d'un programme à l'autre)
VARIABLES_PRODUIT = frozenset(("IANPF_" + x for x in (
    "ADAPTER_ECHECS", "CARTES", "CLE", "RPZ_NOM_TEMOIN", "LISTES_A_BLANC", "G", "WAN", "NFT_CONFIES", "REAPPLIQUER",
    "CABLAGE_REMIS", "DETAIL", "SUJET", "TEXTE", "CHRONY_SEUL", "DEPOTS", "CURL_PROTO", "DEJA_NETNS", "INSTALLATION",
    "NOMS_RESOUDRE", "COURRIER_ANTIVIRUS",
    # Z-B5 : auteur d'un geste passé par le service d'actions à ianpf-sauvegardes (journal : « administrateur »)
    "AUTEUR")))
# chemins posés par le produit : gardés à leur valeur de production SEULEMENT
VALEURS_PRODUIT = {"IANPF_CONF": "/etc/ianpf/ianpf.conf", "IANPF_AGENT_DIR": "/opt/ianpf/agent",
                   "IANPF_VERROU": "/var/lib/ianpf/portail/.verrou-service",
                   "IANPF_EVTS_SERVICE": "/var/lib/ianpf/portail/evenements-service.jsonl",
                   "IANPF_IA_DOSSIER": "/var/lib/ianpf/ia", "IANPF_IA_EFFETS": "/run/ianpf-ia/effets.sock",
                   # Z-B4 : avant, gardés à N'IMPORTE QUELLE valeur
                   "IANPF_LISTES_DIR": "/var/lib/ianpf", "IANPF_PONT_YAML": "/etc/netplan/99-ianpf-pont.yaml",
                   "IANPF_NFQ": "/run/ianpf/inspection-garde/nfq.txt"}
# chemins posés par le produit dont la valeur varie : forme de production exigée
MOTIFS_PRODUIT = {"IANPF_BIN": r"/opt/ianpf(?:-versions/[A-Za-z0-9._+-]{1,64})?/bin",
                  "IANPF_SAUV": r"/etc/netplan/ianpf-sauvegarde-[0-9A-Za-z_-]{1,40}",
                  "IANPF_HUB_BASE": r"/(?:[A-Za-z0-9._+-]{1,128}/){0,12}etc/crowdsec/ianpf-base\.yaml"}
# Z-B4 : IANPF_PF_SEC (vérification à blanc), IANPF_DROITS_GROUPES, IANPF_DROITS_UID_ROOT : essais seulement, retirées


def _unite_produit():
    """Unité systemd du PRODUIT qui contient ce processus (« ianpf-….service|scope »), hors unités du banc ; "" sinon.
    Les essais (porte, batterie : ianpf-banc*.service) et un administrateur root dans un terminal n'y sont pas."""
    try:
        with open("/proc/self/cgroup", encoding="ascii", errors="replace") as f:
            m = re.search(r"/(ianpf-[A-Za-z0-9@:_.\-]{1,200}\.(?:service|scope))(?:/|$)", f.read(8192), re.M)
    except OSError:
        return ""
    u = m.group(1) if m else ""
    return "" if u.startswith("ianpf-banc") else u


def _production_root(conf="/etc/ianpf/ianpf.conf"):
    try:
        if not hasattr(os, "geteuid") or os.geteuid() != 0 or not _unite_produit():
            return False
        st = os.stat(conf)
        if st.st_uid != 0:
            return False
        with open(conf, encoding="utf-8", errors="replace") as f:
            return not re.search(r'(?m)^\s*MODE\s*=\s*"?banc"?\s*$', f.read(65536))
    except OSError:
        return False


def permise(k, v):
    """Vrai si la variable IANPF_* k=v vaut en production (posée par le produit, à sa valeur de production)."""
    if k in VARIABLES_PRODUIT or VALEURS_PRODUIT.get(k) == v:
        return True
    m = MOTIFS_PRODUIT.get(k)
    return bool(m) and isinstance(v, str) and ".." not in v.split("/") and re.fullmatch(m, v) is not None


def variables_essai_retirees(env=None, production=None):
    """Retire de env (os.environ par défaut) les IANPF_* d'essai en production root ; rend leurs NOMS."""
    env = os.environ if env is None else env
    if not (_production_root() if production is None else production):
        return []
    retirees = sorted(k for k, v in env.items() if k.startswith("IANPF_") and not permise(k, v))
    for k in retirees:
        env.pop(k, None)
    return retirees


RETIREES = variables_essai_retirees()
if RETIREES:
    print("ianpf : variables d'essai ignorées en production : " + " ".join(RETIREES), file=sys.stderr, flush=True)


# P32F (porte p32f, 17/12/2026) puis AA-M1/AA-H1 (vérification de 9646e3b) : AUCUNE barrière globale dans la
# production (le crochet d'audit de 9646e3b/bc403a8 est RETIRÉ : il cassait l'interface, ne couvrait ni bash ni les
# sous-processus, et rendait os.open non natif). Les vraies protections : droits Unix stricts (bin/ianpf-verif-droits,
# contrôlés par la porte) et confinement systemd ; ici, deux aides SANS effet de bord, appelées explicitement :
#   exiger_root()               en tête de chaque programme root qui écrit sous /etc/ianpf, /var/lib/ianpf, /run/ianpf :
#                               appel égaré hors root = sortie propre (code 77, message) AVANT toute écriture ;
#   refuser_hors_root(chemin)   dans les aides d'écriture root du produit (ecrire_atomique, ecrire_json_root).
# Mode d'essai : une variable IANPF_* présente (jamais en production root : retirées ci-dessus) ; les essais hors root
# redirigent alors leurs fichiers par ces variables.
RACINES_PRODUIT = ("/etc/ianpf", "/var/lib/ianpf", "/run/ianpf")
CODE_ROOT_EXIGE = 77


def sous_racine_produit(chemin):
    p = os.path.abspath(chemin).replace("\\", "/")
    p = os.path.splitdrive(p)[1] if os.name == "nt" else p
    return any(p == r or p.startswith(r + "/") for r in RACINES_PRODUIT)


def _non_root():
    return hasattr(os, "geteuid") and os.geteuid() != 0


def mode_essai(env=None):
    return any(k.startswith("IANPF_") for k in (os.environ if env is None else env))


def refuser_hors_root(chemin):
    """Écriture d'un fichier root du produit : refusée hors root sous les trois racines (jamais au nom de l'appelant)."""
    if _non_root() and sous_racine_produit(chemin):
        raise PermissionError(13, "écriture root exigée", chemin)


def exiger_root(programme="", json_sortie=True, env=None):
    """En tête d'un programme root du produit : hors root et hors essai, sortie propre (code 77) avant toute écriture.
    json_sortie : une réponse JSON sur la sortie standard (programmes lus par jq / l'interface), le message sur la
    sortie d'erreur."""
    if not _non_root() or mode_essai(env):
        return
    nom = programme or os.path.basename(sys.argv[0] or "ianpf")
    print(f"{nom} : à lancer en root (aucune écriture faite)", file=sys.stderr, flush=True)
    if json_sortie:
        print('{"ok": false, "erreur": "root_exige"}', flush=True)
    sys.exit(CODE_ROOT_EXIGE)
