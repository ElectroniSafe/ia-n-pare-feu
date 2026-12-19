# IA-N Pare-feu — client du service d'actions privilégiées (agent/ianpf_action.py).
# L'interface tourne sous « ianpf-ui » sans aucun droit root : chaque action privilégiée et chaque
# lecture d'un fichier réservé à root passe par la socket /run/ianpf/action.sock (liste fermée
# d'actions, paramètres revérifiés côté root). Les appels ne lèvent jamais d'exception :
# ils renvoient toujours un dict {"ok": bool, "erreur": "<code>", ...}.
# Depuis une route « async », utiliser appeler_async (le travail se fait hors de la boucle d'événements).
# Licence : GPL-3.0-or-later
import asyncio, json, os, socket

SOCKET = os.environ.get("IANPF_ACTION_SOCK", "/run/ianpf/action.sock")
TAILLE_ENVOI_MAX = 64 * 1024
TAILLE_REPONSE_MAX = 8 * 1024 * 1024


def appeler(action, p=None, delai=30):
    """Une requête, une réponse (JSON). delai : secondes d'attente au plus pour la réponse."""
    msg = json.dumps({"action": action, "p": p or {}}, ensure_ascii=False).encode("utf-8")
    if len(msg) > TAILLE_ENVOI_MAX:
        return {"ok": False, "erreur": "trop_long"}
    if not hasattr(socket, "AF_UNIX"):
        return {"ok": False, "erreur": "injoignable"}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    brut = bytearray()
    try:
        s.settimeout(min(delai, 5))
        s.connect(SOCKET)
        s.sendall(msg)
        s.shutdown(socket.SHUT_WR)
        s.settimeout(delai)
        while True:
            b = s.recv(65536)
            if not b:
                break
            brut += b
            if len(brut) > TAILLE_REPONSE_MAX:
                return {"ok": False, "erreur": "reponse"}
    except OSError:
        return {"ok": False, "erreur": "injoignable"}
    finally:
        s.close()
    try:
        r = json.loads(brut.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {"ok": False, "erreur": "reponse"}
    return r if isinstance(r, dict) else {"ok": False, "erreur": "reponse"}


async def appeler_async(action, p=None, delai=30):
    return await asyncio.to_thread(appeler, action, p, delai)


def evenement(gravite, type_, machine, cle, auteur="interface", **params):
    """Ligne du journal (liste fermée de couples type/clé côté root)."""
    return appeler("evenement", {"gravite": gravite, "type": type_, "ip": str(machine)[:64], "cle": cle,
                                 "auteur": auteur, "params": {k: str(v)[:300] for k, v in params.items()}}, delai=5)


def lire_texte(nom):
    """Contenu d'un fichier réservé à root (nom de la liste fermée LECTURES), ou None."""
    r = appeler("lire", {"fichier": nom}, delai=15)
    return r.get("texte", "") if r.get("ok") and r.get("existe") else None


def lire_json(nom, defaut):
    t = lire_texte(nom)
    if t is None:
        return defaut
    try:
        v = json.loads(t)
    except ValueError:
        return defaut
    return v if isinstance(v, type(defaut)) else defaut


def dernieres_lignes(nom, n):
    t = lire_texte(nom) or ""
    return t.splitlines()[-n:]


def lire_evenements(n=300, depuis=0.0):
    """Même résultat que ianpf_commun.lire_evenements (fin du journal seulement)."""
    out = []
    for l in dernieres_lignes("evenements", 5000):
        try:
            e = json.loads(l)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("ts", 0) > depuis:
            out.append(e)
    return out[-n:]


def charger_etat():
    """Même résultat que ianpf_commun.charger_etat (isolements, bannissements)."""
    e = lire_json("etat", {})
    for k in ("isolees", "bannies"):
        if not isinstance(e.get(k), dict):
            e[k] = {}
    if not isinstance(e.get("historique"), list):
        e["historique"] = []
    return e
