# IA-N Pare-feu — signalement des failles : /.well-known/security.txt (RFC 9116)
# et /politique-securite (politique de divulgation, 24 langues de l'UE). Pages publiques,
# sans authentification : un chercheur doit pouvoir nous joindre sans compte.
# Expires : 180 jours, recalculé à chaque lecture.
# Canonical : adresse FIXE réglée par SECURITE_CANONICAL (https://…/.well-known/security.txt) ;
#   vide par défaut, et alors aucune ligne Canonical (on ne recopie jamais l'en-tête Host du visiteur).
# Licence : GPL-3.0-or-later
import re, time
from fastapi import Request

MENU = [("/politique-securite", "politique.titre", "avance")]
CONTACT = "security@electronisafe.fr"
DUREE_EXPIRES = 180 * 86400
RE_HOTE = re.compile(r"(?:[A-Za-z0-9-]{1,63}\.)*[A-Za-z0-9-]{1,63}(?::\d{1,5})?|\[[0-9A-Fa-f:.]{2,45}\](?::\d{1,5})?")
RE_CANONICAL = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?::\d{1,5})?/\.well-known/security\.txt")


def canonical(C):
    v = C.lire_conf().get("SECURITE_CANONICAL", "").strip()
    return v if RE_CANONICAL.fullmatch(v) else ""


def adresse_box(req, C):
    """Adresse HTTPS de la box telle que le visiteur l'a jointe (validée), sinon celle des réglages."""
    hote = req.headers.get("host", "")
    # audit I2 : l'en-tête Host n'est repris que s'il désigne la box (adresse IP littérale ou nom réglé : adresse fixe,
    # DNS dynamique, certificat) ; un nom quelconque (« evil.example ») n'est jamais recopié dans la politique
    c = C.lire_conf()
    nom = hote.rsplit(":", 1)[0].strip("[]").lower() if RE_HOTE.fullmatch(hote) else ""
    noms_box = {str(c.get(k, "")).strip().lower() for k in ("DDNS_NOM", "ACME_NOM", "NOM_BOX_DNS", "BOX_IP", "UI_ECOUTE")}
    can = canonical(C)
    if can:
        noms_box.add(can.split("://", 1)[1].split("/", 1)[0].rsplit(":", 1)[0].lower())
    if not (re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}|[0-9a-f:.]{2,45}", nom) or (nom and nom in noms_box)):
        hote = ""
    if not RE_HOTE.fullmatch(hote):
        c = C.lire_conf()
        hote = f"{c.get('UI_ECOUTE', '127.0.0.1')}:{c.get('UI_PORT', '8443')}"
        hote = hote if RE_HOTE.fullmatch(hote) else "127.0.0.1:8443"
    return "https://" + hote


def brancher(app, o):
    @app.get("/.well-known/security.txt")
    def security_txt(req: Request):
        can = canonical(o.C)
        expire = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + DUREE_EXPIRES))
        # Policy (URI https absolue, RFC 9116) : sur l'adresse fixe si elle est réglée, sinon sur la box
        base = can[: -len("/.well-known/security.txt")] if can else adresse_box(req, o.C)
        politique = base + "/politique-securite"
        lignes = [f"Contact: mailto:{CONTACT}", f"Expires: {expire}", "Preferred-Languages: fr, en",
                  f"Policy: {politique}"]
        if can:
            lignes.append(f"Canonical: {can}")
        return o.Response("\n".join(lignes) + "\n", media_type="text/plain; charset=utf-8")

    @app.get("/politique-securite")
    def politique(req: Request):
        return o.rendu(req, "politique_securite.html", None, contact=CONTACT,
                       security_txt="/.well-known/security.txt")

    @app.get("/politique_securite")
    def politique_alias(req: Request):   # retour du sélecteur de langue (nom du gabarit)
        return o.RedirectResponse("/politique-securite", 303)
