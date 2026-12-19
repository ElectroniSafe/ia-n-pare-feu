#!/usr/bin/env python3
# IA-N Pare-feu — essai hors ligne D-SYS-1b (audit SYS-1) : la page de blocage sert les jetons ACME HTTP-01
# (certbot --webroot) en lecture seule : chemin exact, jeton [A-Za-z0-9_-], aucun parcours de dossier, aucun lien
# suivi, text/plain ; BOX_IP:80 écoute tant que le dossier des jetons existe, même sans page de blocage.
# Tourne sans root, sur 127.0.0.1 et un port libre. Licence : GPL-3.0-or-later
import http.client, os, socket, sys, tempfile
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "agent"))
OK = KO = 0


def verifier(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1; print("OK  ", nom)
    else:
        KO += 1; print("ÉCHEC", nom, detail)


def port_libre():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def get(port, chemin, methode="GET"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.putrequest(methode, chemin, skip_host=True, skip_accept_encoding=True)
    c.putheader("Host", "box.example"); c.endheaders()
    r = c.getresponse(); corps = r.read(); c.close()
    return r.status, r.getheader("Content-Type", ""), corps


with tempfile.TemporaryDirectory() as d:
    racine = os.path.join(d, "acme"); dossier = os.path.join(racine, ".well-known", "acme-challenge")
    os.environ["IANPF_ACME_WEBROOT"] = racine
    import ianpf_categories as K
    K.ACME_WEBROOT = racine
    secret = os.path.join(d, "secret.txt"); open(secret, "w").write("SECRET")
    verifier("dossier absent : acme_actif() faux", not K.acme_actif())
    os.makedirs(dossier)
    verifier("dossier présent : acme_actif() vrai", K.acme_actif())
    open(os.path.join(dossier, "Jeton_ok-123"), "w").write("Jeton_ok-123.cleabc")
    os.symlink(secret, os.path.join(dossier, "lien"))
    os.mkdir(os.path.join(dossier, "undossier"))
    open(os.path.join(dossier, "gros"), "w").write("x" * 5000)
    open(os.path.join(dossier, "a.b"), "w").write("point")

    port = port_libre()
    etat = {"page": False, "box_ip": "127.0.0.1", "lang": "fr"}
    srv = K._ajuster_blocage(None, etat, port)
    verifier("page coupée + dossier ACME : BOX_IP:80 écoute quand même", srv is not None)
    st, ct, c = get(port, "/.well-known/acme-challenge/Jeton_ok-123")
    verifier("jeton valable : 200, text/plain, contenu exact", st == 200 and ct == "text/plain" and c == b"Jeton_ok-123.cleabc", f"{st} {ct} {c!r}")
    st, ct, c = get(port, "/.well-known/acme-challenge/Jeton_ok-123", "HEAD")
    verifier("HEAD : 200 sans corps", st == 200 and c == b"", f"{st} {c!r}")
    for chemin in ("/.well-known/acme-challenge/../../secret.txt", "/.well-known/acme-challenge/..%2f..%2fsecret.txt",
                   "/.well-known/acme-challenge/%2e%2e", "/.well-known/acme-challenge/lien",
                   "/.well-known/acme-challenge/undossier", "/.well-known/acme-challenge/gros",
                   "/.well-known/acme-challenge/a.b", "/.well-known/acme-challenge/Jeton_ok-123?x=1",
                   "/.well-known/acme-challenge/", "/.well-known/acme-challenge/inconnu",
                   "/.well-known/acme-challenge//etc/passwd", "/.well-known/acme-challenge/Jeton_ok-123/",
                   "/secret.txt", "/"):   # (« //… » : http.server réduit le « // » de tête, même jeton)
        st, ct, c = get(port, chemin)
        verifier(f"refusé sans fuite : {chemin}", st == 404 and b"SECRET" not in c and c == b"", f"{st} {c[:40]!r}")
    verifier("jeton_acme : regex stricte (pas de « . », « / », « % », vide, > 128)",
             all(K.jeton_acme(K.ACME_PREFIXE + j) is None for j in (".", "..", "a/b", "a%2e", "", "a" * 129, "é")))
    st, ct, c = get(port, "/x", "POST")
    verifier("POST refusé (501)", st == 501, str(st))

    etat["page"] = True
    srv = K._ajuster_blocage(srv, etat, port)
    st, ct, c = get(port, "/")
    verifier("page choisie : la page de blocage reste servie (403, HTML)", st == 403 and ct.startswith("text/html"), f"{st} {ct}")
    st, ct, c = get(port, "/.well-known/acme-challenge/Jeton_ok-123")
    verifier("page choisie : jeton toujours servi en text/plain", st == 200 and ct == "text/plain", f"{st} {ct}")

    for f in os.listdir(dossier):
        p = os.path.join(dossier, f)
        os.rmdir(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
    os.rmdir(dossier)
    etat["page"] = False
    srv = K._ajuster_blocage(srv, etat, port)
    verifier("page coupée + dossier retiré : BOX_IP:80 n'écoute plus", srv is None)
    try:
        socket.create_connection(("127.0.0.1", port), 2).close(); ecoute = True
    except OSError:
        ecoute = False
    verifier("port réellement fermé", not ecoute)

print(f"== essai-acme-webroot : {OK} OK, {KO} échec(s)")
sys.exit(1 if KO else 0)
