#!/usr/bin/env python3
# IA-N Pare-feu — FAUX fournisseur de DNS dynamique du banc (dans rp-net, HTTPS, autorité d'essai du banc).
# Imite l'API DuckDNS (/update?domains=&token=&ip= ; &txt= pour le défi ACME DNS-01) et dyndns2
# (/nic/update), et sert l'adresse « publique » à annoncer (/ip, lue dans <dossier>/ip). Chaque mise à jour
# reçue est rangée dans <dossier>/maj.log (sans le jeton : on n'y garde que son empreinte).
# <dossier>/redirection présent : toute mise à jour reçoit une redirection 302 (la box ne doit pas la suivre).
# Défi DNS-01 : le TXT est posé dans pebble-challtestsrv (API de gestion http://127.0.0.1:8055) s'il tourne.
# Usage : faux-ddns.py <dossier> <adresse> <port> <cert.pem> <cle.pem> <jeton attendu>
# Licence : GPL-3.0-or-later
import hashlib, http.server, json, os, ssl, sys, threading, time, urllib.parse, urllib.request

DOSSIER, ADRESSE, PORT, CERT, CLE, JETON = sys.argv[1:7]
VERROU = threading.Lock()


def noter(nom, ligne):
    with VERROU, open(os.path.join(DOSSIER, nom), "a", encoding="utf-8") as f:
        f.write(ligne + "\n")


def challtestsrv(chemin, corps):
    try:
        req = urllib.request.Request("http://127.0.0.1:8055" + chemin, data=json.dumps(corps).encode(), method="POST")
        urllib.request.urlopen(req, timeout=5).read()
        return True
    except OSError:
        return False


class Faux(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def repondre(self, code, corps=b"", entetes=None):
        self.send_response(code)
        for k, v in (entetes or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/ip":
            try:
                ip = open(os.path.join(DOSSIER, "ip")).read().strip()
            except OSError:
                ip = ""
            return self.repondre(200, ip.encode())
        if u.path in ("/update", "/nic/update"):
            if os.path.exists(os.path.join(DOSSIER, "redirection")):
                noter("redirections.log", time.strftime("%H:%M:%S"))
                return self.repondre(302, b"", {"Location": "https://198.51.100.80/vol-de-jeton"})
            if u.path == "/update":
                if q.get("token") != JETON:
                    return self.repondre(200, b"KO")
                if "txt" in q:
                    nom = q.get("domains", "") + ".duckdns.org"
                    hote = "_acme-challenge." + nom + "."
                    ok = challtestsrv("/clear-txt", {"host": hote}) if q.get("clear") == "true" else \
                        challtestsrv("/set-txt", {"host": hote, "value": q["txt"]})
                    noter("txt.log", f"{time.time():.0f} {'efface' if q.get('clear') else 'pose'} {nom} challtestsrv={'oui' if ok else 'non'}")
                    return self.repondre(200, b"OK")
                noter("maj.log", json.dumps({"t": time.time(), "domains": q.get("domains"), "ip": q.get("ip"),
                                             "jeton_sha256": hashlib.sha256(q.get("token", "").encode()).hexdigest()[:12],
                                             "source": self.client_address[0]}))
                return self.repondre(200, b"OK")
            noter("maj.log", json.dumps({"t": time.time(), "hostname": q.get("hostname"), "ip": q.get("myip"),
                                         "auth": bool(self.headers.get("Authorization"))}))
            return self.repondre(200, ("good " + q.get("myip", "")).encode())
        self.repondre(404)


class Serveur(http.server.ThreadingHTTPServer):
    daemon_threads = True


httpd = Serveur((ADRESSE, int(PORT)), Faux)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, CLE)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
