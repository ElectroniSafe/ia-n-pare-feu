#!/usr/bin/env python3
# IA-N Pare-feu — FAUX SERVEUR SMTP d'essai (TLS), pour prouver le mode « défi humain » du nettoyeur de boîtes mail
# sans jamais envoyer un vrai courriel. Utilisé par banc/essai-courrier.py (essais locaux) et banc/preuve-courrier.sh
# (banc : lancé dans l'espace rp-srv, 10.99.0.30:465, certificat de test du Dovecot de test).
# Il accepte : EHLO/HELO, STARTTLS (mode « starttls »), AUTH PLAIN / LOGIN, MAIL, RCPT, DATA, RSET, NOOP, QUIT.
# Chaque message reçu est GARDÉ (liste en mémoire, ou fichier N.eml dans --dossier), avec l'expéditeur
# d'enveloppe et les destinataires ; RIEN n'est relayé.
#   faux_smtp.py --ecoute 10.99.0.30:465 --cert c.pem --cle k.pem --dossier D --utilisateur u --mdp-fichier F
# Licence : GPL-3.0-or-later
import base64, json, os, socketserver, ssl, sys, threading


class Etat:
    def __init__(self, utilisateur="", mdp="", dossier=None):
        self.utilisateur, self.mdp, self.dossier = utilisateur, mdp, dossier
        self.recus, self.auth_refus, self.verrou = [], 0, threading.Lock()

    def garder(self, de, a, donnees):
        with self.verrou:
            self.recus.append({"de": de, "a": list(a), "brut": donnees})
            if self.dossier:
                n = len(self.recus)
                with open(os.path.join(self.dossier, f"{n:04d}.eml"), "wb") as f:
                    f.write(donnees)
                with open(os.path.join(self.dossier, f"{n:04d}.json"), "w", encoding="utf-8") as f:
                    json.dump({"de": de, "a": list(a)}, f)


def fabrique(etat, ctx, mode="ssl"):
    class Gestion(socketserver.StreamRequestHandler):
        def ecrire(self, l):
            self.wfile.write(l.encode() + b"\r\n"); self.wfile.flush()

        def handle(self):
            self.ecrire("220 faux-smtp.banc.test ESMTP essai IA-N")
            authentifie, de, a, tls = False, "", [], mode == "ssl"
            while True:
                l = self.rfile.readline(4096)
                if not l:
                    return
                l = l.decode("utf-8", "replace").rstrip("\r\n")
                cmd = l.split(" ", 1)[0].upper()
                if cmd in ("EHLO", "HELO"):
                    capas = ["250-faux-smtp.banc.test"] + (["250-AUTH PLAIN LOGIN"] if tls else ["250-STARTTLS"]) + ["250 8BITMIME"]
                    for c in capas:
                        self.ecrire(c)
                elif cmd == "STARTTLS" and not tls:
                    self.ecrire("220 go")
                    self.connection = ctx.wrap_socket(self.connection, server_side=True)
                    self.rfile = self.connection.makefile("rb"); self.wfile = self.connection.makefile("wb")
                    tls = True
                elif cmd == "AUTH" and tls:
                    morceaux = l.split()
                    if morceaux[1].upper() == "PLAIN":
                        b = morceaux[2] if len(morceaux) > 2 else (self.ecrire("334 ") or self.rfile.readline().strip().decode())
                        _z, u, m = base64.b64decode(b).decode("utf-8", "replace").split("\0", 2)
                    else:
                        self.ecrire("334 VXNlcm5hbWU6")
                        u = base64.b64decode(self.rfile.readline().strip()).decode()
                        self.ecrire("334 UGFzc3dvcmQ6")
                        m = base64.b64decode(self.rfile.readline().strip()).decode()
                    if (u, m) == (etat.utilisateur, etat.mdp):
                        authentifie = True; self.ecrire("235 2.7.0 ok")
                    else:
                        etat.auth_refus += 1; self.ecrire("535 5.7.8 identifiants refuses")
                elif cmd == "MAIL":
                    if not authentifie:
                        self.ecrire("530 5.7.0 authentification exigee"); continue
                    de, a = l.split(":", 1)[1].split()[0].strip("<>"), []
                    self.ecrire("250 ok")
                elif cmd == "RCPT":
                    a.append(l.split(":", 1)[1].split()[0].strip("<>")); self.ecrire("250 ok")
                elif cmd == "DATA":
                    self.ecrire("354 fin par <CRLF>.<CRLF>")
                    lignes = []
                    while True:
                        x = self.rfile.readline(1 << 20)
                        if not x or x in (b".\r\n", b".\n"):
                            break
                        lignes.append(x[1:] if x.startswith(b"..") else x)
                    etat.garder(de, a, b"".join(lignes))
                    self.ecrire("250 2.0.0 garde (jamais relaye)")
                elif cmd in ("RSET", "NOOP"):
                    self.ecrire("250 ok")
                elif cmd == "QUIT":
                    self.ecrire("221 au revoir"); return
                else:
                    self.ecrire("502 inconnu")
    return Gestion


class Serveur(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, adresse, etat, cert, cle, mode="ssl"):
        self.ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        self.ctx.load_cert_chain(cert, cle)
        self.mode = mode
        super().__init__(adresse, fabrique(etat, self.ctx, mode))

    def get_request(self):
        s, a = self.socket.accept()
        if self.mode != "ssl":
            return s, a
        try:
            return self.ctx.wrap_socket(s, server_side=True), a
        except (ssl.SSLError, OSError):
            s.close(); raise


def demarrer(etat, cert, cle, hote="127.0.0.1", port=0, mode="ssl"):
    srv = Serveur((hote, port), etat, cert, cle, mode)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    a = sys.argv[1:]
    v = {a[i]: a[i + 1] for i in range(0, len(a) - 1, 2)}
    h, _, p = v["--ecoute"].rpartition(":")
    os.makedirs(v["--dossier"], exist_ok=True)
    mdp = open(v["--mdp-fichier"], encoding="utf-8").read().strip()
    e = Etat(v.get("--utilisateur", "essai"), mdp, v["--dossier"])
    Serveur((h, int(p)), e, v["--cert"], v["--cle"], v.get("--mode", "ssl")).serve_forever()
