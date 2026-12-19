#!/usr/bin/env python3
# IA-N Pare-feu — « serveur syslog » de TEST du banc (dans rp-net) : reçoit en UDP (514), en TCP (514,
# trames RFC 6587 « octet-counted » ou fin de ligne) et en TLS (6514, RFC 5425), et range chaque message
# reçu, tel quel, dans <dossier>/<transport>.log (une ligne par message). Sert à prouver le format et
# l'arrivée des journaux distants (banc/preuve-systeme.sh). Jamais installé hors banc.
# Usage : recepteur-syslog.py <dossier> <adresse> <cert.pem> <cle.pem>
# Licence : GPL-3.0-or-later
import os, socket, ssl, sys, threading

DOSSIER, ADRESSE, CERT, CLE = sys.argv[1:5]
os.makedirs(DOSSIER, exist_ok=True)
VERROU = threading.Lock()


def ranger(transport, msg):
    with VERROU, open(os.path.join(DOSSIER, transport + ".log"), "a", encoding="utf-8", errors="replace") as f:
        f.write(msg.decode("utf-8", "replace").rstrip("\r\n").replace("\n", "\\n") + "\n")


def trames(transport, conn):
    """Découpe un flux TCP/TLS : « LONGUEUR ESPACE MESSAGE » (octet-counted) ou une ligne par message."""
    tampon = b""
    conn.settimeout(600)
    while True:
        try:
            b = conn.recv(65536)
        except (OSError, ssl.SSLError):
            break
        if not b:
            break
        tampon += b
        while tampon:
            if tampon[:1].isdigit():
                esp = tampon.find(b" ")
                if esp < 0 or not tampon[:esp].isdigit():
                    break
                n = int(tampon[:esp])
                if len(tampon) < esp + 1 + n:
                    break
                ranger(transport, tampon[esp + 1:esp + 1 + n])
                tampon = tampon[esp + 1 + n:]
            else:
                fin = tampon.find(b"\n")
                if fin < 0:
                    break
                ranger(transport + "-ligne", tampon[:fin])
                tampon = tampon[fin + 1:]
    conn.close()


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ADRESSE, 514))
    while True:
        d, _a = s.recvfrom(65535)
        ranger("udp", d)


def serveur_tcp(port, tls):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ADRESSE, port))
    s.listen(16)
    ctx = None
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(CERT, CLE)
    while True:
        c, _a = s.accept()
        if ctx:
            try:
                c.settimeout(10)
                c = ctx.wrap_socket(c, server_side=True)
                with VERROU, open(os.path.join(DOSSIER, "tls-sessions.log"), "a") as f:
                    f.write(f"{c.version()} {c.cipher()[0]}\n")
            except (OSError, ssl.SSLError) as e:
                with VERROU, open(os.path.join(DOSSIER, "tls-refus.log"), "a") as f:
                    f.write(type(e).__name__ + "\n")
                continue
        threading.Thread(target=trames, args=("tls" if tls else "tcp", c), daemon=True).start()


threading.Thread(target=udp, daemon=True).start()
threading.Thread(target=serveur_tcp, args=(514, False), daemon=True).start()
serveur_tcp(6514, True)
