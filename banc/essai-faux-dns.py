#!/usr/bin/env python3
# IA-N Pare-feu — essai hors ligne du faux DNS du banc (banc/faux-dns.py) : IPv4 et IPv6, UDP et TCP, A / AAAA /
# TXT / MX, NXDOMAIN et NOERROR sans réponse (avec SOA), casse de la question gardée, EDNS, troncature sans EDNS.
# Client DNS minimal ici (aucune dépendance) ; « dig » est joué en plus par faux-dns-banc.sh sur le banc.
# Usage : python3 banc/essai-faux-dns.py   (sans root : port 5399 par défaut ; IANPF_ESSAI_DNS_PORT pour changer)
# Licence : GPL-3.0-or-later
import os, socket, struct, subprocess, sys, time
ICI = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("IANPF_ESSAI_DNS_PORT", "5399"))
OK = KO = 0


def verifier(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1; print("OK  ", nom)
    else:
        KO += 1; print("ÉCHEC", nom, detail)


def nom_oct(n):
    return b"".join(bytes([len(l)]) + l.encode() for l in n.split(".")) + b"\x00"


def lire_nom(m, i):
    lab = []
    while True:
        n = m[i]
        if n == 0:
            return ".".join(lab), i + 1
        if n & 0xC0:
            p = struct.unpack("!H", m[i:i + 2])[0] & 0x3FFF
            return ".".join(lab + [lire_nom(m, p)[0]]).strip("."), i + 2
        lab.append(m[i + 1:i + 1 + n].decode()); i += 1 + n


def demander(serveur, nom, t, tcp=False, edns=True):
    q = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 1 if edns else 0) + nom_oct(nom) + struct.pack("!HH", t, 1)
    if edns:
        q += b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    fam = socket.AF_INET6 if ":" in serveur else socket.AF_INET
    if tcp:
        s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(3); s.connect((serveur, PORT))
        s.sendall(struct.pack("!H", len(q)) + q); n = struct.unpack("!H", s.recv(2))[0]; m = b""
        while len(m) < n:
            m += s.recv(n - len(m))
    else:
        s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, (serveur, PORT)); m = s.recv(4096)
    s.close()
    ident, dr, qd, an, ns, ar = struct.unpack("!HHHHHH", m[:12])
    qn, i = lire_nom(m, 12); i += 4
    rep = []
    for _ in range(an + ns):
        _, i = lire_nom(m, i); tt, _, _, ln = struct.unpack("!HHIH", m[i:i + 10]); d = m[i + 10:i + 10 + ln]; i += 10 + ln
        if tt == 1: rep.append(socket.inet_ntop(socket.AF_INET, d))
        elif tt == 28: rep.append(socket.inet_ntop(socket.AF_INET6, d))
        elif tt == 16: rep.append(d[1:1 + d[0]].decode())
        elif tt == 15: rep.append(f"{struct.unpack('!H', d[:2])[0]} {lire_nom(m, i - ln + 2)[0]}")
        elif tt == 6: rep.append("SOA")
    return {"id": ident, "rcode": dr & 0xF, "aa": bool(dr & 0x400), "tc": bool(dr & 0x200), "q": qn, "rep": rep, "ar": ar}


srv = subprocess.Popen([sys.executable, "-I", os.path.join(ICI, "faux-dns.py"), "--ecoute", "127.0.0.1", "--ecoute", "::1",
                        "--port", str(PORT)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
try:
    time.sleep(1.5)
    for s in ("127.0.0.1", "::1"):
        f = "IPv6" if ":" in s else "IPv4"
        r = demander(s, "example.com", 1)
        verifier(f"{f} : example.com A -> NOERROR, aa, 198.51.100.80, OPT rendu", r["rcode"] == 0 and r["aa"] and r["rep"] == ["198.51.100.80"] and r["ar"] == 1, r)
        r = demander(s, "example.com", 28)
        verifier(f"{f} : example.com AAAA", r["rep"] == ["2001:db8:80::80"], r)
        r = demander(s, "_dmarc.paypal.com", 16)
        verifier(f"{f} : _dmarc.paypal.com TXT p=reject", r["rep"] == ["v=DMARC1; p=reject"], r)
        r = demander(s, "paypal.com", 16, tcp=True)
        verifier(f"{f} TCP : paypal.com TXT (SPF -all)", r["rep"] == ["v=spf1 ip4:203.0.113.25 -all"], r)
        r = demander(s, "paypal.com", 15)
        verifier(f"{f} : paypal.com MX", r["rep"] == ["10 mx.paypal.com"], r)
    r = demander("127.0.0.1", "maps.rspamd.com", 1)
    verifier("joker *.rspamd.com : maps.rspamd.com A (piège : la box doit répondre NXDOMAIN à SA boucle locale)", r["rep"] == ["198.51.100.81"], r)
    r = demander("127.0.0.1", "rspamd.com", 1)
    verifier("rspamd.com A (dépôt, R21)", r["rep"] == ["198.51.100.81"], r)
    r = demander("127.0.0.1", "w9.c2-test.banc-ianpf.example", 1)
    verifier("domaine de commande d'essai : répondu ici (seule la RPZ de la box le bloque)", r["rep"] == ["198.51.100.66"], r)
    r = demander("::1", "inconnu-xyz.com", 1)
    verifier("nom inconnu : NXDOMAIN + SOA", r["rcode"] == 3 and r["rep"] == ["SOA"], r)
    r = demander("127.0.0.1", "example.com", 15)
    verifier("type absent : NOERROR sans réponse + SOA", r["rcode"] == 0 and r["rep"] == ["SOA"], r)
    r = demander("127.0.0.1", "ExAmPle.CoM", 1)
    verifier("casse de la question gardée (0x20 d'Unbound)", r["q"] == "ExAmPle.CoM" and r["rep"] == ["198.51.100.80"], r)
    r = demander("127.0.0.1", "example.com", 1, edns=False)
    verifier("sans EDNS : réponse sans OPT", r["ar"] == 0 and r["rep"] == ["198.51.100.80"], r)
finally:
    srv.terminate()
    try:
        srv.wait(3)
    except subprocess.TimeoutExpired:
        srv.kill()
print(f"== essai-faux-dns : {OK} OK, {KO} échec(s)")
sys.exit(1 if KO else 0)
