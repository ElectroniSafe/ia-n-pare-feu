#!/usr/bin/env python3
# IA-N Pare-feu — FAUX DNS du banc (faux Internet, adresses de documentation). Sans dépendance.
# Pendant la batterie (hors série « installation »), l'Unbound de la box le prend comme SEUL résolveur amont
# (banc/faux-dns-banc.sh on) : aucune requête DNS ne part sur le vrai Internet, et les rejeux qui attendent une
# vraie réponse (NOERROR, SPF/DMARC/MX d'un domaine en p=reject) l'obtiennent ici.
#   - noms connus (table NOMS ci-dessous, + --zone fichier.json) : réponse « faisant autorité » (aa) ;
#   - « *.domaine » = tout sous-domaine ; type absent pour un nom connu : NOERROR sans réponse (+ SOA) ;
#   - tout le reste : NXDOMAIN (+ SOA, cache négatif 60 s).
# Les PIÈGES (relais iCloud, DoH, canari Firefox, domaine de commande d'essai, services en ligne de Rspamd)
# reçoivent ici une VRAIE réponse : un NXDOMAIN vu par un poste prouve donc le blocage par la BOX, jamais
# une absence du nom sur Internet.
# UDP et TCP, IPv4 et IPv6. Journal (option --journal) : heure, client, nom, type, code — pour lister qui interroge.
# Usage : faux-dns.py --ecoute 198.51.100.35 [--ecoute 2001:db8:66::35] [--port 53] [--zone f.json] [--journal f]
# Format de --zone : {"nom.exemple": {"A": ["192.0.2.1"], "TXT": ["v=spf1 -all"], "MX": ["10 mx.nom.exemple"]}}
# Licence : GPL-3.0-or-later
import argparse, ipaddress, json, socket, socketserver, struct, sys, threading, time

A, NS, CNAME, SOA, MX, TXT, AAAA, OPT, ANY = 1, 2, 5, 6, 15, 16, 28, 41, 255
TYPES = {"A": A, "AAAA": AAAA, "TXT": TXT, "MX": MX, "CNAME": CNAME, "NS": NS}
NOMS_TYPES = {v: k for k, v in TYPES.items()} | {SOA: "SOA", ANY: "ANY", 65: "HTTPS", 64: "SVCB", 12: "PTR", 33: "SRV"}
TTL = 60

# témoins NOERROR, domaine en p=reject pour la passerelle mail, pièges : tout en adresses de documentation
NOMS = {
    # témoins « NOERROR » des rejeux (preuve-rejeu-filtrage R14/R22/R23, preuve-filtrage, attendre_dns…)
    "example.com":       {"A": ["198.51.100.80"], "AAAA": ["2001:db8:80::80"]},
    "www.example.com":   {"A": ["198.51.100.80"], "AAAA": ["2001:db8:80::80"]},
    "example.org":       {"A": ["198.51.100.80"]},
    "example.net":       {"A": ["198.51.100.80"]},
    # dépôt des paquets Rspamd (R21 : jamais bloqué en entier) + services en ligne (bloqués pour la box seule)
    "rspamd.com":        {"A": ["198.51.100.81"], "AAAA": ["2001:db8:80::81"]},
    "*.rspamd.com":      {"A": ["198.51.100.81"], "TXT": ["faux-dns banc"]},
    # rejeu-passerelle-rspamd4 : domaine publiant DMARC p=reject (usurpation refusée en 5xx)
    "paypal.com":        {"A": ["203.0.113.26"], "MX": ["10 mx.paypal.com"],
                          "TXT": ["v=spf1 ip4:203.0.113.25 -all"]},
    "_dmarc.paypal.com": {"TXT": ["v=DMARC1; p=reject"]},
    "mx.paypal.com":     {"A": ["203.0.113.25"]},
    "paypal.fr":         {"A": ["203.0.113.26"], "TXT": ["v=spf1 ip4:203.0.113.25 -all"]},
    "_dmarc.paypal.fr":  {"TXT": ["v=DMARC1; p=reject"]},
    # pièges : la box doit répondre NXDOMAIN elle-même (preuve-filtrage F11, DoH, canari)
    "mask.icloud.com":   {"A": ["203.0.113.30"]},
    "mask-h2.icloud.com": {"A": ["203.0.113.30"]},
    "use-application-dns.net": {"A": ["203.0.113.31"]},
    "dns.google":        {"A": ["203.0.113.32"]},
    "cloudflare-dns.com": {"A": ["203.0.113.32"]},
    "dns.quad9.net":     {"A": ["203.0.113.32"]},
    "dns.adguard-dns.com": {"A": ["203.0.113.32"]},
    "doh.mullvad.net":   {"A": ["203.0.113.32"]},
    "dns.mullvad.net":   {"A": ["203.0.113.32"]},
    "dns0.eu":           {"A": ["203.0.113.32"]},
    # domaine de commande d'essai (zone des menaces du banc) : la RPZ de la box doit l'emporter
    "*.c2-test.banc-ianpf.example": {"A": ["198.51.100.66"], "AAAA": ["2001:db8:66::66"]},
    "c2-test.banc-ianpf.example":   {"A": ["198.51.100.66"]},
}


def charger_zone(chemin):
    z = json.load(open(chemin, encoding="utf-8"))
    if not isinstance(z, dict):
        raise ValueError("objet attendu")
    for nom, rr in z.items():
        if not isinstance(rr, dict) or any(t not in TYPES or not isinstance(v, list) for t, v in rr.items()):
            raise ValueError(f"{nom} : types {list(TYPES)} et listes attendus")
        NOMS[nom.lower().rstrip(".")] = rr


def nom_vers_octets(nom):
    out = b""
    for l in nom.rstrip(".").split("."):
        if l:
            b = l.encode("ascii")
            out += bytes([len(b)]) + b
    return out + b"\x00"


def lire_question(m):
    """(nom tel que reçu, octets du nom, type, classe, fin) ; refuse les pointeurs et les noms anormaux."""
    i, lab = 12, []
    while True:
        if i >= len(m):
            raise ValueError("court")
        n = m[i]
        if n == 0:
            i += 1; break
        if n & 0xC0 or n > 63:
            raise ValueError("étiquette")
        lab.append(m[i + 1:i + 1 + n].decode("ascii", "replace")); i += 1 + n
        if i > 12 + 255:
            raise ValueError("long")
    if i + 4 > len(m):
        raise ValueError("court")
    t, c = struct.unpack("!HH", m[i:i + 4])
    return ".".join(lab), m[12:i], t, c, i + 4


def chercher(nom):
    n = nom.lower().rstrip(".")
    if n in NOMS:
        return NOMS[n]
    p = n.split(".")
    for k in range(1, len(p)):
        w = "*." + ".".join(p[k:])
        if w in NOMS:
            return NOMS[w]
    return None


def rdata(t, v):
    if t == A:
        return socket.inet_pton(socket.AF_INET, v)
    if t == AAAA:
        return socket.inet_pton(socket.AF_INET6, v)
    if t == TXT:
        b = v.encode("utf-8"); return b"".join(bytes([len(b[i:i + 255])]) + b[i:i + 255] for i in range(0, max(len(b), 1), 255))
    if t == MX:
        pref, hote = v.split(None, 1); return struct.pack("!H", int(pref)) + nom_vers_octets(hote)
    if t in (CNAME, NS):
        return nom_vers_octets(v)
    raise ValueError(t)


def soa():
    r = nom_vers_octets("faux-dns.banc.test") + nom_vers_octets("hostmaster.banc.test") + struct.pack("!IIIII", 1, 3600, 600, 86400, TTL)
    return b"\x00" + struct.pack("!HHIH", SOA, 1, TTL, len(r)) + r   # propriétaire « . »


def repondre(m):
    """Message de réponse (octets) et (nom, type, code) pour le journal ; None si la requête est inexploitable."""
    if len(m) < 12:
        return None, None
    ident, drap, qd, an, ns, ar = struct.unpack("!HHHHHH", m[:12])
    if drap & 0x8000 or qd != 1:
        return None, None
    try:
        nom, qnom, t, c, fin = lire_question(m)
    except (ValueError, UnicodeDecodeError):
        return struct.pack("!HHHHHH", ident, 0x8000 | (drap & 0x0100) | 1, 0, 0, 0, 0), ("?", "?", "FORMERR")
    edns = ar > 0 and len(m) >= fin + 11 and m[fin] == 0 and struct.unpack("!H", m[fin + 1:fin + 3])[0] == OPT
    opcode = (drap >> 11) & 0xF
    rd = drap & 0x0100
    reps, code = [], 0
    if opcode != 0 or c != 1:
        code = 4   # NOTIMP
    else:
        rr = chercher(nom)
        if rr is None:
            code = 3   # NXDOMAIN
        else:
            for tn, valeurs in rr.items():
                tt = TYPES[tn]
                if t == tt or t == ANY or (tt == CNAME and t != CNAME):
                    for v in valeurs:
                        d = rdata(tt, v)
                        reps.append(b"\xc0\x0c" + struct.pack("!HHIH", tt, 1, TTL, len(d)) + d)
    autorite = [soa()] if (code == 3 or (code == 0 and not reps)) else []
    opt = [b"\x00" + struct.pack("!HHIH", OPT, 1232, 0, 0)] if edns else []
    drap_r = 0x8000 | (opcode << 11) | 0x0400 | rd | 0x0080 | code   # QR, aa, RD recopié, RA
    entete = struct.pack("!HHHHHH", ident, drap_r, 1, len(reps), len(autorite), len(opt))
    rep = entete + qnom + struct.pack("!HH", t, c) + b"".join(reps) + b"".join(autorite) + b"".join(opt)
    return rep, (nom, NOMS_TYPES.get(t, str(t)), {0: "NOERROR", 3: "NXDOMAIN", 4: "NOTIMP"}[code])


JOURNAL = {"f": None, "verrou": threading.Lock()}


def noter(client, info):
    if JOURNAL["f"] and info:
        with JOURNAL["verrou"]:
            JOURNAL["f"].write(f"{time.strftime('%F %T')} {client} {info[0]} {info[1]} {info[2]}\n"); JOURNAL["f"].flush()


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        m, s = self.request
        rep, info = repondre(m)
        if rep is None:
            return
        if len(rep) > (1232 if struct.unpack("!H", rep[10:12])[0] else 512):   # trop long : TC, question seule
            _, qnom, t, c, _ = lire_question(m)
            rep = rep[:2] + struct.pack("!HHHHH", struct.unpack("!H", rep[2:4])[0] | 0x0200, 1, 0, 0, 0) + qnom + struct.pack("!HH", t, c)
        s.sendto(rep, self.client_address); noter(self.client_address[0], info)


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            while True:
                t = self.request.recv(2)
                if len(t) < 2:
                    return
                n = struct.unpack("!H", t)[0]; m = b""
                while len(m) < n:
                    b = self.request.recv(n - len(m))
                    if not b:
                        return
                    m += b
                rep, info = repondre(m)
                if rep is None:
                    return
                self.request.sendall(struct.pack("!H", len(rep)) + rep); noter(self.client_address[0], info)
        except OSError:
            return


def serveurs(adresse, port):
    fam = socket.AF_INET6 if ":" in adresse else socket.AF_INET
    class U(socketserver.ThreadingUDPServer):
        address_family = fam; allow_reuse_address = True; daemon_threads = True
    class T(socketserver.ThreadingTCPServer):
        address_family = fam; allow_reuse_address = True; daemon_threads = True
    return [U((adresse, port), UDP), T((adresse, port), TCP)]


def main():
    ap = argparse.ArgumentParser(description="faux DNS du banc (adresses de documentation)")
    ap.add_argument("--ecoute", action="append", required=True)
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--zone")
    ap.add_argument("--journal")
    o = ap.parse_args()
    for a in o.ecoute:
        ipaddress.ip_address(a)
    if o.zone:
        charger_zone(o.zone)
    if o.journal:
        JOURNAL["f"] = open(o.journal, "a", encoding="utf-8")
    srv = [s for a in o.ecoute for s in serveurs(a, o.port)]
    for s in srv[:-1]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"faux-dns : {', '.join(o.ecoute)} port {o.port}, {len(NOMS)} noms", flush=True)
    srv[-1].serve_forever()


if __name__ == "__main__":
    main()
