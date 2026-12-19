#!/usr/bin/env python3
# IA-N Pare-feu — BANC : P15B-SORTIE (10/12/2026). Relevé d'une capture pcap de la SORTIE de eno2 (banc/capture-sortie.sh).
#   capture-sortie-analyse.py <fichier.pcap> <depuis-epoch> "<réseaux locaux>" [adresses permises…]
# Compte les paquets RÉELLEMENT sortis (en-têtes lus dans la capture, jamais un nom trouvé dans un texte) :
#   - destination hors des réseaux locaux (lien local, multidiffusion et diffusion exclus) ;
#   - OU requête DNS (port de destination 53 ou 853), même vers le routeur du réseau local.
# Ne compte pas : adresses permises (liste fixe donnée par la batterie), NTP de chrony (udp 123, D-CAPTURE-NTP : compté
# à part, SEULEMENT sous le verrou nft de la garde, CS_NTP_VERROU=1).
# Capture absente, en-tête illisible ou format inconnu = « sortie=1 », code 1 (jamais « 0 » par défaut). Seul le
# DERNIER paquet peut être tronqué (écriture en cours) : il est ignoré.
# Dernière ligne : « sortie=N » ; code 0 si N = 0.
# Licence : GPL-3.0-or-later
import ipaddress
import os, struct, sys, time


def refus(msg):
    print("capture illisible : " + msg)
    print("sortie=1")
    sys.exit(1)


def paquets(chemin):
    try:
        b = open(chemin, "rb").read()
    except OSError as x:
        refus("%s (%s)" % (chemin, x.strerror))
    if len(b) < 24:
        refus("en-tête absent")
    magie = b[:4]
    if magie in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magie in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        refus("format inconnu (pcap attendu)")
    nano = magie in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    lien = struct.unpack(e + "I", b[20:24])[0]
    i = 24
    while i < len(b):
        if i + 16 > len(b):
            break                                    # dernier en-tête en cours d'écriture
        s, us, incl, _ = struct.unpack(e + "IIII", b[i:i + 16])
        if i + 16 + incl > len(b):
            break                                    # dernier paquet tronqué
        yield s + us / (1e9 if nano else 1e6), lien, b[i + 16:i + 16 + incl]
        i += 16 + incl


def couche_ip(lien, d):
    """(version, données IP) ou None. Ethernet (1, VLAN compris), Linux cooked v1 (113) et v2 (276), brut (101)."""
    if lien == 1:
        if len(d) < 14:
            return None
        t, o = struct.unpack("!H", d[12:14])[0], 14
        while t in (0x8100, 0x88a8) and len(d) >= o + 4:
            t, o = struct.unpack("!H", d[o + 2:o + 4])[0], o + 4
    elif lien == 113:
        if len(d) < 16:
            return None
        t, o = struct.unpack("!H", d[14:16])[0], 16
    elif lien == 276:
        if len(d) < 20:
            return None
        t, o = struct.unpack("!H", d[0:2])[0], 20
    elif lien == 101:
        return (d[0] >> 4, d) if d else None
    else:
        return ("?", d)
    if t == 0x0800:
        return 4, d[o:]
    if t == 0x86dd:
        return 6, d[o:]
    return None                                      # ARP et autres : pas de l'IP


def entete(v, p):
    """(destination, protocole, port de destination ou None)."""
    if v == 4 and len(p) >= 20:
        ihl = (p[0] & 0x0F) * 4
        dst, proto = ipaddress.ip_address(p[16:20]), p[9]
        frag = struct.unpack("!H", p[6:8])[0] & 0x1FFF
        q = p[ihl:]
    elif v == 6 and len(p) >= 40:
        dst, proto, q, frag = ipaddress.ip_address(p[24:40]), p[6], p[40:], 0
        # en-têtes d'extension courants (saut par saut, routage, destination)
        while proto in (0, 43, 60) and len(q) >= 8:
            proto, q = q[0], q[(q[1] + 1) * 8:]
    else:
        return None
    port = struct.unpack("!H", q[2:4])[0] if proto in (6, 17) and frag == 0 and len(q) >= 4 else None
    return dst, proto, port


def main():
    if len(sys.argv) < 4:
        print("usage : capture-sortie-analyse.py <pcap> <depuis> \"<réseaux>\" [permis…]")
        print("sortie=1")
        return 1
    chemin, depuis = sys.argv[1], float(sys.argv[2] or 0)
    try:
        locaux = [ipaddress.ip_network(r, strict=False) for r in sys.argv[3].split()]
        permis = {ipaddress.ip_address(a) for a in sys.argv[4:] if a.strip()}
    except ValueError as x:
        refus("paramètre invalide (%s)" % x)
    if not locaux:
        refus("aucun réseau local donné (tout serait une sortie : refus plutôt qu'un faux relevé)")
    n, ntp, vus, lignes = 0, 0, 0, []
    for ts, lien, d in paquets(chemin):
        if ts < depuis:
            continue
        vus += 1
        ip = couche_ip(lien, d)
        if ip is None:
            continue
        if ip[0] == "?":
            refus("type de lien %s inconnu" % lien)
        e = entete(*ip)
        if e is None:
            n += 1
            lignes.append("%.6f IP illisible (compté comme sortie)" % ts)
            continue
        dst, proto, port = e
        if dst in permis:
            continue
        # D-CAPTURE-NTP (a) avec verrou : l'UDP 123 n'est exclu que si la garde de la batterie ne laisse sortir que
        # chrony (CS_NTP_VERROU=1, règle « meta skuid _chrony » posée et relue) ; sans verrou, c'est une sortie
        if proto == 17 and port == 123 and os.environ.get("CS_NTP_VERROU") == "1":
            ntp += 1
            continue
        dns = proto in (6, 17) and port in (53, 853)
        local = (dst.is_link_local or dst.is_multicast or str(dst) == "255.255.255.255"
                 or any(dst.version == r.version and dst in r for r in locaux))
        if dns or not local:
            n += 1
            nom = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"}.get(proto, "proto %d" % proto)
            lignes.append("%s %s -> %s%s%s" % (time.strftime("%H:%M:%S", time.localtime(ts)), nom, dst,
                                               ":%d" % port if port is not None else "", " (DNS)" if dns else ""))
    for l in lignes[:50]:
        print("  PAQUET SORTI " + l)
    if len(lignes) > 50:
        print("  … %d autre(s)" % (len(lignes) - 50))
    if ntp:
        print("  (NTP de chrony, seul permis par le verrou de la garde, D-CAPTURE-NTP : %d paquet(s), hôte, hors produit)" % ntp)
    print("  (%d paquet(s) capturé(s) relevé(s) depuis %s)" % (vus, time.strftime("%H:%M:%S", time.localtime(depuis))))
    print("sortie=%d" % n)
    return 0 if n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
