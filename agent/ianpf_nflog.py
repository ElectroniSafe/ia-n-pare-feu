#!/usr/bin/env python3
# IA-N Pare-feu — lecteur NFLOG des paquets journalisés par nftables (audit DUR-5, 09/12/2026).
# Problème : « log prefix » écrit chaque ligne dans le journal du NOYAU avec « MAC= » (adresses matérielles source et
# destination), que le noyau ajoute lui-même et qu'aucune option nft ne retire ; ces lignes partent dans journald et
# kern.log, hors de la purge à 30 jours du produit.
# Solution : les règles utilisent « log group 46 prefix "ianpf-… " » (NFLOG, rien dans le journal du noyau) et ce
# lecteur, dans l'agent anti-rançon, reçoit les paquets par netlink et ne garde que l'UTILE : préfixe (zone / motif /
# action), interfaces, adresses IP, protocole, ports. Jamais l'adresse matérielle, jamais le contenu du paquet (copie
# limitée aux 96 premiers octets : en-têtes IP et ports seulement).
# Bibliothèque standard seulement (socket netlink NETLINK_NETFILTER) : rien à installer. Il faut CAP_NET_ADMIN (l'agent
# l'a) et le module noyau nfnetlink_log (chargé avec les règles « log group »).
# Lignes produites (même forme que les anciennes lignes du noyau, sans MAC, lues par ianpf_agent et ianpf_regles) :
#   2026-12-09T12:00:00+0100 ianpf-zone IN=br0 OUT= SRC=10.0.0.5 DST=10.0.1.9 PROTO=TCP SPT=51000 DPT=445
# Écrites dans /var/log/ianpf/pare-feu.log (0640, rotation logrotate 30 jours / 50 Mo).
# Licence : GPL-3.0-or-later
import ipaddress, os, socket, struct, sys, time
# Z-B4 (vérification de c287570) : variables IANPF_* d'essai retirées AVANT toute lecture (unité du produit)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_variables  # noqa: E402,F401
sys.path.pop(0)

GROUPE = int(os.environ.get("IANPF_NFLOG_GROUPE", "46"))
JOURNAL = os.environ.get("IANPF_NFLOG_JOURNAL", "/var/log/ianpf/pare-feu.log")
COPIE = 96                       # octets copiés par paquet : en-tête IPv6 (40) + ports, ARP (28) ; jamais la charge utile

NETLINK_NETFILTER = 12
NFNL_SUBSYS_ULOG = 4
NFULNL_MSG_PACKET, NFULNL_MSG_CONFIG = 0, 1
NLM_F_REQUEST, NLM_F_ACK = 1, 4
NLMSG_ERROR, NLMSG_DONE = 2, 3
NFULA_CFG_CMD, NFULA_CFG_MODE = 1, 2
NFULNL_CFG_CMD_BIND, NFULNL_COPY_PACKET = 1, 2
# attributs d'un paquet (linux/netfilter/nfnetlink_log.h) ; NFULA_HWADDR (8), NFULA_HWHEADER (16) : jamais lus
NFULA_PACKET_HDR, NFULA_IFINDEX_INDEV, NFULA_IFINDEX_OUTDEV = 1, 4, 5
NFULA_IFINDEX_PHYSINDEV, NFULA_IFINDEX_PHYSOUTDEV, NFULA_PAYLOAD, NFULA_PREFIX = 6, 7, 9, 10
PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6", 132: "SCTP"}


class ErreurNflog(OSError):
    pass


def _attr(t, valeur):
    n = 4 + len(valeur)
    return struct.pack("=HH", n, t) + valeur + b"\0" * ((4 - n % 4) % 4)


def _message(type_, flags, seq, famille, res_id, attrs=b""):
    corps = struct.pack("=BBH", famille, 0, socket.htons(res_id)) + attrs
    return struct.pack("=IHHII", 16 + len(corps), type_, flags, seq, 0) + corps


def _attente_ack(s, seq):
    fin = time.time() + 2
    while time.time() < fin:
        data = s.recv(65536)
        for type_, _flags, sq, charge in _messages(data):
            if type_ == NLMSG_ERROR and sq == seq:
                err = struct.unpack("=i", charge[:4])[0]
                if err:
                    raise ErreurNflog(-err, f"configuration NFLOG refusée : {os.strerror(-err)}")
                return
    raise ErreurNflog(110, "pas de réponse du noyau (module nfnetlink_log absent ?)")


def ouvrir(groupe=GROUPE, netns=""):
    """Socket netlink abonnée au groupe NFLOG. netns : espace réseau nommé (banc) ; setns ne touche QUE le fil appelant."""
    if netns:
        with open(f"/run/netns/{netns}") as f:
            os.setns(f.fileno(), os.CLONE_NEWNET)
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        s.bind((0, 0))
        t = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG
        s.send(_message(t, NLM_F_REQUEST | NLM_F_ACK, 1, socket.AF_UNSPEC, groupe,
                        _attr(NFULA_CFG_CMD, struct.pack("=B", NFULNL_CFG_CMD_BIND))))
        _attente_ack(s, 1)
        s.send(_message(t, NLM_F_REQUEST | NLM_F_ACK, 2, socket.AF_UNSPEC, groupe,
                        _attr(NFULA_CFG_MODE, struct.pack(">IBx", COPIE, NFULNL_COPY_PACKET))))
        _attente_ack(s, 2)
    except BaseException:
        s.close()
        raise
    return s


def _messages(data):
    i = 0
    while i + 16 <= len(data):
        n, type_, flags, seq, _pid = struct.unpack_from("=IHHII", data, i)
        if n < 16 or i + n > len(data):
            break
        yield type_, flags, seq, data[i + 16:i + n]
        i += (n + 3) & ~3


def _attrs(charge):
    out, i = {}, 0
    while i + 4 <= len(charge):
        n, t = struct.unpack_from("=HH", charge, i)
        if n < 4:
            break
        out[t & 0x3fff] = charge[i + 4:i + n]
        i += (n + 3) & ~3
    return out


def _nom_interface(v):
    if len(v) != 4:
        return ""
    idx = struct.unpack(">I", v)[0]
    try:
        return socket.if_indextoname(idx)
    except OSError:
        return str(idx)


def _ports(proto, l4):
    if proto in (6, 17, 132) and len(l4) >= 4:
        return struct.unpack(">HH", l4[:4])
    return None, None


def analyser(data):
    """Paquets d'un message netlink -> [dict] SANS adresse matérielle : prefixe, entree, sortie, src, dst, proto,
    spt, dpt. Ce qui n'est pas IPv4 / IPv6 / ARP garde seulement préfixe et interfaces."""
    out = []
    for type_, _f, _s, charge in _messages(data):
        if type_ != (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET or len(charge) < 4:
            continue
        a = _attrs(charge[4:])
        p = {"prefixe": a.get(NFULA_PREFIX, b"").split(b"\0", 1)[0].decode("ascii", "replace").strip()[:64],
             "entree": _nom_interface(a.get(NFULA_IFINDEX_PHYSINDEV) or a.get(NFULA_IFINDEX_INDEV, b"")),
             "sortie": _nom_interface(a.get(NFULA_IFINDEX_PHYSOUTDEV) or a.get(NFULA_IFINDEX_OUTDEV, b"")),
             "src": "", "dst": "", "proto": "", "spt": None, "dpt": None}
        hw = struct.unpack(">H", a[NFULA_PACKET_HDR][:2])[0] if len(a.get(NFULA_PACKET_HDR, b"")) >= 2 else 0
        pl = a.get(NFULA_PAYLOAD, b"")
        try:
            if (hw == 0x0800 or (not hw and pl[:1] and pl[0] >> 4 == 4)) and len(pl) >= 20:
                ihl = (pl[0] & 0x0f) * 4
                pr = pl[9]
                p.update(src=str(ipaddress.IPv4Address(pl[12:16])), dst=str(ipaddress.IPv4Address(pl[16:20])),
                         proto=PROTOS.get(pr, str(pr)))
                p["spt"], p["dpt"] = _ports(pr, pl[ihl:])
            elif (hw == 0x86DD or (not hw and pl[:1] and pl[0] >> 4 == 6)) and len(pl) >= 40:
                pr = pl[6]
                p.update(src=str(ipaddress.IPv6Address(pl[8:24])), dst=str(ipaddress.IPv6Address(pl[24:40])),
                         proto=PROTOS.get(pr, str(pr)))
                p["spt"], p["dpt"] = _ports(pr, pl[40:])
            elif hw == 0x0806 and len(pl) >= 28:
                p.update(src=str(ipaddress.IPv4Address(pl[14:18])), dst=str(ipaddress.IPv4Address(pl[24:28])),
                         proto="ARP")
        except (ValueError, IndexError, struct.error):
            pass
        out.append(p)
    return out


def ligne(p, quand=None):
    """Ligne texte compatible avec les lecteurs existants (RE_NFT / RE_L2 de l'agent, RE_LOG de ianpf_regles)."""
    t = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(quand or time.time()))
    morceaux = [t, p["prefixe"] or "ianpf-?", f"IN={p['entree']}", f"OUT={p['sortie']}"]
    if p["src"]:
        morceaux += [f"SRC={p['src']}", f"DST={p['dst']}", f"PROTO={p['proto']}"]
    if p["spt"] is not None:
        morceaux += [f"SPT={p['spt']}", f"DPT={p['dpt']}"]
    return " ".join(morceaux)


def _journaliser(texte):
    try:
        fd = os.open(JOURNAL, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0), 0o640)
        try:
            os.write(fd, (texte + "\n").encode("utf-8", "replace"))
        finally:
            os.close(fd)
        return True
    except OSError:
        return False


def suivre(fonction, groupe=GROUPE, netns="", erreur=None, actif=None):
    """Boucle du fil « nflog » de l'agent : chaque paquet journalisé -> ligne minimisée écrite dans pare-feu.log et
    passée à fonction(ligne). Socket indisponible (module absent, groupe pris) : nouvel essai toutes les 30 s, erreur
    signalée par erreur(exception) (alerte de l'agent au plus 1/h)."""
    ns_fait = False
    while True:
        if actif:
            actif()
        try:
            s = ouvrir(groupe, "" if ns_fait else netns)
            ns_fait = True
        except OSError as e:
            # module nfnetlink_log pas encore chargé = aucune règle « log group » posée (pare-feu pas encore migré) :
            # rien à lire, pas d'alerte ; module présent mais abonnement refusé = vraie panne, signalée
            if erreur and os.path.exists("/proc/net/netfilter/nfnetlink_log"):
                erreur(e)
            time.sleep(30)
            continue
        try:
            while True:
                try:
                    data = s.recv(1 << 16)
                except OSError as e:
                    if e.errno == 105:          # ENOBUFS : rafale plus rapide que la lecture, paquets perdus, on continue
                        continue
                    raise
                if actif:
                    actif()
                for p in analyser(data):
                    l = ligne(p)
                    _journaliser(l)
                    fonction(l + "\n")
        except Exception as e:
            if erreur:
                erreur(e)
            time.sleep(5)
        finally:
            s.close()


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_nflog.py")
    # diagnostic : python3 ianpf_nflog.py [groupe] [netns] -> affiche les lignes minimisées reçues
    g = int(sys.argv[1]) if len(sys.argv) > 1 else GROUPE
    so = ouvrir(g, sys.argv[2] if len(sys.argv) > 2 else "")
    print(f"groupe NFLOG {g} : en écoute", file=sys.stderr, flush=True)
    while True:
        for p in analyser(so.recv(1 << 16)):
            print(ligne(p), flush=True)
