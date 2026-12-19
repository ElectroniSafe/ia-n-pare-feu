#!/usr/bin/env python3
# IA-N Pare-feu — générateurs de trafic du BANC pour la preuve QoS (banc/preuve-qos.sh).
# Aucun outil externe (iperf3 facultatif) : TCP plein débit, UDP « visio » avec écho, statistiques.
#   serveur IP --puits P,P --source P --echo P,P   (dans rp-net) puits TCP, source TCP, écho UDP
#   envoi HOTE PORT DUREE N                         N connexions TCP qui envoient à plein débit
#   reception HOTE PORT DUREE N                     N connexions TCP qui reçoivent à plein débit
#   echo HOTE PORT DUREE DEBIT_KBIT TAILLE          flux UDP cadencé + écho : pertes et temps d'aller-retour (JSON)
#   stat-ping                                       lit la sortie de « ping » : médiane, p95, pertes (JSON)
# Cibles : uniquement l'Internet simulé du banc (198.51.100.0/24, plage réservée à la documentation).
# Licence : GPL-3.0-or-later
import json, re, socket, struct, sys, threading, time

BLOC = b"\0" * 65536


def plage_banc(hote):
    if not hote.startswith("198.51.100."):
        raise SystemExit("qos-flux : cible hors du banc refusée")


def stats(rtts, envoyes):
    v = sorted(rtts)
    med = v[len(v) // 2] if v else None
    p95 = v[min(len(v) - 1, int(len(v) * 0.95))] if v else None
    perdus = envoyes - len(v)
    return {"envoyes": envoyes, "recus": len(v), "perdus": perdus,
            "perte_pct": round(100 * perdus / envoyes, 1) if envoyes else 100.0,
            "mediane_ms": round(med, 1) if med is not None else None, "p95_ms": round(p95, 1) if p95 is not None else None}


def serveur(ip, puits, source, echos):
    def accepter(port, gerer):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip, port)); s.listen(64)
        while True:
            c, _a = s.accept()
            threading.Thread(target=gerer, args=(c,), daemon=True).start()

    def puiser(c):
        try:
            while c.recv(262144):
                pass
        except OSError:
            pass
        c.close()

    def fournir(c):
        try:
            while True:
                c.sendall(BLOC)
        except OSError:
            pass
        c.close()

    def echo(port):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((ip, port))
        while True:
            d, a = u.recvfrom(4096)
            u.sendto(d, a)

    for p in puits:
        threading.Thread(target=accepter, args=(p, puiser), daemon=True).start()
    if source:
        threading.Thread(target=accepter, args=(source, fournir), daemon=True).start()
    for p in echos:
        threading.Thread(target=echo, args=(p,), daemon=True).start()
    while True:
        time.sleep(3600)


def tcp(hote, port, duree, n, envoyer):
    plage_banc(hote)
    fin = time.monotonic() + duree
    total = [0]

    def un():
        try:
            s = socket.create_connection((hote, port), timeout=5)
            s.settimeout(2)
            while time.monotonic() < fin:
                if envoyer:
                    s.sendall(BLOC)
                    total[0] += len(BLOC)
                else:
                    total[0] += len(s.recv(262144) or b"")
            s.close()
        except OSError:
            pass
    t = [threading.Thread(target=un) for _ in range(n)]
    for x in t:
        x.start()
    for x in t:
        x.join(duree + 10)
    print(json.dumps({"kbit_s": int(total[0] * 8 / 1000 / duree)}))


def echo_client(hote, port, duree, debit_kbit, taille):
    plage_banc(hote)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.connect((hote, port))
    u.settimeout(0.2)
    intervalle = taille * 8 / (debit_kbit * 1000)
    rtts, n, arret = {}, [0], [False]

    def recevoir():
        while not arret[0]:
            try:
                d = u.recv(4096)
            except OSError:
                continue
            if len(d) >= 12:
                seq, t = struct.unpack("!Id", d[:12])
                rtts.setdefault(seq, (time.monotonic() - t) * 1000)
    r = threading.Thread(target=recevoir, daemon=True)
    r.start()
    debut = time.monotonic()
    pad = b"\0" * max(0, taille - 12)
    while time.monotonic() - debut < duree:
        prochain = debut + n[0] * intervalle
        attente = prochain - time.monotonic()
        if attente > 0:
            time.sleep(attente)
        try:
            u.send(struct.pack("!Id", n[0], time.monotonic()) + pad)
        except OSError:
            pass
        n[0] += 1
    time.sleep(1.5)
    arret[0] = True
    print(json.dumps(stats(list(rtts.values()), n[0])))


def stat_ping():
    texte = sys.stdin.read()
    rtts = [float(x) for x in re.findall(r"time=([\d.]+) ms", texte)]
    m = re.search(r"(\d+) packets transmitted", texte)
    print(json.dumps(stats(rtts, int(m.group(1)) if m else len(rtts))))


def main(a):
    if a[:1] == ["serveur"]:
        opt = {a[i]: a[i + 1] for i in range(2, len(a) - 1, 2)}
        liste = lambda k: [int(x) for x in opt.get(k, "").split(",") if x]
        serveur(a[1], liste("--puits"), int(opt.get("--source", "0") or 0), liste("--echo"))
    elif a[:1] in (["envoi"], ["reception"]):
        tcp(a[1], int(a[2]), float(a[3]), int(a[4]), a[0] == "envoi")
    elif a[:1] == ["echo"]:
        echo_client(a[1], int(a[2]), float(a[3]), int(a[4]), int(a[5]))
    elif a[:1] == ["stat-ping"]:
        stat_ping()
    else:
        raise SystemExit(__doc__ or "usage : voir l'en-tête du fichier")


if __name__ == "__main__":
    main(sys.argv[1:])
