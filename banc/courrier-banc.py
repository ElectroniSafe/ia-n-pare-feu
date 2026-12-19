#!/usr/bin/env python3
# IA-N Pare-feu — « serveur de messagerie » du banc : accepte tout et range chaque
# message reçu dans un fichier. Sert à vérifier ce que la passerelle laisse passer.
# Licence : GPL-3.0-or-later
import asyncio, os, sys, time

DOSSIER = sys.argv[1] if len(sys.argv) > 1 else "/var/lib/ianpf/banc-courrier"
os.makedirs(DOSSIER, exist_ok=True)


async def client(r, w):
    async def dire(t):
        w.write((t + "\r\n").encode()); await w.drain()
    await dire("220 banc ESMTP")
    donnees, en_data = [], False
    while True:
        l = await r.readline()
        if not l:
            break
        s = l.decode(errors="replace").rstrip("\r\n")
        if en_data:
            if s == ".":
                en_data = False
                nom = os.path.join(DOSSIER, f"{time.time():.6f}.eml")
                open(nom, "w").write("\n".join(donnees)); donnees = []
                await dire("250 recu")
            else:
                donnees.append(s[1:] if s.startswith("..") else s)
            continue
        c = s[:4].upper()
        if c in ("EHLO", "HELO"):
            await dire("250 banc")
        elif c == "DATA":
            en_data = True; await dire("354 fin par .")
        elif c == "QUIT":
            await dire("221 au revoir"); break
        else:
            await dire("250 ok")
    w.close()


async def main():
    srv = await asyncio.start_server(client, "0.0.0.0", 25)
    async with srv:
        await srv.serve_forever()

asyncio.run(main())
