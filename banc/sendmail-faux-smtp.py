#!/usr/bin/env python3
# IA-N Pare-feu — BANC SEULEMENT (P14B-GARDE-IDS, 10/12/2026) : remplaçant de « sendmail -oi -t » pour la preuve
# banc/preuve-alerte-inspection.sh. Lit le message sur l'entrée et le dépose au FAUX serveur SMTP de test
# (banc/courrier-essais/faux_smtp.py, lancé par la preuve dans rp-box sur 127.0.0.1, compte d'ESSAI créé pour la preuve,
# certificat de test). RIEN ne sort du banc ; ni la vraie boîte mail du banc, ni ses comptes ne sont touchés.
#   sendmail-faux-smtp.py <port> <utilisateur> <fichier du mot de passe d'essai> [-oi -t …ignorés]
# Licence : GPL-3.0-or-later
import email, smtplib, ssl, sys

port, utilisateur, fmdp = int(sys.argv[1]), sys.argv[2], sys.argv[3]
brut = sys.stdin.buffer.read()
m = email.message_from_bytes(brut)
dest = [a.strip() for a in (m.get("To") or "").split(",") if "@" in a]
if not dest:
    sys.exit(64)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE          # certificat d'essai auto-signé, connexion locale (127.0.0.1) seulement
with smtplib.SMTP_SSL("127.0.0.1", port, context=ctx, timeout=15) as s:
    s.login(utilisateur, open(fmdp, encoding="utf-8").read().strip())
    s.sendmail("ia-n-pare-feu@banc-ianpf.test", dest, brut)
