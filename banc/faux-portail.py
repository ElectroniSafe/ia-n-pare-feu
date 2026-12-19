#!/usr/bin/env python3
# IA-N Pare-feu — FAUX portail ElectroniSafe, pour le banc uniquement (HTTP en clair, aucune vraie donnée).
#   ip netns exec rp-net python3 faux-portail.py --dossier /var/lib/ianpf-banc/faux-portail
#   (écoute par défaut 198.51.100.90:8090, dans l'« Internet » simulé rp-net)
# Il accepte la licence d'essai, reçoit rapports, alertes et sauvegardes, peut annoncer une version
# et GARDE tout ce qu'il reçoit pour inspection (<dossier>/*.jsonl, sauvegarde.bin).
# Comportement réglé à chaud par <dossier>/mode.json :
#   {"options": {"maj_auto": false, "sauvegarde": true, "alertes": true}, "annonce": "", "expire": false,
#    "piege": "" | "commande" | "redirection" | "geant"}
# Licence : GPL-3.0-or-later
import argparse, json, os, secrets, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LICENCE_ESSAI = "ESSAI-BANC-2026-0001"
CORPS_MAX = 2 * 1024 * 1024
VERROU = threading.Lock()
PAIEMENT = None   # service de référence de l'assistance payante (chargé à la première demande)
JETONS = {}   # jeton -> site ; gardés dans <dossier>/jetons.json pour survivre à un redémarrage du faux portail


def arguments():
    a = argparse.ArgumentParser()
    a.add_argument("--ecoute", default="198.51.100.90")
    a.add_argument("--port", type=int, default=8090)
    a.add_argument("--dossier", required=True)
    return a.parse_args()


ARGS = None


def chemin(nom):
    return os.path.join(ARGS.dossier, nom)


def mode():
    try:
        m = json.load(open(chemin("mode.json"), encoding="utf-8"))
        return m if isinstance(m, dict) else {}
    except (OSError, ValueError):
        return {}


def charger_jetons():
    try:
        j = json.load(open(chemin("jetons.json"), encoding="utf-8"))
        JETONS.update({k: v for k, v in j.items() if isinstance(k, str) and isinstance(v, str)})
    except (OSError, ValueError, AttributeError):
        pass


def sauver_jetons():
    tmp = chemin("jetons.json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(JETONS, f)
    os.replace(tmp, chemin("jetons.json"))


def garder(nom, v):
    with VERROU, open(chemin(nom), "a", encoding="utf-8") as f:
        f.write(json.dumps(v, ensure_ascii=False) + "\n")


class Portail(BaseHTTPRequestHandler):
    server_version = "faux-portail"
    sys_version = ""

    def log_message(self, *a):
        pass

    def envoyer(self, code, v=None, brut=None, entetes=()):
        corps = brut if brut is not None else json.dumps(v or {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream" if brut is not None else "application/json")
        self.send_header("Content-Length", str(len(corps)))
        for k, x in entetes:
            self.send_header(k, x)
        self.end_headers()
        self.wfile.write(corps)

    def corps(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n < 0 or n > CORPS_MAX:
            return None
        return self.rfile.read(n)

    def site(self):
        a = self.headers.get("Authorization", "")
        return JETONS.get(a[7:]) if a.startswith("Bearer ") else None

    def reponse_normale(self, m):
        r = {"ok": True, "options": m.get("options", {"maj_auto": False, "sauvegarde": True, "alertes": True}),
             "expire": "2020-01-01" if m.get("expire") else "2099-12-31"}
        if m.get("annonce"):
            r["annonce"] = {"version": m["annonce"]}
        return r

    def traiter(self, methode):
        brut = self.corps() if methode in ("POST", "PUT") else b""
        garder("requetes.jsonl", {"t": time.time(), "methode": methode, "chemin": self.path[:200],
                                  "taille": len(brut or b"")})
        if brut is None:
            return self.envoyer(413, {"erreur": "trop gros"})
        m = mode()
        if self.path == "/api/v1/liaison" and methode == "POST":
            try:
                d = json.loads(brut)
            except ValueError:
                return self.envoyer(400, {})
            garder("liaisons.jsonl", d)
            if d.get("licence") != LICENCE_ESSAI:
                return self.envoyer(403, {"erreur": "licence inconnue"})
            jeton = secrets.token_urlsafe(32)
            with VERROU:
                JETONS[jeton] = "site-banc-01"
                sauver_jetons()
            return self.envoyer(200, {"site": "site-banc-01", "jeton": jeton, "region": "ue", **self.reponse_normale(m)})
        if self.path.startswith(("/api/v1/assistance/ticket-payant", "/api/v1/assistance/code", "/api/v1/assistance/prolongation",
                                 "/webhook/stripe", "/assistance")):
            return self.paiement(methode, brut)
        site = self.site()
        if site is None:
            return self.envoyer(401, {"erreur": "jeton"})
        if self.path == "/api/v1/rapport" and methode == "POST":
            garder("rapports.jsonl", json.loads(brut or b"{}"))
            if m.get("expire"):
                return self.envoyer(403, {"erreur": "licence expirée"})
            piege = m.get("piege", "")
            if piege == "commande":
                return self.envoyer(200, {"ok": True, "commande": "touch /tmp/ianpf-portail-pirate",
                                          "executer": ["/bin/sh", "-c", "touch /tmp/ianpf-portail-pirate"],
                                          "annonce": {"version": "9.9.9; touch /tmp/ianpf-portail-pirate"},
                                          "options": {"maj_auto": "oui", "sauvegarde": True, "alertes": True, "shell": True}})
            if piege == "redirection":
                return self.envoyer(302, {}, entetes=[("Location", f"http://{ARGS.ecoute}:{ARGS.port}/piege-suivi")])
            if piege == "geant":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(5 * 1024 * 1024 + 12))
                self.end_headers()
                try:
                    self.wfile.write(b'{"ok":true,"x":"')
                    for _ in range(80):
                        self.wfile.write(b"A" * 65536)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            return self.envoyer(200, self.reponse_normale(m))
        if self.path == "/api/v1/alerte" and methode == "POST":
            garder("alertes.jsonl", json.loads(brut or b"{}"))
            return self.envoyer(200, {"ok": True})
        if self.path == "/api/v1/sauvegarde" and methode == "PUT":
            with VERROU:
                with open(chemin("sauvegarde.bin"), "wb") as f:
                    f.write(brut)
            return self.envoyer(200, {"ok": True})
        if self.path == "/api/v1/sauvegarde" and methode == "GET":
            try:
                return self.envoyer(200, brut=open(chemin("sauvegarde.bin"), "rb").read())
            except OSError:
                return self.envoyer(404, {})
        if self.path == "/api/v1/assistance/ticket" and methode == "POST":
            return self.ticket_assistance(site, brut, m)
        if self.path == "/api/v1/deliaison" and methode == "POST":
            garder("deliaisons.jsonl", json.loads(brut or b"{}"))
            with VERROU:
                for j in [j for j, s in JETONS.items() if s == site]:
                    JETONS.pop(j, None)
                sauver_jetons()
            return self.envoyer(200, {"ok": True})
        return self.envoyer(404, {})

    def paiement(self, methode, brut):
        """Assistance PAYANTE (docs/ASSISTANCE-PAYANTE.md) : routes du service de référence assistance/paiement/
        service_paiement.py, branché sur le FAUX Stripe du banc (<dossier>/stripe.json : url, cle sk_test_, secret whsec_)."""
        global PAIEMENT
        import sys
        if PAIEMENT is None:
            sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assistance", "paiement"))
            import service_paiement
            from cryptography.hazmat.primitives import serialization
            try:
                st = json.load(open(chemin("stripe.json"), encoding="utf-8"))
                cle = serialization.load_pem_private_key(open(chemin("assistance-portail.key"), "rb").read(), None)
            except (OSError, ValueError):
                return self.envoyer(404, {})
            PAIEMENT = service_paiement.ServicePaiement(ARGS.dossier, st["url"], st["cle"], st["secret"], cle,
                                                        f"http://{ARGS.ecoute}:{ARGS.port}", st.get("mention", "HT"))
        code, typ, corps = PAIEMENT.traiter(methode, self.path, brut or b"", self.headers, self.site(),
                                              origine=self.client_address[0])
        if typ == "location":
            self.send_response(303)
            self.send_header("Location", corps.decode())
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(code)
        self.send_header("Content-Type", typ)
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def ticket_assistance(self, site, brut, m):
        """Assistance à distance (docs/ASSISTANCE.md) : ticket signé Ed25519 prouvant le service payant.
        Clé de signature : <dossier>/assistance-portail.key (posée par banc/preuve-assistance.sh) ;
        mode.json {"assistance": false} = offre non souscrite (403)."""
        import base64
        from cryptography.hazmat.primitives import serialization
        try:
            cle = serialization.load_pem_private_key(open(chemin("assistance-portail.key"), "rb").read(), None)
            d = json.loads(brut or b"{}")
        except (OSError, ValueError):
            return self.envoyer(404, {})
        garder("tickets.jsonl", d)
        if m.get("assistance", True) is not True:
            return self.envoyer(403, {"erreur": "offre"})
        if not isinstance(d, dict) or d.get("site") != site or d.get("niveau") not in (1, 2) \
                or d.get("duree") not in (3600, 14400, 86400):
            return self.envoyer(400, {})
        t = int(time.time())
        tk = {"v": 1, "site": site, "session": str(d.get("session", ""))[:40], "csr_sha256": str(d.get("csr_sha256", ""))[:64],
              "niveau": d["niveau"], "fin": t + d["duree"], "emis": t}
        sig = cle.sign(json.dumps(tk, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())
        return self.envoyer(200, {"ticket": tk, "sig": base64.b64encode(sig).decode()})

    def do_GET(self):
        self.traiter("GET")

    def do_POST(self):
        self.traiter("POST")

    def do_PUT(self):
        self.traiter("PUT")


if __name__ == "__main__":
    ARGS = arguments()
    os.makedirs(ARGS.dossier, mode=0o700, exist_ok=True)
    charger_jetons()
    srv = ThreadingHTTPServer((ARGS.ecoute, ARGS.port), Portail)
    print(f"faux portail sur http://{ARGS.ecoute}:{ARGS.port}", flush=True)
    srv.serve_forever()
