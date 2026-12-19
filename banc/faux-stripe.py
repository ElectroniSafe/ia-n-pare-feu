#!/usr/bin/env python3
# IA-N Pare-feu — FAUX Stripe (banc uniquement) : remplace l'API Stripe en MODE TEST quand aucune clé de test n'est
# disponible. Compatible avec ce qu'utilise assistance/paiement/service_paiement.py :
#   POST /v1/checkout/sessions          (Authorization: Bearer sk_test_…, formulaire encodé) -> {id: cs_test_…, url, …}
#   GET  /c/<id>                        page « payer » simulée
#   POST /c/<id>/payer[?mode=...]       le « client » paie : envoie l'événement checkout.session.completed SIGNÉ
#                                       (Stripe-Signature: t=…,v1=HMAC-SHA256(whsec, "t.corps")) au webhook du portail.
#                                       mode=sans_signature | mauvaise_signature | perimee | rejeu | montant_faux : essais de fraude
#   ip netns exec rp-net python3 faux-stripe.py --ecoute 198.51.100.91 --port 8091 --webhook URL --secret whsec_…
# Licence : GPL-3.0-or-later
import argparse, hashlib, hmac, json, secrets, threading, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SESSIONS = {}
DERNIER = {}
VERROU = threading.Lock()
A = None


def signer(corps, t=None, secret=None):
    t = int(t or time.time())
    v1 = hmac.new((secret or A.secret).encode(), f"{t}.".encode() + corps, hashlib.sha256).hexdigest()
    return f"t={t},v1={v1}"


def envoyer_webhook(cs, mode=""):
    obj = dict(cs, payment_status="paid", status="complete")
    if mode == "montant_faux":
        obj["amount_total"] = 1
    ev = {"id": "evt_test_" + secrets.token_hex(12), "object": "event", "type": "checkout.session.completed",
          "data": {"object": obj}, "livemode": False}
    corps = json.dumps(ev).encode()
    if mode == "rejeu" and DERNIER.get("corps"):
        corps, entete = DERNIER["corps"], DERNIER["entete"]
    elif mode == "sans_signature":
        entete = ""
    elif mode == "mauvaise_signature":
        entete = signer(corps, secret="whsec_faux")
    elif mode == "perimee":
        entete = signer(corps, t=time.time() - 3600)
    else:
        entete = signer(corps)
    if not mode:
        DERNIER.update(corps=corps, entete=entete)
    req = urllib.request.Request(A.webhook, corps, method="POST", headers={"Content-Type": "application/json", "Stripe-Signature": entete})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read(2000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(2000).decode("utf-8", "replace")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def rep(self, code, v, typ="application/json"):
        b = v if isinstance(v, bytes) else json.dumps(v).encode()
        self.send_response(code)
        self.send_header("Content-Type", typ)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        brut = self.rfile.read(min(n, 100000))
        u = urllib.parse.urlsplit(self.path)
        if u.path == "/v1/checkout/sessions":
            if not self.headers.get("Authorization", "").startswith("Bearer sk_test_"):
                return self.rep(401, {"error": {"message": "clé de test exigée"}})
            f = dict(urllib.parse.parse_qsl(brut.decode()))
            cs = {"id": "cs_test_" + secrets.token_hex(12), "object": "checkout.session", "mode": f.get("mode"),
                  "amount_total": int(f.get("line_items[0][price_data][unit_amount]", "0")), "currency": f.get("line_items[0][price_data][currency]"),
                  "metadata": {k[9:-1]: v for k, v in f.items() if k.startswith("metadata[")}, "payment_status": "unpaid",
                  "customer": "cus_test_banc", "livemode": False}
            cs["url"] = f"http://{A.ecoute}:{A.port}/c/{cs['id']}"
            with VERROU:
                SESSIONS[cs["id"]] = cs
            return self.rep(200, cs)
        parts = u.path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "c" and parts[2] == "payer" and parts[1] in SESSIONS:
            mode = dict(urllib.parse.parse_qsl(u.query)).get("mode", "")
            st, txt = envoyer_webhook(SESSIONS[parts[1]], mode)
            return self.rep(200, {"webhook": st, "reponse": txt})
        return self.rep(404, {})

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path).path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "c" and parts[1] in SESSIONS:
            cs = SESSIONS[parts[1]]
            return self.rep(200, f"<p>FAUX Stripe (banc) : {cs['amount_total'] / 100:.2f} {cs['currency']}</p>".encode(), "text/html")
        return self.rep(404, {})


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--ecoute", default="198.51.100.91"); p.add_argument("--port", type=int, default=8091)
    p.add_argument("--webhook", required=True); p.add_argument("--secret", required=True)
    A = p.parse_args()
    ThreadingHTTPServer((A.ecoute, A.port), H).serve_forever()
