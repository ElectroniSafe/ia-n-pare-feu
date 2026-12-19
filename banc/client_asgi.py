# IA-N Pare-feu — client d'essai ASGI direct (passage 30, 16/12/2026) : remplaçant minimal de
# fastapi.testclient.TestClient quand httpx est absent (serveur de construction). Utilisé par essai-elevation.py
# (volet interface) et essai-interfaces.py, seulement si « from fastapi.testclient import TestClient » échoue.
# Licence : GPL-3.0-or-later
import json


class Cookies(dict):
    def set(self, nom, valeur):
        self[nom] = valeur


class ClientASGI:
    """Passage 30 : remplaçant minimal de fastapi.testclient.TestClient (qui exige httpx, absent du serveur de
    construction) : requêtes ASGI directes, en-têtes et cookies comme TestClient (aucun Origin ajouté), jamais de
    redirection suivie. Seuls get/post(data, headers), cookies.get, status_code, headers, text et json() servent ici."""

    class Reponse:
        def __init__(self, statut, entetes, corps):
            self.status_code, self.headers, self.content = statut, entetes, corps
            self.text = corps.decode("utf-8", "replace")

        def json(self):
            return json.loads(self.text)

    def __init__(self, app, base_url="https://testserver", follow_redirects=False):
        import urllib.parse as _u
        self.app, self.cookies = app, Cookies()
        b = _u.urlsplit(base_url)
        self.schema, self.hote = b.scheme, b.netloc

    def _requete(self, methode, chemin, data=None, headers=None, cookies=None):
        import asyncio, urllib.parse as _u
        corps = _u.urlencode(data or {}).encode() if data is not None else b""
        chemin, _, qs = chemin.partition("?")
        h = [(b"host", self.hote.encode()), (b"user-agent", b"testclient")]
        tous = dict(self.cookies)
        tous.update(cookies or {})   # cookies de CETTE requête seulement (comme TestClient), non gardés
        if tous:
            h.append((b"cookie", "; ".join(f"{k}={v}" for k, v in tous.items()).encode()))
        if data is not None:
            h += [(b"content-type", b"application/x-www-form-urlencoded"), (b"content-length", str(len(corps)).encode())]
        for k, v in (headers or {}).items():
            h.append((k.lower().encode(), str(v).encode()))
        port = 443 if self.schema == "https" else 80
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": methode,
                 "scheme": self.schema, "path": chemin, "raw_path": chemin.encode(), "query_string": qs.encode(),
                 "root_path": "", "headers": h, "client": ("testclient", 50000), "server": (self.hote, port)}
        msgs, lu = [], [False]

        async def recevoir():
            if not lu[0]:
                lu[0] = True
                return {"type": "http.request", "body": corps, "more_body": False}
            await asyncio.sleep(30)
            return {"type": "http.disconnect"}

        async def envoyer(m):
            msgs.append(m)

        asyncio.run(self.app(scope, recevoir, envoyer))
        debut = next(m for m in msgs if m["type"] == "http.response.start")
        entetes = {}
        for k, v in debut.get("headers", []):
            k, v = k.decode().lower(), v.decode()
            if k == "set-cookie":
                nom, _, reste = v.partition("=")
                val = reste.split(";", 1)[0]
                attrs = reste.lower()
                if val in ("", '""') or "max-age=0" in attrs or "expires=thu, 01 jan 1970" in attrs:
                    self.cookies.pop(nom.strip(), None)
                else:
                    self.cookies[nom.strip()] = val
            entetes[k] = v if k not in entetes else entetes[k] + ", " + v
        return self.Reponse(debut["status"], entetes, b"".join(m.get("body", b"") for m in msgs if m["type"] == "http.response.body"))

    def get(self, chemin, headers=None, cookies=None):
        return self._requete("GET", chemin, None, headers, cookies)

    def post(self, chemin, data=None, headers=None, cookies=None):
        return self._requete("POST", chemin, data or {}, headers, cookies)
