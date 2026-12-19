#!/usr/bin/env python3
# IA-N Pare-feu — faux serveur de statistiques du banc (127.0.0.1:8091) : garde chaque
# message reçu, tel quel, pour vérifier qu'il ne contient rien de plus que ce qui est annoncé.
# Licence : GPL-3.0-or-later
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

JOURNAL = sys.argv[1] if len(sys.argv) > 1 else "/tmp/faux-stats.jsonl"


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = min(int(self.headers.get("Content-Length", 0) or 0), 4096)
        corps = self.rfile.read(n).decode("utf-8", "replace")
        with open(JOURNAL, "a") as f:
            f.write(corps.replace("\n", " ") + "\n")
        self.send_response(204); self.end_headers()


HTTPServer(("127.0.0.1", 8091), H).serve_forever()
