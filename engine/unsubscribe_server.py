#!/usr/bin/env python3
"""Minimal unsubscribe HTTP endpoint for turnkey-mailer.

Listens locally (default 127.0.0.1:8080) and handles:
  GET /unsub?token=...
  GET /unsubscribe?token=...
  POST /unsub (one-click style) token in query or form body

Marks token email as suppressed in SQLite. Intended to be behind Caddy/Nginx with HTTPS.
"""
from __future__ import annotations

import argparse
import html
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

_ENGINE_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _ENGINE_DIR.parent
for _p in (str(_ROOT_DIR), str(_ENGINE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from engine.common import ROOT, db_connect, ensure_dirs, get_unsub_email, load_env, log_line, suppress
except ImportError:
    from common import ROOT, db_connect, ensure_dirs, get_unsub_email, load_env, log_line, suppress


class Handler(BaseHTTPRequestHandler):
    env = None
    log_path = None

    def _send(self, code: int, body: str, content_type="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _handle(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path not in ("/unsub", "/unsubscribe", "/unsubscribe/"):
            self._send(404, "<h1>Not found</h1>")
            return
        qs = urllib.parse.parse_qs(parsed.query)
        token = (qs.get("token") or [""])[0].strip()

        # RFC 8058 one-click: body may contain "List-Unsubscribe=One-Click"
        if not token and self.command == "POST":
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            form = urllib.parse.parse_qs(body)
            token = (form.get("token") or [""])[0].strip()

        if not token:
            self._send(400, "<h1>Missing token</h1><p>Use the unsubscribe link from the email.</p>")
            return

        conn = db_connect(self.env)
        email_addr = get_unsub_email(conn, token)
        if not email_addr:
            conn.close()
            self._send(404, "<h1>Invalid unsubscribe link</h1>")
            return

        suppress(conn, email_addr, "unsubscribed", source="unsubscribe_link", detail=token)
        conn.close()
        log_line(self.log_path, f"UNSUBSCRIBED {email_addr}")

        safe = html.escape(email_addr)
        self._send(200, f"""<!doctype html><html><head><meta charset='utf-8'><title>Unsubscribed</title></head>
<body style='font-family:Arial,sans-serif;padding:40px;max-width:640px;margin:auto;line-height:1.5'>
<h1>You're unsubscribed</h1>
<p><strong>{safe}</strong> has been removed from future mailings.</p>
</body></html>""")

    def log_message(self, fmt, *args):
        # quiet default; our own log_line records meaningful events
        return


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--config", default=str(ROOT / "config.env"))
    args = ap.parse_args()

    env = load_env(args.config)
    _, log_dir = ensure_dirs(env)
    Handler.env = env
    Handler.log_path = log_dir / "unsub.log"

    server = HTTPServer((args.host, args.port), Handler)
    print(f"Unsubscribe server listening on http://{args.host}:{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
