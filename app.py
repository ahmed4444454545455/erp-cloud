# -*- coding: utf-8 -*-
"""نظام ERP السحابي - نسخة تعليمية للنشر على استضافة مجانية.
Python stdlib only, no dependencies.
Env vars: PORT, ADMIN_USER, ADMIN_PASSWORD, SECRET_KEY, DATA_DIR
"""
import hashlib, hmac, json, os, secrets, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get("PORT", "8000"))
APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", APP_DIR / "data"))
DATA_FILE = DATA_DIR / "data.json"
AUTH_FILE = DATA_DIR / "auth.json"
SECRET = os.environ.get("SECRET_KEY", "change-me-in-production").encode()
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
DEFAULT_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")


def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()


def stored_auth():
    try:
        return json.loads(AUTH_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None


def check_password(user, pw):
    if user != ADMIN_USER:
        return False
    a = stored_auth()
    if a:
        return hmac.compare_digest(hash_pw(pw, a["salt"]), a["hash"])
    return hmac.compare_digest(pw, DEFAULT_PASSWORD)


def set_password(pw):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_hex(16)
    AUTH_FILE.write_text(json.dumps({"salt": salt, "hash": hash_pw(pw, salt)}), encoding="utf-8")


def make_token():
    exp = str(int(time.time()) + 7 * 24 * 3600)
    sig = hmac.new(SECRET, exp.encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def valid_token(tok):
    try:
        exp, sig = tok.split(".", 1)
        good = hmac.new(SECRET, exp.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, good) and int(exp) > time.time()
    except Exception:
        return False


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_bytes(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def authed(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            part = part.strip()
            if part.startswith("session="):
                return valid_token(part[8:])
        return False

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/api/health":
            return self.send_bytes(200, b"ok", "text/plain")
        if p == "/api/me":
            if self.authed():
                return self.send_bytes(200, b'{"user":"' + ADMIN_USER.encode() + b'"}')
            return self.send_bytes(401, b'{"error":"login required"}')
        if p == "/api/data":
            if not self.authed():
                return self.send_bytes(401, b'{"error":"login required"}')
            if DATA_FILE.exists():
                return self.send_bytes(200, DATA_FILE.read_bytes())
            return self.send_bytes(200, b"null")
        rel = "index.html" if p in ("/", "") else p.lstrip("/")
        f = (APP_DIR / rel).resolve()
        if APP_DIR not in f.parents and f != APP_DIR:
            return self.send_bytes(403, b"forbidden", "text/plain")
        if not f.is_file() or f.name in ("app.py",):
            return self.send_bytes(404, b"not found", "text/plain")
        ctype = {".html": "text/html; charset=utf-8", ".ttf": "font/ttf",
                 ".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8"}.get(
                     f.suffix.lower(), "application/octet-stream")
        self.send_bytes(200, f.read_bytes(), ctype)

    def do_POST(self):
        p = self.path.split("?")[0]
        if p == "/api/login":
            d = self.body_json()
            if check_password(str(d.get("user", "")), str(d.get("password", ""))):
                cookie = f"session={make_token()}; HttpOnly; Path=/; Max-Age=604800; SameSite=Lax"
                return self.send_bytes(200, b'{"ok":true}', extra={"Set-Cookie": cookie})
            return self.send_bytes(401, b'{"error":"bad credentials"}')
        if p == "/api/logout":
            return self.send_bytes(200, b'{"ok":true}',
                                   extra={"Set-Cookie": "session=; HttpOnly; Path=/; Max-Age=0"})
        if not self.authed():
            return self.send_bytes(401, b'{"error":"login required"}')
        if p == "/api/change-password":
            pw = str(self.body_json().get("password", ""))
            if len(pw) < 6:
                return self.send_bytes(400, b'{"error":"short"}')
            set_password(pw)
            return self.send_bytes(200, b'{"ok":true}')
        if p != "/api/data":
            return self.send_bytes(404, b"not found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        try:
            json.loads(body.decode("utf-8"))
        except Exception:
            return self.send_bytes(400, b"bad json", "text/plain")
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if DATA_FILE.exists():
            try:
                (DATA_DIR / "data-backup.json").write_bytes(DATA_FILE.read_bytes())
            except Exception:
                pass
        tmp = DATA_DIR / "data.tmp"
        tmp.write_bytes(body)
        os.replace(tmp, DATA_FILE)
        self.send_bytes(200, b'{"ok":true}')


if __name__ == "__main__":
    print(f"ERP cloud on 0.0.0.0:{PORT}  user={ADMIN_USER}")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
