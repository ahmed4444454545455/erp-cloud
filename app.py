# -*- coding: utf-8 -*-
"""نظام ERP السحابي.
Env vars: PORT, ADMIN_USER, ADMIN_PASSWORD, SECRET_KEY, DATA_DIR, DATABASE_URL
If DATABASE_URL is set, state+auth persist in PostgreSQL (Neon/Supabase);
otherwise JSON files under DATA_DIR (local fallback).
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
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DB_MODE = "postgres" if DATABASE_URL else "json"


def _db_url():
    url = DATABASE_URL
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    # Neon/Supabase require SSL; add it when not specified.
    if ("neon.tech" in url or "supabase" in url) and "sslmode=" not in url:
        url += ("&" if "?" in url else "?") + "sslmode=require"
    return url


def _db_conn():
    import psycopg  # psycopg[binary] from requirements.txt
    conn = psycopg.connect(_db_url(), connect_timeout=10)
    with conn.cursor() as cur:
        cur.execute(
            "CREATE TABLE IF NOT EXISTS erp_state ("
            "id TEXT PRIMARY KEY, data JSONB NOT NULL, "
            "updated_at TIMESTAMPTZ NOT NULL DEFAULT now())")
    conn.commit()
    return conn


def _db_get(row_id):
    with _db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT data FROM erp_state WHERE id=%s", (row_id,))
            row = cur.fetchone()
            return row[0] if row else None


def _db_put(row_id, obj):
    from psycopg.types.json import Jsonb
    with _db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO erp_state(id,data,updated_at) VALUES(%s,%s,now()) "
                "ON CONFLICT(id) DO UPDATE SET data=EXCLUDED.data, updated_at=now()",
                (row_id, Jsonb(obj)))
        conn.commit()



def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()


def stored_auth():
    if DB_MODE == "postgres":
        try:
            return _db_get("auth")
        except Exception:
            return None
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
    salt = secrets.token_hex(16)
    auth = {"salt": salt, "hash": hash_pw(pw, salt)}
    if DB_MODE == "postgres":
        _db_put("auth", auth)
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    AUTH_FILE.write_text(json.dumps(auth), encoding="utf-8")


def load_state():
    """Return state object or None."""
    if DB_MODE == "postgres":
        return _db_get("app")
    if DATA_FILE.exists():
        return json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return None


def save_state(obj, raw):
    if DB_MODE == "postgres":
        prev = _db_get("app")
        if prev is not None:
            _db_put("app_backup", prev)
        _db_put("app", obj)
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if DATA_FILE.exists():
        try:
            (DATA_DIR / "data-backup.json").write_bytes(DATA_FILE.read_bytes())
        except Exception:
            pass
    tmp = DATA_DIR / "data.tmp"
    tmp.write_bytes(raw)
    os.replace(tmp, DATA_FILE)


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
            return self.send_bytes(200, json.dumps({"ok": True, "db": DB_MODE}).encode())
        if p == "/api/me":
            if self.authed():
                return self.send_bytes(200, b'{"user":"' + ADMIN_USER.encode() + b'"}')
            return self.send_bytes(401, b'{"error":"login required"}')
        if p == "/api/data":
            if not self.authed():
                return self.send_bytes(401, b'{"error":"login required"}')
            try:
                state = load_state()
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            if state is None:
                return self.send_bytes(200, b"null")
            return self.send_bytes(200, json.dumps(state, ensure_ascii=False).encode())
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
            try:
                set_password(pw)
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            return self.send_bytes(200, b'{"ok":true}')
        if p != "/api/data":
            return self.send_bytes(404, b"not found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        try:
            obj = json.loads(body.decode("utf-8"))
        except Exception:
            return self.send_bytes(400, b"bad json", "text/plain")
        try:
            save_state(obj, body)
        except Exception:
            return self.send_bytes(500, b'{"error":"database unavailable"}')
        self.send_bytes(200, b'{"ok":true}')


if __name__ == "__main__":
    print(f"ERP cloud on 0.0.0.0:{PORT}  user={ADMIN_USER}")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
