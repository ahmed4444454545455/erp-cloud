# -*- coding: utf-8 -*-
"""نظام ERP السحابي.
Env vars: PORT, ADMIN_USER, ADMIN_PASSWORD, SECRET_KEY, DATA_DIR, DATABASE_URL
If DATABASE_URL is set, state+auth persist in PostgreSQL (Neon/Supabase);
otherwise JSON files under DATA_DIR (local fallback).
"""
import base64, copy, datetime, hashlib, hmac, json, os, re, secrets, threading, time
DATA_LOCK = threading.RLock()
from xml.sax.saxutils import escape as xml_escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get("PORT", "8000"))
APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", APP_DIR / "data"))
DATA_FILE = DATA_DIR / "data.json"
AUTH_FILE = DATA_DIR / "auth.json"
USERS_FILE = DATA_DIR / "users.json"
COMPANIES_FILE = DATA_DIR / "companies.json"
REVOKED_FILE = DATA_DIR / "revoked_tokens.json"
DEFAULT_COMPANY_ID = "default"
SECRET = (os.environ.get("SECRET_KEY") or secrets.token_hex(32)).encode()
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
DEFAULT_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
BASE_DOMAIN = os.environ.get("BASE_DOMAIN", "").strip().lower().strip(".")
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



# ---------- companies (tenants) ----------
def _load_companies_raw():
    if DB_MODE == "postgres":
        try:
            return _db_get("companies")
        except Exception:
            return None
    try:
        return json.loads(COMPANIES_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None

def save_companies(companies):
    if DB_MODE == "postgres":
        _db_put("companies", companies)
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    COMPANIES_FILE.write_text(json.dumps(companies, ensure_ascii=False),
                              encoding="utf-8")

def load_companies():
    """Registry of tenants; existing single-company data becomes default."""
    companies = _load_companies_raw()
    if not companies:
        companies = [{"id": DEFAULT_COMPANY_ID, "code": "main",
                      "name": "الشركة الافتراضية", "active": True,
                      "seedMode": "demo", "createdAt": int(time.time())}]
        try:
            save_companies(companies)
            # migrate legacy single-tenant state row/file to default tenant
            if DB_MODE == "postgres":
                if _db_get("app:" + DEFAULT_COMPANY_ID) is None:
                    legacy = _db_get("app")
                    if legacy is not None:
                        _db_put("app:" + DEFAULT_COMPANY_ID, legacy)
            else:
                scoped = DATA_DIR / ("data-" + DEFAULT_COMPANY_ID + ".json")
                if not scoped.exists() and DATA_FILE.exists():
                    DATA_DIR.mkdir(parents=True, exist_ok=True)
                    scoped.write_bytes(DATA_FILE.read_bytes())
        except Exception:
            pass
    return companies

def company_by_id(cid):
    for c in load_companies():
        if c.get("id") == cid:
            return c
    return None

def company_by_code(code):
    code = str(code or "").strip().lower()
    for c in load_companies():
        if str(c.get("code", "")).lower() == code:
            return c
    return None

def company_admin(cid):
    for u in load_users():
        if u.get("companyId") == cid and u.get("role") == "admin":
            return u
    return None

def subscription_status(c):
    """(expired, days_left_or_None) from subscriptionEnd; no end = open."""
    end = str((c or {}).get("subscriptionEnd") or "").strip()
    if not end:
        return False, None
    try:
        end_d = datetime.date.fromisoformat(end)
    except Exception:
        return False, None
    days = (end_d - datetime.date.today()).days
    return days < 0, days

def public_company(c, include_admin=False):
    out = {"id": c["id"], "code": c.get("code", ""), "name": c.get("name", ""),
           "active": c.get("active", True), "seedMode": c.get("seedMode", "demo"),
           "subscriptionNote": c.get("subscriptionNote", ""),
           "subscriptionStart": c.get("subscriptionStart", ""),
           "subscriptionEnd": c.get("subscriptionEnd", "")}
    expired, days_left = subscription_status(c)
    out["subscriptionExpired"] = expired
    out["subscriptionDaysLeft"] = days_left
    if include_admin:
        adm = company_admin(c["id"])
        out["adminUsername"] = adm["username"] if adm else ""
        out["adminName"] = adm.get("name", "") if adm else ""
    return out

def valid_date(v):
    if not v:
        return True
    try:
        time.strptime(v, "%Y-%m-%d")
        return True
    except Exception:
        return False


RESERVED_SUBDOMAINS = {"www", "app", "api", "admin", "mail"}

def subdomain_of(host):
    """Tenant subdomain from Host, or None for base/onrender/local hosts.

    BASE_DOMAIN (e.g. erp.example.com) pins the base: ahmed.erp.example.com
    -> "ahmed"; the base itself and www -> None. Without it, any host with
    3+ labels uses its first label, except *.onrender.com / localhost / IPs
    which keep the current username+password login."""
    host = str(host or "").split(",")[0].strip().lower()
    host = host.split(":")[0].strip(".")
    if not host or host == "localhost" or re.fullmatch(r"[0-9.]+", host):
        return None
    if host == "onrender.com" or host.endswith(".onrender.com"):
        return None
    if BASE_DOMAIN:
        if host in (BASE_DOMAIN, "www." + BASE_DOMAIN):
            return None
        if host.endswith("." + BASE_DOMAIN):
            sub = host[:-(len(BASE_DOMAIN) + 1)].split(".")[-1]
            return None if sub in RESERVED_SUBDOMAINS else sub
        return None
    labels = host.split(".")
    if len(labels) < 3 or labels[0] in RESERVED_SUBDOMAINS:
        return None
    return labels[0]

def host_company(host):
    """(company_or_None, subdomain_or_None) for a Host header value."""
    sub = subdomain_of(host)
    if not sub:
        return None, None
    comp = company_by_code(sub)
    if comp and comp.get("active", True):
        return comp, sub
    return None, sub

# ---------- users / roles / permissions ----------
MODULES = ["dash", "acc", "inv", "sales", "purch", "pos", "mfg", "hr", "rep", "set"]
ACTIONS = ["view", "create", "edit", "delete", "post"]
def _p(**kw):
    base = {m: [] for m in MODULES}
    base.update(kw)
    return base
V, C, E, D, P = "view", "create", "edit", "delete", "post"
# Segregation of duties: each role sees and acts only in its own
# department (home shows only permitted modules). The one exception:
# the accountant also gets inventory VIEW-only (read the basics, no
# operations). Products/vendors/customers/payments/stock quantities a
# role needs inside its own screens come via VIEW_MULTI below, without
# opening the other module. No role except admin deletes by default.
ROLE_PERMS = {
    "admin": {m: list(ACTIONS) for m in MODULES},
    "accountant": _p(dash=[V], acc=[V, C, E, P], inv=[V], rep=[V]),
    "sales": _p(dash=[V], sales=[V, C, E, P], rep=[V]),
    "purchases": _p(dash=[V], purch=[V, C, E, P], rep=[V]),
    "inventory": _p(dash=[V], inv=[V, C, E, P], rep=[V]),
    "cashier": _p(dash=[V], pos=[V, C, E, P], rep=[V]),
    "manufacturing": _p(dash=[V], mfg=[V, C, E, P], rep=[V]),
    "hr": _p(dash=[V], hr=[V, C, E, P], rep=[V]),
    "viewer": _p(dash=[V], acc=[V], inv=[V], sales=[V], purch=[V], pos=[V], mfg=[V], hr=[V], rep=[V]),
}
# Previous (v14) defaults: untouched stored copies migrate to the new
# own-department defaults automatically; customized perms are preserved.
PREV_ROLE_PERMS = {
    "accountant": _p(dash=[V], acc=[V, C, E, P], inv=[V], sales=[V],
                     purch=[V], pos=[V], mfg=[V], hr=[V], rep=[V]),
    "sales": _p(dash=[V], sales=[V, C, E, P], pos=[V, C, E, P], inv=[V], acc=[V], rep=[V]),
    "purchases": _p(dash=[V], purch=[V, C, E, P], mfg=[V], inv=[V], acc=[V], rep=[V]),
    "inventory": _p(dash=[V], inv=[V, C, E, P], mfg=[V, C, E, P], sales=[V], purch=[V], rep=[V]),
    "cashier": _p(dash=[V], pos=[V, C, E, P], inv=[V], rep=[V]),
    "manufacturing": _p(dash=[V], mfg=[V, C, E, P], inv=[V], purch=[V], rep=[V]),
    "hr": _p(dash=[V], hr=[V, C, E, P], acc=[V], rep=[V]),
    "viewer": _p(dash=[V], acc=[V], inv=[V], sales=[V], purch=[V], pos=[V], mfg=[V], hr=[V], rep=[V]),
    "admin": {m: list(ACTIONS) for m in MODULES},
}
# Pre-7.1 defaults, only to detect untouched (non-customized) stored perms
# so corrected defaults apply to them automatically; customized preserved.
OLD_ROLE_PERMS = {
    "accountant": _p(dash=[V], acc=[V, C, E, D, P], inv=[V], sales=[V, P],
                     purch=[V, P], hr=[V], rep=[V]),
    "sales": _p(dash=[V], sales=[V, C, E, P], inv=[V], acc=[V], rep=[V]),
    "purchases": _p(dash=[V], purch=[V, C, E, P], inv=[V], acc=[V], rep=[V]),
    "inventory": _p(dash=[V], inv=[V, C, E, D, P], sales=[V], purch=[V], rep=[V]),
    "hr": _p(dash=[V], hr=[V, C, E, D, P], acc=[V], rep=[V]),
    "viewer": _p(dash=[V], acc=[V], inv=[V], sales=[V], purch=[V], hr=[V], rep=[V]),
    "admin": {m: list(ACTIONS) for m in MODULES},
}
def _norm_perms(perms):
    if not isinstance(perms, dict):
        return {}
    return {m: [a for a in ACTIONS if a in (perms.get(m) or [])]
            for m in MODULES}
def _perms_equal(a, b):
    return _norm_perms(a) == _norm_perms(b)
def is_customized(user_rec):
    stored = user_rec.get("perms") or {}
    if not stored:
        return False
    if user_rec.get("permsCustom"):
        return True
    role = user_rec.get("role", "viewer")
    # untouched copy of old (or current) defaults = not customized
    if _perms_equal(stored, OLD_ROLE_PERMS.get(role, {})):
        return False
    if _perms_equal(stored, PREV_ROLE_PERMS.get(role, {})):
        return False
    if _perms_equal(stored, ROLE_PERMS.get(role, {})):
        return False
    return True
ROLE_NAMES = {"admin": "مدير النظام", "accountant": "محاسب", "sales": "مبيعات",
              "purchases": "مشتريات", "inventory": "مخزون", "cashier": "كاشير نقطة بيع",
              "manufacturing": "تصنيع", "hr": "موارد بشرية",
              "viewer": "مشاهدة فقط"}

def load_users():
    if DB_MODE == "postgres":
        try:
            users = _db_get("users") or []
        except Exception:
            users = []
    else:
        try:
            users = json.loads(USERS_FILE.read_text(encoding="utf-8"))
        except Exception:
            users = []
    for u in users:  # legacy users belong to the default company
        u.setdefault("companyId", DEFAULT_COMPANY_ID)
    return users

def save_users(users):
    if DB_MODE == "postgres":
        _db_put("users", users)
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    USERS_FILE.write_text(json.dumps(users, ensure_ascii=False), encoding="utf-8")

def perms_of(user_rec):
    if user_rec.get("super") or user_rec.get("role") == "admin":
        return {m: list(ACTIONS) for m in MODULES}
    perms = {m: list(v) for m, v in ROLE_PERMS.get(user_rec.get("role", "viewer"),
                                                    ROLE_PERMS["viewer"]).items()}
    if is_customized(user_rec):
        for m, acts in (user_rec.get("perms") or {}).items():
            if m in MODULES:
                perms[m] = [a for a in acts if a in ACTIONS]
    return perms

def find_user(username, company_id=None):
    for u in load_users():
        if u.get("username") == username and \
                (company_id is None or u.get("companyId") == company_id):
            return u
    return None

def public_user(u):
    return {"username": u["username"], "name": u.get("name", u["username"]),
            "role": u.get("role", "viewer"), "active": u.get("active", True),
            "companyId": u.get("companyId", DEFAULT_COMPANY_ID),
            "customized": is_customized(u),
            "perms": u.get("perms") or {}}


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
    return authenticate(user, pw) is not None

def authenticate(user, pw, company_code=""):
    user = str(user or "").strip()
    # username@companycode form
    if "@" in user:
        user, _, suffix = user.partition("@")
        if suffix and not company_code:
            company_code = suffix
    company = company_by_code(company_code) if company_code else None
    if company_code and not company:
        return None
    if user == ADMIN_USER:
        a = stored_auth()
        ok = (hmac.compare_digest(hash_pw(pw, a["salt"]), a["hash"]) if a
              else bool(DEFAULT_PASSWORD)
              and hmac.compare_digest(pw, DEFAULT_PASSWORD))
        if ok:
            cid = company["id"] if company else DEFAULT_COMPANY_ID
            return {"username": ADMIN_USER, "name": "مدير النظام العام",
                    "role": "admin", "active": True, "super": True,
                    "companyId": cid}
        return None
    # Login is username + password only (no company code on the login
    # screen); the company is chosen inside Settings after login. If the
    # same username exists in several companies, the password decides.
    candidates = [u for u in load_users() if u.get("username") == user]
    if company:
        candidates = [u for u in candidates
                      if u.get("companyId") == company["id"]]
    matches = []
    for u in candidates:
        if not u.get("active", True):
            continue
        comp = company_by_id(u.get("companyId", DEFAULT_COMPANY_ID))
        if not comp or not comp.get("active", True):
            continue
        if subscription_status(comp)[0]:
            continue  # subscription expired: auto-suspended
        if hmac.compare_digest(hash_pw(pw, u["salt"]), u["hash"]):
            matches.append(u)
    if len(matches) == 1:
        return matches[0]
    return None


def set_password(pw, username=None, company_id=None):
    salt = secrets.token_hex(16)
    if username and username != ADMIN_USER:
        users = load_users()
        for u in users:
            if u["username"] == username and \
                    (company_id is None or u.get("companyId") == company_id):
                u["salt"], u["hash"] = salt, hash_pw(pw, salt)
                u["pwChangedAt"] = int(time.time()*1000)
        save_users(users)
        return
    auth = {"salt": salt, "hash": hash_pw(pw, salt),
            "changedAt": int(time.time()*1000)}
    if DB_MODE == "postgres":
        _db_put("auth", auth)
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    AUTH_FILE.write_text(json.dumps(auth), encoding="utf-8")


def _state_file(company_id, backup=False):
    cid = re.sub(r"[^A-Za-z0-9_-]", "", str(company_id)) or DEFAULT_COMPANY_ID
    return DATA_DIR / (f"data-{cid}" + ("-backup" if backup else "") + ".json")

def load_state(company_id=DEFAULT_COMPANY_ID):
    """Return the tenant's state object or None."""
    if DB_MODE == "postgres":
        state = _db_get("app:" + company_id)
        if state is None and company_id == DEFAULT_COMPANY_ID:
            state = _db_get("app")  # legacy row before migration
        return state
    f = _state_file(company_id)
    if f.exists():
        return json.loads(f.read_text(encoding="utf-8"))
    if company_id == DEFAULT_COMPANY_ID and DATA_FILE.exists():
        return json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return None


def save_state(obj, raw, company_id=DEFAULT_COMPANY_ID):
    if DB_MODE == "postgres":
        prev = _db_get("app:" + company_id)
        if prev is not None:
            _db_put("app_backup:" + company_id, prev)
        _db_put("app:" + company_id, obj)
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    f = _state_file(company_id)
    if f.exists():
        try:
            _state_file(company_id, backup=True).write_bytes(f.read_bytes())
        except Exception:
            pass
    import uuid as _uuid
    tmp = DATA_DIR / ("data-" + company_id + "-" + _uuid.uuid4().hex + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, f)

def delete_company_state(company_id):
    if DB_MODE == "postgres":
        import psycopg
        with _db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM erp_state WHERE id IN (%s,%s)",
                            ("app:" + company_id, "app_backup:" + company_id))
            conn.commit()
        return
    for backup in (False, True):
        try:
            _state_file(company_id, backup=backup).unlink()
        except Exception:
            pass


def make_token(username=ADMIN_USER, company_id=DEFAULT_COMPANY_ID):
    now = int(time.time())
    exp = str(now + 7 * 24 * 3600)
    user_b64 = base64.urlsafe_b64encode(username.encode()).decode().rstrip("=")
    # jti makes every issued token unique, so revoking one session can
    # never accidentally revoke a fresh login in the same millisecond.
    payload = (f"{exp}|{user_b64}|{company_id}|{int(time.time()*1000)}"
               f"|{secrets.token_hex(8)}")
    sig = hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def token_user(tok):
    """Return (username, company_id) from a valid token, else None.

    Old tokens (exp.username / exp.sig) map to the default company."""
    try:
        payload, sig = tok.rsplit(".", 1)
        good = hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return None
        if "|" in payload:
            bits = payload.split("|")
            exp, user_b64, company_id = bits[0], bits[1], bits[2]
            iat = int(bits[3]) if len(bits) > 3 else 0
            if int(exp) <= time.time():
                return None
            username = base64.urlsafe_b64decode(
                user_b64 + "=" * (-len(user_b64) % 4)).decode()
            return username, company_id or DEFAULT_COMPANY_ID, iat
        bits = payload.split(".", 1)
        if int(bits[0]) <= time.time():
            return None
        return (bits[1] if len(bits) > 1 else ADMIN_USER), DEFAULT_COMPANY_ID, 0
    except Exception:
        return None


def valid_token(tok):
    return token_user(tok) is not None


# ---------- server-side token revocation (logout really logs out) ----------
# Tokens are stateless HMAC, so clearing the cookie alone left a copied
# token valid for 7 days. Revoked token hashes (never the token itself)
# are persisted until the token's own expiry, in the same store as the
# rest of the data (Postgres row or JSON file).
def load_revoked():
    """{sha256(token): exp_epoch}; None if the store cannot be read."""
    if DB_MODE == "postgres":
        try:
            data = _db_get("revoked_tokens")
        except Exception:
            return None
        return data if isinstance(data, dict) else {}
    if not REVOKED_FILE.exists():
        return {}
    try:
        data = json.loads(REVOKED_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return None

def _save_revoked(revoked):
    if DB_MODE == "postgres":
        _db_put("revoked_tokens", revoked)
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = DATA_DIR / ("revoked-" + secrets.token_hex(6) + ".tmp")
    tmp.write_text(json.dumps(revoked), encoding="utf-8")
    os.replace(tmp, REVOKED_FILE)

def _token_hash(tok):
    return hashlib.sha256(str(tok).encode()).hexdigest()

def revoke_token(tok):
    """Revoke one session token. True if stored (or already invalid)."""
    if not tok or token_user(tok) is None:
        return True  # nothing valid to revoke
    try:
        exp = int(str(tok).rsplit(".", 1)[0].split("|")[0].split(".")[0])
    except Exception:
        exp = int(time.time()) + 7 * 24 * 3600
    with DATA_LOCK:
        revoked = load_revoked()
        if revoked is None:
            return False
        now = int(time.time())
        revoked = {h: e for h, e in revoked.items()
                   if isinstance(e, (int, float)) and e > now}
        revoked[_token_hash(tok)] = exp
        try:
            _save_revoked(revoked)
        except Exception:
            return False
    return True

def token_revoked(tok):
    revoked = load_revoked()
    if revoked is None:
        return True  # fail closed: revocation store unreadable
    exp = revoked.get(_token_hash(tok))
    return bool(exp and exp > time.time())


# ---------- server-side permission guard on state save ----------
COLLECTION_MODULE = {
    "accounts": "acc", "analytic": "acc", "journals": "acc", "payments": "acc",
    "items": "inv", "productCategories": "inv", "uoms": "inv",
    "warehouses": "inv", "locations": "inv",
    "stockOps": "inv", "movements": "inv",
    "customers": "sales", "sales": "sales",
    "suppliers": "purch", "purch": "purch", "purchaseAgreements": "purch",
    "bankStatements": "acc", "recurringEntries": "acc", "assets": "acc",
    "budgets": "acc", "currencies": "acc", "sequences": "acc",
    "fiscalClosings": "acc", "taxReturns": "acc",
    "fxRevaluations": "acc", "cutoffs": "acc", "activities": "acc", "attachmentsMeta": "acc",
    "crmLeads": "sales", "pricelistRules": "sales",
    "recurringInvoices": "sales", "portalTokens": "sales",
    "emailTemplates": "sales", "reservations": "inv", "stockRoutes": "inv",
    "qualityChecks": "inv", "landedCosts": "purch", "vendorQuotes": "purch",
    "approvals": "purch", "expenseClaims": "hr",
    "posSessions": "pos", "posOrders": "pos",
    "boms": "mfg", "workCenters": "mfg", "manufacturingOrders": "mfg",
    "employees": "hr", "departments": "hr", "attendance": "hr",
    "leaveRequests": "hr", "leaveTypes": "hr", "employeeLoans": "hr",
    "employeeContracts": "hr",
    "payrollRuns": "hr",
    "onboardingTasks": "acc", "reconciliationModels": "acc",
    "accountTags": "acc", "accountGroups": "acc", "journalBooks": "acc",
    "paymentMethods": "acc", "assetModels": "acc", "deferredModels": "acc",
    "taxGrids": "acc", "taxGroups": "acc", "fiscalPositions": "acc",
    "analyticPlans": "acc", "analyticDistributions": "acc",
    "followUpLevels": "acc", "lockDates": "acc", "pettyCash": "acc",
    "savedFilters": "acc", "chatterNotes": "acc", "customFields": "set",
    "quotationTemplates": "sales", "shippingMethods": "sales",
    "putawayRules": "inv",
}
SETTINGS_KEYS = ["company", "generalSettings", "journalSettings",
                 "invSettings", "hrSettings", "lockDate", "moduleSettings"]
# side-effect collections created by posting in another module
SIDE_EFFECT = {"journals", "payments", "stockOps", "movements"}
# Every top-level state key the client may legitimately send. Anything
# else is rejected on save/restore instead of being stored blindly
# (a non-admin could otherwise stash arbitrary keys, and a restore
# could smuggle foreign structure into the tenant state).
EXTRA_STATE_KEYS = {"auditLog", "_rev", "inventoryDiff", "lastBackupAt"}
KNOWN_STATE_KEYS = set(COLLECTION_MODULE) | set(SETTINGS_KEYS) | EXTRA_STATE_KEYS
_DICT_KEYS = {"company", "generalSettings", "journalSettings",
              "invSettings", "hrSettings", "moduleSettings"}

def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) \
        and v == v and abs(v) != float("inf")

def _valid_ymd(v):
    if not isinstance(v, str):
        return False
    try:
        datetime.date.fromisoformat(v)
        return len(v) == 10
    except Exception:
        return False

def validate_state_structure(state, old=None, strict=False):
    """Arabic error string if the state shape is not trustworthy.

    Unknown top-level keys are rejected; on a normal save a key that
    already exists unchanged in the stored state is grandfathered so a
    legacy tenant is not bricked, but adding/changing one is refused.
    strict=True (restore) rejects unknown keys outright and requires
    the core collections to be present."""
    if not isinstance(state, dict):
        return "بيانات غير صالحة"
    for key in state:
        if key not in KNOWN_STATE_KEYS:
            if strict or not (isinstance(old, dict) and key in old
                              and old[key] == state[key]):
                return "مفتاح بيانات غير معروف: " + str(key)[:60]
    if not isinstance(state.get("accounts"), list) or \
            (strict and not state["accounts"]):
        return "بيانات غير صالحة: دليل الحسابات مفقود"
    if strict:
        for coll in ("journals", "sales", "purch", "customers",
                     "suppliers", "items"):
            if not isinstance(state.get(coll), list):
                return "نسخة غير مكتملة: " + coll + " مفقودة"
        if not isinstance(state.get("company"), dict) or \
                not str(state["company"].get("name") or "").strip():
            return "نسخة غير صالحة: بيانات المنشأة مفقودة"
    for coll in COLLECTION_MODULE:
        lst = state.get(coll)
        if lst is None:
            continue
        if not isinstance(lst, list):
            return "سجلات غير صالحة في " + coll
        ids = []
        for rec in lst:
            if not isinstance(rec, dict) or rec.get("id") in (None, "") \
                    or not isinstance(rec.get("id"), (str, int)) \
                    or isinstance(rec.get("id"), bool):
                return "سجلات غير صالحة في " + coll
            ids.append(str(rec["id"]))
        if len(ids) != len(set(ids)):
            return "معرفات مكررة في " + coll
    for key in _DICT_KEYS:
        if state.get(key) is not None and not isinstance(state[key], dict):
            return "إعدادات غير صالحة في " + key
    lock = state.get("lockDate")
    if lock not in (None, "") and not _valid_ymd(lock):
        return "تاريخ قفل الفترة غير صالح"
    if state.get("auditLog") is not None and (
            not isinstance(state["auditLog"], list) or any(
                not isinstance(r, dict) for r in state["auditLog"])):
        return "سجل التدقيق غير صالح"
    if state.get("inventoryDiff") is not None and \
            not _is_num(state["inventoryDiff"]):
        return "بيانات غير صالحة في inventoryDiff"
    if state.get("lastBackupAt") is not None and \
            not isinstance(state["lastBackupAt"], str):
        return "بيانات غير صالحة في lastBackupAt"
    if state.get("_rev") is not None and not _is_num(state["_rev"]):
        return "بيانات غير صالحة في _rev"
    if not strict:
        return None
    # Restore-only deep checks (a normal save must not brick a legacy
    # tenant over one old record): lines numeric, posted journals
    # balanced, amounts numeric.
    for coll in ("journals", "sales", "purch", "stockOps", "posOrders",
                 "manufacturingOrders", "payrollRuns"):
        for rec in state.get(coll) or []:
            lines = rec.get("lines")
            if lines is None:
                continue
            if not isinstance(lines, list) or any(
                    not isinstance(l, dict) for l in lines):
                return "بنود غير صالحة في " + coll
            for l in lines:
                for f in ("debit", "credit", "qty", "price", "discount",
                          "tax", "cost", "amount", "net"):
                    if l.get(f) is not None and not _is_num(l[f]):
                        return "قيمة رقمية غير صالحة في " + coll
    for j in state.get("journals") or []:
        if j.get("state") == "posted" or j.get("posted"):
            dr = sum(float(l.get("debit") or 0) for l in j.get("lines") or [])
            cr = sum(float(l.get("credit") or 0) for l in j.get("lines") or [])
            if abs(dr - cr) > 0.01:
                return "قيد مرحّل غير متوازن: " + str(j.get("ref") or "")
    for coll in ("sales", "purch"):
        for rec in state.get(coll) or []:
            for f in ("discount", "vat"):
                if rec.get(f) is not None and not _is_num(rec[f]):
                    return "قيمة رقمية غير صالحة في " + coll
    for rec in state.get("payments") or []:
        if rec.get("amount") is not None and not _is_num(rec["amount"]):
            return "مبلغ دفعة غير صالح"
    return None

# ---------- period lock (lockDate), enforced on the server ----------
# Transactional collections whose dated, finalised records may not be
# added, edited, moved or deleted inside the locked period. The check
# diffs old vs new, so unchanged locked records in an unrelated save
# pass, and it uses the OLD lockDate: unlocking and editing a locked
# record in the same save is refused (unlock first, then edit).
LOCKED_COLLECTIONS = {
    "journals", "payments", "sales", "purch", "stockOps", "movements",
    "bankStatements", "payrollRuns", "employeeLoans", "expenseClaims",
    "posOrders", "posSessions", "manufacturingOrders", "assets",
    "fiscalClosings", "taxReturns", "fxRevaluations", "cutoffs",
    "attendance", "leaveRequests", "purchaseAgreements",
}
# marker-only edits that legitimately touch a locked record afterwards:
# reversal link, and bank/cash clearing of an already-posted payment.
_LOCK_MARKER_KEYS = {"reversedBy", "clearing", "clearedDate", "clearedRef"}

def _record_date(coll, rec):
    """Effective YYYY-MM-DD of a record, or '' if it has none."""
    if coll == "payrollRuns" and rec.get("month"):
        m = str(rec["month"])[:7]
        try:
            y, mo = int(m[:4]), int(m[5:7])
            import calendar as _cal
            return datetime.date(y, mo, _cal.monthrange(y, mo)[1]).isoformat()
        except Exception:
            return ""
    if coll == "fiscalClosings" and rec.get("year"):
        return str(rec["year"])[:4] + "-12-31"
    if coll == "taxReturns":
        v = rec.get("to") or rec.get("date") or ""
        return v if _valid_ymd(v) else ""
    for f in ("date", "startDate", "fromDate", "purchaseDate", "start"):
        v = rec.get(f)
        if _valid_ymd(v):
            return v
    return ""

def _lock_applies(coll, rec):
    """Only finalised records are locked; drafts stay editable."""
    state = rec.get("state")
    if coll == "journals":
        return bool(rec.get("posted")) or state in (None, "", "posted")
    if coll in ("sales", "purch"):
        return bool(rec.get("posted")) or state == "posted"
    if coll == "stockOps":
        return state in (None, "", "done")
    if coll == "payrollRuns":
        return state not in (None, "", "draft")
    if coll == "expenseClaims":
        return state not in ("draft", "مسودة", "مرفوض")
    if coll == "leaveRequests":
        return state not in ("draft", "مسودة", "مرفوض", "rejected")
    if coll == "manufacturingOrders":
        return state in ("done", "confirmed", "posted", "مكتمل")
    if coll == "posOrders":
        return state not in ("draft", "مسودة", "cancelled", "ملغي")
    return True

def lock_violation(old, new):
    """Arabic error if the save touches the locked period, else None."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        return None
    lock = old.get("lockDate")
    if not _valid_ymd(lock):
        return None
    for coll in LOCKED_COLLECTIONS:
        old_by = {str(r.get("id")): r for r in (old.get(coll) or [])
                  if isinstance(r, dict)}
        new_by = {str(r.get("id")): r for r in (new.get(coll) or [])
                  if isinstance(r, dict)}
        for rid, rec in new_by.items():
            prev = old_by.get(rid)
            if prev is None:  # added
                if _lock_applies(coll, rec) and \
                        _record_date(coll, rec) and \
                        _record_date(coll, rec) <= lock:
                    return (f"الفترة مقفلة حتى {lock} — لا يمكن إضافة "
                            f"سجل بتاريخ داخلها في {coll}")
            elif prev != rec:  # changed
                diff = {k for k in set(prev) | set(rec)
                        if prev.get(k) != rec.get(k)}
                if diff <= _LOCK_MARKER_KEYS:
                    continue
                dates = [d for d in (_record_date(coll, prev),
                                     _record_date(coll, rec)) if d]
                if dates and min(dates) <= lock and (
                        _lock_applies(coll, prev)
                        or _lock_applies(coll, rec)):
                    return (f"الفترة مقفلة حتى {lock} — لا يمكن تعديل "
                            f"سجل بتاريخ داخلها في {coll}")
        for rid, rec in old_by.items():  # removed
            if rid not in new_by and _lock_applies(coll, rec) and \
                    _record_date(coll, rec) and \
                    _record_date(coll, rec) <= lock:
                return (f"الفترة مقفلة حتى {lock} — لا يمكن حذف "
                        f"سجل بتاريخ داخلها في {coll}")
    return None

def _is_posted(rec):
    return bool(rec.get("posted")) or rec.get("state") in (
        "posted", "done", "confirmed", "approved", "paid", "معتمد", "مدفوع")

def guard_save(user_rec, old, new):
    """Return Arabic error string if the change exceeds permissions."""
    # Unknown keys bind everyone. The period lock binds non-admins;
    # admin/super own the lock and may delete/edit locked documents.
    err = validate_state_structure(new, old=old)
    if err:
        return err
    if not (user_rec.get("super") or user_rec.get("role") == "admin"):
        err = lock_violation(old, new)
        if err:
            return err
    if user_rec.get("super"):
        return None
    perms = perms_of(user_rec)
    def can(module, action):
        return action in perms.get(module, [])
    if old is None:
        return "إنشاء البيانات الأولى للأدمن فقط" if not can("set", "edit") else None
    for key in SETTINGS_KEYS:
        if key not in old or old.get(key) is None:
            # first-time migration adding the key — except actually
            # setting a period lock, which needs settings permission
            if key == "lockDate" and new.get(key) and not can("set", "edit"):
                return "لا تملك صلاحية تعديل الإعدادات"
            continue
        ov, nv = old.get(key), new.get(key)
        if ov != nv and not can("set", "edit"):
            return "لا تملك صلاحية تعديل الإعدادات"
    if len(new.get("auditLog") or []) < len(old.get("auditLog") or []):
        return "لا يمكن حذف سجل التدقيق"
    # Legitimate side effects only from posting in the owning workflow:
    # sales/purchases posting creates journals, payments and stock ops;
    # HR payroll posting creates journals. Customer invoices and vendor
    # bills live in the sales/purch collections but are Accounting
    # documents (Accounting -> invoices/bills menus), so an accountant
    # with acc create/edit/post works on invoice-kind records there --
    # never on quotes/orders/RFQs -- and posting one legitimately
    # creates its journal/payment/stock op and refreshes item cost.
    def _coll_changed(coll):
        o = {r.get("id"): r for r in (old.get(coll) or []) if isinstance(r, dict)}
        n = {r.get("id"): r for r in (new.get(coll) or []) if isinstance(r, dict)}
        return o != n
    INVOICE_KINDS = ("فاتورة", "إشعار دائن")
    def _is_invoice(r):
        return isinstance(r, dict) and r.get("kind") in INVOICE_KINDS
    # invoice documents this save posts (draft -> posted): their linked
    # journals/ops may be replaced in the same save (repost cleanup)
    posting_doc_ids = set()
    for coll in ("sales", "purch"):
        o = {r.get("id"): r for r in (old.get(coll) or []) if isinstance(r, dict)}
        for r in (new.get(coll) or []):
            if _is_invoice(r) and _is_posted(r) and \
                    not _is_posted(o.get(r.get("id"), {})):
                posting_doc_ids.add(r.get("id"))
    side_allowed = set()
    side_create = set()
    if (can("sales", "post") and _coll_changed("sales")) or \
       (can("purch", "post") and _coll_changed("purch")) or \
       (can("acc", "post") and posting_doc_ids):
        side_allowed |= {"journals", "payments", "stockOps", "movements",
                         "items"}
        side_create |= {"journals", "payments", "stockOps", "movements"}
    if can("hr", "post") and (_coll_changed("payrollRuns") or
                              _coll_changed("employeeLoans") or
                              _coll_changed("expenseClaims")):
        side_allowed |= {"journals", "payments"}
        side_create |= {"journals", "payments"}
    if can("pos", "post") and _coll_changed("posOrders"):
        side_allowed |= {"journals", "payments", "stockOps", "movements"}
        side_create |= {"journals", "payments", "stockOps", "movements"}
    if can("mfg", "post") and _coll_changed("manufacturingOrders"):
        side_allowed |= {"journals", "payments", "stockOps", "movements", "items"}
        side_create |= {"journals", "payments", "stockOps", "movements", "items"}
    # bank-statement reconciliation moves suspense -> bank (clearing journal)
    if (can("acc", "post") or can("acc", "edit")) and _coll_changed("bankStatements"):
        side_allowed |= {"journals", "payments"}
        side_create |= {"journals", "payments"}
    # products are also managed from Sales/Purchases; categories from Accounting settings
    # partners are also managed from Accounting (Customers/Vendors menus);
    # activities/attachments/approvals/landed costs from each app's daily menu
    MULTI_MODULE = {"items": ["inv", "sales", "purch"],
                    "productCategories": ["inv", "acc"],
                    "customers": ["sales", "acc"],
                    "suppliers": ["purch", "acc"],
                    "activities": ["acc", "inv", "sales", "purch", "hr"],
                    "attachmentsMeta": ["acc", "inv", "sales", "purch", "hr"],
                    "approvals": ["purch", "hr"],
                    "landedCosts": ["purch", "inv"],
                    "savedFilters": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
                    "chatterNotes": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
                    "customFields": ["set", "acc", "inv", "sales", "purch"],
              # own-screen basics without opening the other module:
              # stock quantities for sales/purchasing/POS/manufacturing,
              # stock operations for manufacturing, payment status for
              # sales/purchasing document lists
              "movements": ["inv", "sales", "purch", "pos", "mfg"],
              "stockOps": ["inv", "mfg"],
              "payments": ["acc", "sales", "purch"]}
    for coll, module in COLLECTION_MODULE.items():
        modules = MULTI_MODULE.get(coll, [module])
        def can_any(action, modules=modules):
            return any(can(m, action) for m in modules)
        old_list = old.get(coll) or []
        new_list = new.get(coll) or []
        old_by = {r.get("id"): r for r in old_list if isinstance(r, dict)}
        new_by = {r.get("id"): r for r in new_list if isinstance(r, dict)}
        added = [r for i, r in new_by.items() if i not in old_by]
        removed = [r for i, r in old_by.items() if i not in new_by]
        changed = [r for i, r in new_by.items()
                   if i in old_by and r != old_by[i]]
        side = coll in side_allowed
        # Accounting documents inside sales/purch: invoice-kind records
        # follow acc permissions; orders/quotes keep their own module.
        acc_doc = coll in ("sales", "purch")
        def _derived_only(r):
            # state/progress refresh the client recomputes on every
            # render (refreshAllOrderStates) + posting link fields
            o = old_by.get(r.get("id"), {})
            keys = set(o) | set(r)
            return all(o.get(k) == r.get(k) for k in keys
                       if k not in ("state", "posted", "postedAt",
                                    "progress", "journalId", "stockOpId",
                                    "returnOpId", "reversedBy",
                                    "reversalOf", "clearing",
                                    "clearedDate", "clearedRef"))
        if added and not (can_any("create") or coll in side_create or
                          (acc_doc and can("acc", "create") and
                           all(_is_invoice(r) for r in added))):
            return f"لا تملك صلاحية إنشاء في وحدة {module}"
        if removed and not can_any("delete"):
            # posting replaces this document's own linked journals/ops
            linked = coll in ("journals", "payments", "stockOps",
                              "movements") and posting_doc_ids and all(
                r.get("docId") in posting_doc_ids or
                r.get("sourceDocId") in posting_doc_ids
                for r in removed)
            if not linked:
                return f"لا تملك صلاحية حذف في وحدة {module}"
        if changed and not (can_any("edit") or side):
            def _changed_ok(r):
                if acc_doc and _is_invoice(r) and can("acc", "edit"):
                    return True
                if _derived_only(r) and (can_any("post") or
                                         can_any("view")):
                    return True
                return False
            if not all(_changed_ok(r) for r in changed):
                return f"لا تملك صلاحية تعديل في وحدة {module}"
        if coll == "journals":
            for r in added + changed:
                if r.get("state") == "posted":
                    dr = sum(float(l.get("debit") or 0) for l in r.get("lines") or [])
                    cr = sum(float(l.get("credit") or 0) for l in r.get("lines") or [])
                    if abs(dr - cr) > 0.01:
                        return "قيد مرحّل غير متوازن: " + str(r.get("ref") or "")
        for r in added + changed:
            was = _is_posted(old_by.get(r.get("id"), {}))
            if _is_posted(r) and not was and not (
                    can_any("post") or side or
                    (acc_doc and _is_invoice(r) and can("acc", "post"))):
                return f"لا تملك صلاحية ترحيل/اعتماد في وحدة {module}"
    return None



def restore_company_error(meta, data, old_state, comp):
    """Arabic error if a backup does not belong to this establishment.

    The current client strips the _backup envelope and posts only
    {data}, so identity is checked from the data itself (company name
    and VAT against the stored state); when the envelope is present
    its companyCode/company must match too. Placeholder/empty stored
    identity (fresh tenant) does not block a first restore."""
    meta = meta if isinstance(meta, dict) else {}
    if meta.get("app") not in (None, "", "erp-cloud"):
        return "ملف النسخة ليس من هذا النظام"
    code = str(meta.get("companyCode") or "").strip().lower()
    if code and comp and code != str(comp.get("code") or "").lower():
        return "النسخة الاحتياطية لمنشأة أخرى (الكود لا يطابق هذه المنشأة)"
    new_co = data.get("company") or {}
    new_name = str(new_co.get("name") or "").strip()
    meta_name = str(meta.get("company") or "").strip()
    if meta_name and new_name and meta_name != new_name:
        return "بيانات المنشأة في النسخة غير متسقة"
    old_co = (old_state or {}).get("company") or {}
    old_name = str(old_co.get("name") or "").strip()
    placeholders = {"", "اسم المنشأة", "الشركة الافتراضية"}
    if old_name not in placeholders and new_name != old_name:
        return ("النسخة الاحتياطية لمنشأة أخرى — اسم المنشأة في النسخة "
                "لا يطابق المنشأة الحالية")
    if not old_state and comp:
        reg_name = str(comp.get("name") or "").strip()
        if meta_name and reg_name not in placeholders \
                and meta_name != reg_name:
            return "النسخة الاحتياطية لمنشأة أخرى"
    old_vat = str(old_co.get("vat") or "").strip()
    new_vat = str(new_co.get("vat") or "").strip()
    if old_vat and new_vat and old_vat != new_vat:
        return ("النسخة الاحتياطية لمنشأة أخرى — الرقم الضريبي لا يطابق "
                "المنشأة الحالية")
    return None

# ---------- server-side data visibility (least privilege) ----------
# A logged-in user only receives collections of modules they may view;
# hidden collections are restored from the stored state on save, so a
# filtered client can never wipe data it was not allowed to see.
VIEW_MULTI = {"items": ["inv", "sales", "purch", "pos", "mfg"],
              "productCategories": ["inv", "acc", "sales", "purch"],
              "uoms": ["inv", "sales", "purch"],
              "warehouses": ["inv", "sales", "purch", "pos", "mfg"],
              "locations": ["inv", "sales", "purch", "pos", "mfg"],
              "customers": ["sales", "pos", "acc"],
              "suppliers": ["purch", "acc"],
              "sales": ["sales", "acc"],
              "purch": ["purch", "acc"],
              "activities": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
              "attachmentsMeta": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
              "savedFilters": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
              "chatterNotes": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
              "approvals": ["purch", "hr"],
              "landedCosts": ["purch", "inv"],
              "customFields": ["set", "acc", "inv", "sales", "purch"],
              # own-screen basics without opening the other module:
              # stock quantities for sales/purchasing/POS/manufacturing,
              # stock operations for manufacturing, payment status for
              # sales/purchasing document lists
              "movements": ["inv", "sales", "purch", "pos", "mfg"],
              "stockOps": ["inv", "mfg"],
              "payments": ["acc", "sales", "purch"]}
# reference data every working screen needs (names/codes only in practice);
# accounts stay visible so journals/invoices can label lines, amounts live
# in journals/payments which are filtered by the acc module.
ALWAYS_VIEW = {"accounts", "analytic"}
HIDDEN_KEYS = {"auditLog": "set"}  # manager review only

def hidden_collections(user_rec):
    if user_rec.get("super") or user_rec.get("role") == "admin":
        return set()
    perms = perms_of(user_rec)
    hidden = set()
    for coll, module in COLLECTION_MODULE.items():
        mods = VIEW_MULTI.get(coll, [module])
        if coll in ALWAYS_VIEW:
            continue
        if not any("view" in perms.get(m, []) for m in mods):
            hidden.add(coll)
    for key, module in HIDDEN_KEYS.items():
        if "view" not in perms.get(module, []):
            hidden.add(key)
    return hidden

def _can_view(user_rec, module):
    return "view" in perms_of(user_rec).get(module, [])

def filter_state(user_rec, state):
    if not isinstance(state, dict):
        return state
    if user_rec.get("super") or user_rec.get("role") == "admin":
        return state
    hidden = hidden_collections(user_rec)
    out = copy.deepcopy(state)
    for coll in hidden:
        if coll in out:
            out[coll] = []
    # portal tokens are credentials: admin only, even for sales viewers
    if "portalTokens" in out:
        out["portalTokens"] = []
    if not _can_view(user_rec, "acc"):
        # account/analytic names are accounting data; codes+ids stay so
        # screens keep working, names are restored on save (merge_hidden)
        for coll in ("accounts", "analytic"):
            for rec in out.get(coll) or []:
                if isinstance(rec, dict) and rec.get("name"):
                    rec["name"] = ""
    if not _can_view(user_rec, "set"):
        # general settings: keep only what daily screens print/use
        gs = out.get("generalSettings") or {}
        out["generalSettings"] = {k: gs[k] for k in
            ("currency", "timezone", "dateFormat", "invoicePrefix",
             "invoiceTerms", "language") if k in gs}
        co = out.get("company") or {}
        out["company"] = {k: co[k] for k in
            ("name", "vat", "cr", "phone", "email", "address", "logoText")
            if k in co}
        # module settings only for modules the user may view
        ms = out.get("moduleSettings") or {}
        out["moduleSettings"] = {m: v for m, v in ms.items()
                                 if _can_view(user_rec, m)}
        for key in ("journalSettings", "invSettings", "hrSettings",
                    "lockDate"):
            if key in out and not (key == "hrSettings" and _can_view(user_rec, "hr")) \
               and not (key == "lockDate" and (_can_view(user_rec, "acc") or _can_view(user_rec, "hr"))):
                out[key] = {} if isinstance(out[key], dict) else ""
    return out

def merge_hidden(user_rec, old, new):
    """Restore hidden/redacted data from old; auditLog keeps old + appends."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        return new
    if user_rec.get("super") or user_rec.get("role") == "admin":
        return new
    for coll in hidden_collections(user_rec):
        if coll == "auditLog":
            old_log = old.get("auditLog") or []
            seen = {json.dumps(r, sort_keys=True, ensure_ascii=False)
                    for r in old_log if isinstance(r, dict)}
            extra = [r for r in (new.get("auditLog") or [])
                     if isinstance(r, dict) and
                     json.dumps(r, sort_keys=True, ensure_ascii=False) not in seen]
            new["auditLog"] = copy.deepcopy(old_log) + extra
        elif coll in ("journals", "payments", "stockOps", "movements") and coll in old:
            # append-only: posting side effects (POS/manufacturing/stock
            # journals) survive, existing records stay exactly as stored;
            # guard_save still rejects additions without a posting right.
            old_list = old.get(coll) or []
            old_ids = {r.get("id") for r in old_list if isinstance(r, dict)}
            extra = [r for r in (new.get(coll) or [])
                     if isinstance(r, dict) and r.get("id") not in old_ids]
            new[coll] = copy.deepcopy(old_list) + extra
        elif coll in old:
            new[coll] = copy.deepcopy(old[coll])
    if "portalTokens" in old:
        new["portalTokens"] = copy.deepcopy(old["portalTokens"])
    if not _can_view(user_rec, "acc"):
        for coll in ("accounts", "analytic"):
            old_names = {r.get("id"): r.get("name")
                         for r in (old.get(coll) or []) if isinstance(r, dict)}
            for rec in new.get(coll) or []:
                if isinstance(rec, dict) and rec.get("id") in old_names \
                        and not rec.get("name"):
                    rec["name"] = old_names[rec["id"]]
    if not _can_view(user_rec, "set"):
        for key in ("generalSettings", "company", "journalSettings",
                    "invSettings", "hrSettings", "lockDate"):
            if key in old:
                new[key] = copy.deepcopy(old[key])
        old_ms = old.get("moduleSettings") or {}
        new_ms = new.get("moduleSettings") or {}
        for m, v in old_ms.items():
            if not _can_view(user_rec, m):
                new_ms[m] = copy.deepcopy(v)
        new["moduleSettings"] = new_ms
    return new

# ---------- ZATCA preparation (QR + UBL XML; no live ZATCA connection) ----------
def _doc_breakdown(doc):
    """Money breakdown that reconciles exactly as printed in the XML.

    Per line: gross = qty*price, line allowance = gross*line discount%,
    extension = gross - allowance. Document discount% then applies to
    the sum of extensions, grouped by VAT rate so each document-level
    AllowanceCharge carries its own TaxCategory (ZATCA requirement)
    and each TaxSubtotal taxable base is net of its allowance."""
    lines, groups = [], {}
    for l in doc.get("lines") or []:
        qty = float(l.get("qty") or 0)
        price = float(l.get("price") or 0)
        disc_pct = float(l.get("discount") or 0)
        tax = l.get("tax")
        rate = float(doc.get("vat") or 0) if tax is None else float(tax or 0)
        gross = round(qty * price, 2)
        allowance = round(gross * disc_pct / 100, 2)
        ext = round(gross - allowance, 2)
        lines.append({"qty": qty, "price": price, "disc_pct": disc_pct,
                      "rate": rate, "gross": gross, "allowance": allowance,
                      "ext": ext, "src": l})
        g = groups.setdefault(rate, {"ext": 0.0})
        g["ext"] = round(g["ext"] + ext, 2)
    doc_disc_pct = float(doc.get("discount") or 0)
    line_ext_total = round(sum(l["ext"] for l in lines), 2)
    allowance_total = taxable_total = vat_total = 0.0
    for rate, g in groups.items():
        g["allowance"] = round(g["ext"] * doc_disc_pct / 100, 2)
        g["taxable"] = round(g["ext"] - g["allowance"], 2)
        g["vat"] = round(g["taxable"] * rate / 100, 2)
        allowance_total = round(allowance_total + g["allowance"], 2)
        taxable_total = round(taxable_total + g["taxable"], 2)
        vat_total = round(vat_total + g["vat"], 2)
    return {"lines": lines, "groups": groups,
            "doc_disc_pct": doc_disc_pct,
            "line_ext_total": line_ext_total,
            "allowance_total": allowance_total,
            "net": taxable_total, "vat": vat_total,
            "total": round(taxable_total + vat_total, 2)}

def _doc_totals(doc):
    b = _doc_breakdown(doc)
    return b["net"], b["vat"], b["total"]

def zatca_qr_tlv(state, doc):
    """Phase-1 QR payload: TLV (seller, VAT no, timestamp, total, VAT)."""
    co = state.get("company") or {}
    net, vat, total = _doc_totals(doc)
    ts = str(doc.get("date") or "") + "T00:00:00Z"
    fields = [str(co.get("name") or ""), str(co.get("vat") or ""), ts,
              f"{total:.2f}", f"{vat:.2f}"]
    out = b""
    for i, v in enumerate(fields, 1):
        b = v.encode("utf-8")[:255]
        out += bytes([i, len(b)]) + b
    return base64.b64encode(out).decode()

# ZATCA party identification scheme IDs, mapped from the field names
# the client actually stores (cr) plus common identity fields if present.
_PARTY_ID_FIELDS = [("cr", "CRN"), ("tin", "TIN"),
                    ("nationalId", "NAT"), ("nat", "NAT"),
                    ("iqamaNo", "IQA"), ("passportNo", "PAS"),
                    ("gccId", "GCC"), ("otherId", "OTH")]

def _party_xml(party):
    """PartyIdentification + PostalAddress + PartyTaxScheme + legal name.

    Only data actually stored is emitted — empty VAT/CR elements are
    omitted rather than sent blank (a blank CompanyID is invalid, and
    a B2C customer legitimately has no VAT number)."""
    party = party or {}
    out = ""
    seen_schemes = set()
    for field, scheme in _PARTY_ID_FIELDS:
        val = str(party.get(field) or "").strip()
        if val and scheme not in seen_schemes:
            seen_schemes.add(scheme)
            out += (f'\n    <cac:PartyIdentification>'
                    f'<cbc:ID schemeID="{scheme}">{xml_escape(val)}</cbc:ID>'
                    f'</cac:PartyIdentification>')
    street = str(party.get("address") or party.get("street") or "").strip()
    district = str(party.get("district") or party.get("neighborhood")
                   or "").strip()
    city = str(party.get("city") or "").strip()
    postal = str(party.get("postalCode") or party.get("postal")
                 or party.get("zip") or "").strip()
    building = str(party.get("buildingNumber") or party.get("building")
                   or "").strip()
    addr = ""
    if street:
        addr += f"\n      <cbc:StreetName>{xml_escape(street)}</cbc:StreetName>"
    if building:
        addr += f"\n      <cbc:BuildingNumber>{xml_escape(building)}</cbc:BuildingNumber>"
    if district:
        addr += (f"\n      <cbc:CitySubdivisionName>{xml_escape(district)}"
                 f"</cbc:CitySubdivisionName>")
    if city:
        addr += f"\n      <cbc:CityName>{xml_escape(city)}</cbc:CityName>"
    if postal:
        addr += f"\n      <cbc:PostalZone>{xml_escape(postal)}</cbc:PostalZone>"
    addr += ('\n      <cac:Country><cbc:IdentificationCode>SA'
             '</cbc:IdentificationCode></cac:Country>')
    out += f"\n    <cac:PostalAddress>{addr}\n    </cac:PostalAddress>"
    vat = str(party.get("vat") or "").strip()
    if vat:
        out += (f'\n    <cac:PartyTaxScheme><cbc:CompanyID>'
                f'{xml_escape(vat)}</cbc:CompanyID>'
                f'\n      <cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme>'
                f'</cac:PartyTaxScheme>')
    out += (f'\n    <cac:PartyLegalEntity><cbc:RegistrationName>'
            f'{xml_escape(str(party.get("name") or ""))}'
            f'</cbc:RegistrationName></cac:PartyLegalEntity>')
    return out

def _allowance_xml(amount, base, pct, rate=None):
    """One AllowanceCharge (discount). Document-level charges carry a
    TaxCategory; line-level ones do not."""
    tax_cat = ""
    if rate is not None:
        cat = "S" if rate > 0 else "Z"
        tax_cat = (f'\n      <cac:TaxCategory><cbc:ID>{cat}</cbc:ID>'
                   f'<cbc:Percent>{rate:g}</cbc:Percent>'
                   f'\n        <cac:TaxScheme><cbc:ID>VAT</cbc:ID>'
                   f'</cac:TaxScheme></cac:TaxCategory>')
    return (f'\n    <cac:AllowanceCharge>'
            f'\n      <cbc:ChargeIndicator>false</cbc:ChargeIndicator>'
            f'\n      <cbc:AllowanceChargeReasonCode>95'
            f'</cbc:AllowanceChargeReasonCode>'
            f'\n      <cbc:AllowanceChargeReason>Discount'
            f'</cbc:AllowanceChargeReason>'
            f'\n      <cbc:MultiplierFactorNumeric>{pct:g}'
            f'</cbc:MultiplierFactorNumeric>'
            f'\n      <cbc:Amount currencyID="SAR">{amount:.2f}</cbc:Amount>'
            f'\n      <cbc:BaseAmount currencyID="SAR">{base:.2f}'
            f'</cbc:BaseAmount>{tax_cat}'
            f'\n    </cac:AllowanceCharge>')

def zatca_xml(state, doc):
    """UBL 2.1 e-invoice XML per ZATCA profile structure (unsigned,
    not submitted/cleared: live connection needs a registered
    establishment, certificate and ZATCA onboarding).

    Discounts are explicit AllowanceCharge elements (line and
    document level) so LineExtensionAmount, TaxExclusiveAmount and
    the per-rate TaxSubtotals reconcile; the customer party carries
    its stored identity (CR/other ID scheme, address, VAT if any)."""
    co = state.get("company") or {}
    cust = next((c for c in state.get("customers") or []
                 if c.get("id") == doc.get("party")), {})
    items = {i.get("id"): i for i in state.get("items") or []}
    b = _doc_breakdown(doc)
    credit = doc.get("kind") == "إشعار دائن"
    # standard (B2B, customer has VAT) vs simplified (B2C) subtype
    subtype = "0100000" if str(cust.get("vat") or "").strip() else "0200000"
    lines = ""
    for n, l in enumerate(b["lines"], 1):
        src = l["src"]
        name = (items.get(src.get("item")) or {}).get("name") \
            or src.get("desc") or ""
        cat = "S" if l["rate"] > 0 else "Z"
        # line VAT is on the extension after line discount, before the
        # document-level allowance (which has its own TaxCategory)
        line_vat = round(l["ext"] * l["rate"] / 100, 2)
        allowance = _allowance_xml(l["allowance"], l["gross"],
                                   l["disc_pct"]) \
            if l["allowance"] > 0 else ""
        lines += f"""
  <cac:InvoiceLine><cbc:ID>{n}</cbc:ID>
    <cbc:InvoicedQuantity unitCode="PCE">{l["qty"]:g}</cbc:InvoicedQuantity>
    <cbc:LineExtensionAmount currencyID="SAR">{l["ext"]:.2f}</cbc:LineExtensionAmount>{allowance}
    <cac:TaxTotal><cbc:TaxAmount currencyID="SAR">{line_vat:.2f}</cbc:TaxAmount></cac:TaxTotal>
    <cac:Item><cbc:Name>{xml_escape(str(name))}</cbc:Name>
      <cac:ClassifiedTaxCategory><cbc:ID>{cat}</cbc:ID><cbc:Percent>{l["rate"]:g}</cbc:Percent>
      <cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:ClassifiedTaxCategory></cac:Item>
    <cac:Price><cbc:PriceAmount currencyID="SAR">{l["price"]:.2f}</cbc:PriceAmount></cac:Price>
  </cac:InvoiceLine>"""
    doc_allowances = ""
    if b["allowance_total"] > 0:
        for rate in sorted(b["groups"]):
            g = b["groups"][rate]
            if g["allowance"] > 0:
                doc_allowances += _allowance_xml(
                    g["allowance"], g["ext"], b["doc_disc_pct"], rate=rate)
    subtotals = ""
    for rate in sorted(b["groups"]):
        g = b["groups"][rate]
        cat = "S" if rate > 0 else "Z"
        subtotals += f"""
    <cac:TaxSubtotal><cbc:TaxableAmount currencyID="SAR">{g["taxable"]:.2f}</cbc:TaxableAmount>
      <cbc:TaxAmount currencyID="SAR">{g["vat"]:.2f}</cbc:TaxAmount>
      <cac:TaxCategory><cbc:ID>{cat}</cbc:ID><cbc:Percent>{rate:g}</cbc:Percent>
      <cac:TaxScheme><cbc:ID>VAT</cbc:ID></cac:TaxScheme></cac:TaxCategory>
    </cac:TaxSubtotal>"""
    allowance_total_xml = (
        f'\n    <cbc:AllowanceTotalAmount currencyID="SAR">'
        f'{b["allowance_total"]:.2f}</cbc:AllowanceTotalAmount>'
        if b["allowance_total"] > 0 else "")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
 xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
 xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:ProfileID>reporting:1.0</cbc:ProfileID>
  <cbc:ID>{xml_escape(str(doc.get("no") or ""))}</cbc:ID>
  <cbc:UUID>{xml_escape(str(doc.get("id") or ""))}</cbc:UUID>
  <cbc:IssueDate>{xml_escape(str(doc.get("date") or ""))}</cbc:IssueDate>
  <cbc:InvoiceTypeCode name="{subtype}">{381 if credit else 388}</cbc:InvoiceTypeCode>
  <cbc:DocumentCurrencyCode>SAR</cbc:DocumentCurrencyCode>
  <cbc:TaxCurrencyCode>SAR</cbc:TaxCurrencyCode>
  <cac:AdditionalDocumentReference><cbc:ID>QR</cbc:ID>
    <cac:Attachment><cbc:EmbeddedDocumentBinaryObject mimeCode="text/plain">{zatca_qr_tlv(state, doc)}</cbc:EmbeddedDocumentBinaryObject></cac:Attachment>
  </cac:AdditionalDocumentReference>
  <cac:AccountingSupplierParty><cac:Party>{_party_xml(co)}
  </cac:Party></cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty><cac:Party>{_party_xml(cust)}
  </cac:Party></cac:AccountingCustomerParty>{doc_allowances}
  <cac:TaxTotal><cbc:TaxAmount currencyID="SAR">{b["vat"]:.2f}</cbc:TaxAmount>{subtotals}
  </cac:TaxTotal>
  <cac:LegalMonetaryTotal>
    <cbc:LineExtensionAmount currencyID="SAR">{b["line_ext_total"]:.2f}</cbc:LineExtensionAmount>
    <cbc:TaxExclusiveAmount currencyID="SAR">{b["net"]:.2f}</cbc:TaxExclusiveAmount>
    <cbc:TaxInclusiveAmount currencyID="SAR">{b["total"]:.2f}</cbc:TaxInclusiveAmount>{allowance_total_xml}
    <cbc:PayableAmount currencyID="SAR">{b["total"]:.2f}</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>{lines}
</Invoice>
"""

_login_fails = {}
_portal_fails = {}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_bytes(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if getattr(self, "_data_lock_held", False):
            self._data_lock_held = False
            try: DATA_LOCK.release()
            except Exception: pass
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        # The app is one self-contained page with inline script/style
        # and inline handlers, so 'unsafe-inline' is required until it
        # is split into files; everything else is locked to same-origin
        # (no external script/style/font/connect, no framing, no
        # object/base hijack). Print windows use blob:/data: images.
        self.send_header("Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
            "font-src 'self' data:; connect-src 'self'; "
            "worker-src 'self'; manifest-src 'self'; "
            "object-src 'none'; base-uri 'self'; form-action 'self'; "
            "frame-ancestors 'none'")
        # Browsers only honour HSTS over HTTPS, so sending it always is
        # safe locally and protects the deployed https origin (and its
        # tenant subdomains) from downgrade.
        self.send_header("Strict-Transport-Security",
                         "max-age=31536000; includeSubDomains")
        self.send_header("Permissions-Policy",
                         "camera=(), microphone=(), geolocation=()")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def host_tenant(self):
        return host_company(self.headers.get("Host") or "")

    def cookie_token(self):
        # Cookie renamed (erp_session): old duplicate "session" cookies
        # left by earlier versions/domains are ignored completely, so
        # they can never flip the signed-in user. If the browser ever
        # sends two DIFFERENT erp_session values, refuse the session
        # instead of silently picking one (which looked like the user
        # switching by itself).
        vals = []
        for part in (self.headers.get("Cookie") or "").split(";"):
            part = part.strip()
            if part.startswith("erp_session="):
                v = part[len("erp_session="):]
                if v and v not in vals:
                    vals.append(v)
        if len(vals) != 1:
            return ""
        return vals[0]

    def _is_https(self):
        return self.headers.get("X-Forwarded-Proto") == "https" or \
            self.headers.get("Host", "").endswith("onrender.com")

    def session_cookie(self, token, max_age=604800):
        secure = "; Secure" if self._is_https() else ""
        return (f"erp_session={token}; HttpOnly; Path=/; Max-Age={max_age}; "
                f"SameSite=Lax" + secure)

    def session_user(self):
        tok = self.cookie_token()
        if tok:
            if True:
                parsed = token_user(tok)
                if not parsed:
                    return None
                if token_revoked(tok):
                    return None  # logged out / superseded session
                username, company_id, iat = parsed
                comp, sub = self.host_tenant()
                if sub and (not comp or comp["id"] != company_id):
                    return None  # session belongs to another tenant's domain
                if username == ADMIN_USER:
                    auth = stored_auth() or {}
                    if iat and int(auth.get("changedAt") or 0) > iat:
                        return None  # password changed: old sessions revoked
                    if not company_by_id(company_id):
                        company_id = DEFAULT_COMPANY_ID
                    return {"username": ADMIN_USER, "name": "مدير النظام العام",
                            "role": "admin", "active": True, "super": True,
                            "companyId": company_id}
                u = find_user(username, company_id)
                if u and iat and int(u.get("pwChangedAt") or 0) > iat:
                    return None  # password changed: old sessions revoked
                comp = company_by_id(company_id)
                if u and u.get("active", True) and comp and comp.get("active", True) \
                        and not subscription_status(comp)[0]:
                    return u
                return None
        return None

    def authed(self):
        return self.session_user() is not None

    def send_json(self, code, obj, extra=None):
        self.send_bytes(code, json.dumps(obj, ensure_ascii=False).encode(),
                        extra=extra)

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 64 * 1024 * 1024:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/api/health":
            return self.send_bytes(200, json.dumps({"ok": True, "db": DB_MODE}).encode())
        if p.startswith("/api/portal/"):
            _pk = self.client_address[0] if self.client_address else "?"
            _pn = time.time()
            _pf = [t for t in _portal_fails.get(_pk, []) if _pn - t < 600]
            if len(_pf) >= 60:
                return self.send_bytes(429, b"too many requests", "text/plain")
            _portal_fails[_pk] = _pf + [_pn]
            parts = p.split("/")
            if len(parts) != 5:
                return self.send_bytes(404, b"not found", "text/plain")
            code, token = parts[3], parts[4]
            comp = next((c for c in load_companies()
                         if c.get("code") == code and c.get("active", True)), None)
            if not comp:
                return self.send_bytes(404, "الرابط غير صالح".encode(), "text/html; charset=utf-8")
            try:
                state = load_state(comp["id"]) or {}
            except Exception:
                return self.send_bytes(500, b"database unavailable", "text/plain")
            import datetime as _dt
            tok = next((t for t in state.get("portalTokens") or []
                        if t.get("token") == token
                        and str(t.get("expires") or "9999") >= _dt.date.today().isoformat()), None)
            if not tok:
                return self.send_bytes(404, "الرابط منتهي أو غير صالح".encode(), "text/html; charset=utf-8")
            doc = next((d for d in state.get("sales") or []
                        if d.get("id") == tok.get("docId")), None)
            if not doc:
                return self.send_bytes(404, "الفاتورة غير موجودة".encode(), "text/html; charset=utf-8")
            import html as _h
            cust = next((c for c in state.get("customers") or []
                         if c.get("id") == doc.get("party")), {})
            items = {i.get("id"): i for i in state.get("items") or []}
            rows = "".join(
                f"<tr><td>{_h.escape(str((items.get(l.get('item')) or {}).get('name','')))}</td>"
                f"<td>{l.get('qty')}</td><td>{l.get('price')}</td></tr>"
                for l in doc.get("lines") or [])
            page = (f"<!DOCTYPE html><html lang='ar' dir='rtl'><meta charset='utf-8'>"
                    f"<title>فاتورة {_h.escape(str(doc.get('no','')))}</title>"
                    f"<body style='font-family:sans-serif;max-width:700px;margin:40px auto;padding:20px'>"
                    f"<h2>{_h.escape(str((state.get('company') or {}).get('name','')))}</h2>"
                    f"<p>فاتورة {_h.escape(str(doc.get('no','')))} — {_h.escape(str(cust.get('name','')))}"
                    f"<br>التاريخ: {_h.escape(str(doc.get('date','')))} — الاستحقاق: {_h.escape(str(doc.get('dueDate','')))}</p>"
                    f"<table border='1' cellspacing='0' cellpadding='8' width='100%'>"
                    f"<tr><th>الصنف</th><th>الكمية</th><th>السعر</th></tr>{rows}</table>"
                    f"<p>هذه نسخة للاطلاع فقط من بوابة العميل.</p></body></html>")
            return self.send_bytes(200, page.encode(), "text/html; charset=utf-8")
        if p == "/api/me":
            u = self.session_user()
            if u:
                comp = company_by_id(u.get("companyId", DEFAULT_COMPANY_ID)) or {}
                out = {
                    "user": u["username"], "name": u.get("name", u["username"]),
                    "role": u.get("role", "viewer"),
                    "roleName": ROLE_NAMES.get(u.get("role"), u.get("role")),
                    "super": bool(u.get("super")), "perms": perms_of(u),
                    "company": public_company(comp) if comp else None}
                if u.get("super"):
                    out["companies"] = [public_company(c, True)
                                        for c in load_companies()]
                return self.send_json(200, out)
            return self.send_bytes(401, b'{"error":"login required"}')
        if p == "/api/companies":
            u = self.session_user()
            if not u:
                return self.send_bytes(401, b'{"error":"login required"}')
            if u.get("super"):
                comps = load_companies()
            else:
                comps = [c for c in load_companies()
                         if c["id"] == u.get("companyId")]
            return self.send_json(200, {
                "companies": [public_company(c, bool(u.get("super")))
                              for c in comps],
                "current": u.get("companyId", DEFAULT_COMPANY_ID)})
        if p == "/api/users":
            u = self.session_user()
            if not u:
                return self.send_bytes(401, b'{"error":"login required"}')
            if not (u.get("super") or u.get("role") == "admin"):
                return self.send_json(403, {"error": "لأدمن المنشأة فقط"})
            cid = u.get("companyId", DEFAULT_COMPANY_ID)
            return self.send_json(200, {
                "users": [public_user(x) for x in load_users()
                          if x.get("companyId") == cid],
                "roles": ROLE_NAMES, "rolePerms": ROLE_PERMS,
                "modules": MODULES, "actions": ACTIONS})
        if p == "/api/backup":
            u = self.session_user()
            if not u:
                return self.send_bytes(401, b'{"error":"login required"}')
            if not (u.get("super") or u.get("role") == "admin"):
                return self.send_json(403, {"error": "النسخة الاحتياطية لأدمن المنشأة فقط"})
            try:
                state = load_state(u.get("companyId", DEFAULT_COMPANY_ID))
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            if state is None:
                return self.send_json(404, {"error": "لا توجد بيانات بعد"})
            comp = company_by_id(u.get("companyId", DEFAULT_COMPANY_ID)) or {}
            payload = {"_backup": {"app": "erp-cloud", "version": 2,
                       "company": (state.get("company") or {}).get("name", ""),
                       "companyCode": comp.get("code", ""),
                       "exportedAt": datetime.datetime.now().isoformat(timespec="seconds")},
                       "data": state}
            fname = "erp-backup-" + (comp.get("code") or "erp") + "-" + \
                datetime.date.today().isoformat() + ".json"
            return self.send_bytes(200, json.dumps(payload, ensure_ascii=False).encode(),
                extra={"Content-Disposition": f'attachment; filename="{fname}"'})
        if p in ("/api/zatca/qr", "/api/zatca/xml"):
            u = self.session_user()
            if not u:
                return self.send_bytes(401, b'{"error":"login required"}')
            from urllib.parse import urlparse, parse_qs
            doc_id = (parse_qs(urlparse(self.path).query).get("doc") or [""])[0]
            try:
                state = load_state(u.get("companyId", DEFAULT_COMPANY_ID)) or {}
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            doc = next((d for d in state.get("sales") or []
                        if d.get("id") == doc_id), None)
            if not doc:
                return self.send_json(404, {"error": "الفاتورة غير موجودة"})
            if p == "/api/zatca/xml":
                return self.send_bytes(200, zatca_xml(state, doc).encode(),
                    "application/xml; charset=utf-8",
                    extra={"Content-Disposition":
                           f'attachment; filename="{doc.get("no") or "invoice"}.xml"'})
            try:
                import io as _io
                import qrcode, qrcode.image.svg
                img = qrcode.make(zatca_qr_tlv(state, doc),
                                  image_factory=qrcode.image.svg.SvgPathImage)
                buf = _io.BytesIO(); img.save(buf)
                return self.send_bytes(200, buf.getvalue(), "image/svg+xml")
            except Exception:
                return self.send_json(500, {"error": "مكتبة QR غير متاحة على الخادم"})
        if p == "/api/data":
            if not self.authed():
                return self.send_bytes(401, b'{"error":"login required"}')
            try:
                state = load_state(self.session_user().get(
                    "companyId", DEFAULT_COMPANY_ID))
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            if state is None:
                return self.send_bytes(200, b"null")
            return self.send_bytes(200, json.dumps(filter_state(self.session_user(), state), ensure_ascii=False).encode())
        rel = "index.html" if p in ("/", "") else p.lstrip("/")
        # whitelist only: never serve data/, auth/users JSON, source or docs
        if rel not in ("index.html", "landing.html", "manifest.webmanifest",
                       "sw.js", "icon.svg", "icon-192.png", "icon-512.png",
                       "icon-maskable-512.png") and not (rel.startswith("fonts/")
                                        and rel.endswith(".ttf")
                                        and "/" not in rel[6:]):
            return self.send_bytes(404, b"not found", "text/plain")
        f = (APP_DIR / rel).resolve()
        if APP_DIR not in f.parents and f != APP_DIR:
            return self.send_bytes(403, b"forbidden", "text/plain")
        if not f.is_file():
            return self.send_bytes(404, b"not found", "text/plain")
        ctype = {".html": "text/html; charset=utf-8", ".ttf": "font/ttf",
                 ".webmanifest": "application/manifest+json; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8",
                 ".svg": "image/svg+xml", ".png": "image/png",
                 ".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8"}.get(
                     f.suffix.lower(), "application/octet-stream")
        self.send_bytes(200, f.read_bytes(), ctype)

    def do_POST(self):
        p = self.path.split("?")[0]
        origin = self.headers.get("Origin") or ""
        if origin:
            from urllib.parse import urlparse as _up
            if _up(origin).netloc.lower() != (self.headers.get("Host") or "").lower():
                return self.send_json(403, {"error": "طلب من مصدر غير مسموح"})
        if p == "/api/login":
            _key = (self.client_address[0] if self.client_address else "?")
            _now = time.time()
            _fails = [t for t in _login_fails.get(_key, []) if _now - t < 600]
            if len(_fails) >= 20:
                return self.send_json(429, {"error": "محاولات دخول كثيرة — انتظر قليلًا"})
            d = self.body_json()
            comp, sub = self.host_tenant()
            if sub and not comp:
                _login_fails[_key] = _fails + [_now]
                return self.send_bytes(401, b'{"error":"bad credentials"}')
            rec = authenticate(str(d.get("user", "")).strip(),
                               str(d.get("password", "")),
                               comp["code"] if comp else
                               str(d.get("company", "")).strip())
            if rec:
                cookie = self.session_cookie(make_token(
                    rec['username'], rec.get('companyId', DEFAULT_COMPANY_ID)))
                _login_fails.pop(_key, None)
                return self.send_bytes(200, b'{"ok":true}', extra={"Set-Cookie": cookie})
            _login_fails[_key] = _fails + [_now]
            # distinguish expired subscription so the client can renew
            uname = str(d.get("user", "")).strip().split("@")[0]
            for cand in load_users():
                if cand.get("username") == uname and hmac.compare_digest(
                        hash_pw(str(d.get("password", "")), cand["salt"]), cand["hash"]):
                    ccomp = company_by_id(cand.get("companyId", DEFAULT_COMPANY_ID))
                    if ccomp and subscription_status(ccomp)[0]:
                        return self.send_json(403, {"error":
                            "انتهى اشتراك المنشأة — تواصل مع مدير النظام للتجديد"})
            return self.send_bytes(401, b'{"error":"bad credentials"}')
        if p == "/api/logout":
            # Revoke the token server-side, not just clear the cookie:
            # a copied token must stop working immediately.
            ok = revoke_token(self.cookie_token())
            clear = self.session_cookie("", max_age=0)
            if not ok:
                return self.send_json(500, {"error":
                    "تعذر إلغاء الجلسة على الخادم — حاول مرة أخرى"},
                    extra={"Set-Cookie": clear})
            return self.send_bytes(200, b'{"ok":true}',
                                   extra={"Set-Cookie": clear})
        if not self.authed():
            return self.send_bytes(401, b'{"error":"login required"}')
        me = self.session_user()
        # Identity pin: an open tab sends the identity it signed in
        # with. If the shared browser cookie now belongs to another
        # user/company (signed in from another tab), refuse the write
        # instead of silently saving under the other user.
        _pin = (self.headers.get("X-ERP-Identity") or "").strip()
        if _pin and _pin != "%s@%s" % (
                me["username"], me.get("companyId", DEFAULT_COMPANY_ID)):
            return self.send_json(409, {
                "error": "identity_changed",
                "message": "تغيّر المستخدم المسجل في هذا المتصفح"})

        if p == "/api/change-password":
            d = self.body_json()
            pw = str(d.get("password", ""))
            if len(pw) < 6:
                return self.send_bytes(400, b'{"error":"short"}')
            current = str(d.get("current", ""))
            comp = company_by_id(me.get("companyId", DEFAULT_COMPANY_ID)) or {}
            if not current or not authenticate(me["username"], current,
                                            comp.get("code", "")):
                return self.send_json(403, {"error": "كلمة المرور الحالية غير صحيحة"})
            try:
                set_password(pw, me["username"],
                             me.get("companyId", DEFAULT_COMPANY_ID))
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            import time as _t; _t.sleep(1.05)
            revoke_token(self.cookie_token())  # old session dies here too
            cookie = self.session_cookie(make_token(
                me['username'], me.get('companyId', DEFAULT_COMPANY_ID)))
            return self.send_json(200, {"ok": True}, extra={"Set-Cookie": cookie})
        if p == "/api/switch-company":
            if self.host_tenant()[1]:
                return self.send_json(403, {"error": "المنشأة محددة من الدومين الفرعي"})
            if not me.get("super"):
                return self.send_json(403, {"error": "التبديل بين المنشآت لمدير النظام العام فقط"})
            d = self.body_json()
            comp = company_by_id(str(d.get("companyId", "")))
            if not comp:
                return self.send_json(404, {"error": "المنشأة غير موجودة"})
            revoke_token(self.cookie_token())  # previous tenant session ends
            cookie = self.session_cookie(make_token(me['username'], comp['id']))
            return self.send_json(200, {"ok": True,
                                        "company": public_company(comp)},
                                  extra={"Set-Cookie": cookie})
        if p == "/api/companies":
            if not me.get("super"):
                return self.send_json(403, {"error": "إدارة المنشآت لمدير النظام العام فقط"})
            d = self.body_json()
            action = d.get("action", "")
            companies = load_companies()
            if action == "create":
                code = str(d.get("code", "")).strip().lower()
                name = str(d.get("name", "")).strip()
                admin_user = str(d.get("adminUsername", "")).strip()
                admin_pw = str(d.get("adminPassword", ""))
                if not re.fullmatch(r"[a-z0-9-]{2,32}", code):
                    return self.send_json(400, {"error": "كود المنشأة حروف إنجليزية صغيرة وأرقام وشرطة، حرفان على الأقل"})
                if company_by_code(code):
                    return self.send_json(400, {"error": "كود المنشأة مستخدم"})
                if not name:
                    return self.send_json(400, {"error": "اسم المنشأة مطلوب"})
                if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", admin_user) or admin_user == ADMIN_USER:
                    return self.send_json(400, {"error": "اسم مستخدم أدمن المنشأة غير صالح"})
                if len(admin_pw) < 6:
                    return self.send_json(400, {"error": "كلمة مرور أدمن المنشأة 6 أحرف على الأقل"})
                sub_start = str(d.get("subscriptionStart", "")).strip()
                sub_end = str(d.get("subscriptionEnd", "")).strip()
                if not valid_date(sub_start) or not valid_date(sub_end) or \
                        (sub_start and sub_end and sub_end < sub_start):
                    return self.send_json(400, {"error": "تواريخ الاشتراك غير صحيحة"})
                cid = "co-" + secrets.token_hex(6)
                companies.append({
                    "id": cid, "code": code, "name": name, "active": True,
                    "seedMode": "empty" if d.get("seedMode") == "empty" else "demo",
                    "subscriptionNote": str(d.get("subscriptionNote", "")).strip(),
                    "subscriptionStart": sub_start,
                    "subscriptionEnd": sub_end,
                    "createdAt": int(time.time())})
                users = load_users()
                salt = secrets.token_hex(16)
                users.append({
                    "username": admin_user,
                    "name": str(d.get("adminName", "")).strip() or admin_user,
                    "role": "admin", "active": True, "perms": {},
                    "permsCustom": False, "companyId": cid,
                    "salt": salt, "hash": hash_pw(admin_pw, salt)})
                try:
                    save_companies(companies)
                    save_users(users)
                except Exception:
                    return self.send_bytes(500, b'{"error":"database unavailable"}')
                return self.send_json(200, {"ok": True, "companies": [
                    public_company(c, True) for c in companies]})
            cid = str(d.get("companyId", ""))
            target = next((c for c in companies if c["id"] == cid), None)
            if not target:
                return self.send_json(404, {"error": "المنشأة غير موجودة"})
            if action == "update":
                name = str(d.get("name", target.get("name", ""))).strip()
                if not name:
                    return self.send_json(400, {"error": "اسم المنشأة مطلوب"})
                code = str(d.get("code", target.get("code", ""))).strip().lower()
                if cid == DEFAULT_COMPANY_ID and code != target.get("code"):
                    return self.send_json(400, {"error": "كود المنشأة الافتراضية محمي ولا يمكن تغييره"})
                if not re.fullmatch(r"[a-z0-9-]{2,32}", code):
                    return self.send_json(400, {"error": "كود المنشأة حروف إنجليزية صغيرة وأرقام وشرطة، حرفان على الأقل"})
                if any(c["id"] != cid and str(c.get("code", "")).lower() == code
                       for c in companies):
                    return self.send_json(400, {"error": "كود المنشأة مستخدم لمنشأة أخرى"})
                active = d.get("active", target.get("active", True))
                if cid == DEFAULT_COMPANY_ID and not active:
                    return self.send_json(400, {"error": "لا يمكن إيقاف المنشأة الافتراضية"})
                sub_start = str(d.get("subscriptionStart",
                                      target.get("subscriptionStart", ""))).strip()
                sub_end = str(d.get("subscriptionEnd",
                                    target.get("subscriptionEnd", ""))).strip()
                if not valid_date(sub_start) or not valid_date(sub_end) or \
                        (sub_start and sub_end and sub_end < sub_start):
                    return self.send_json(400, {"error": "تواريخ الاشتراك غير صحيحة"})
                # company admin username / name / password reset (optional)
                users = load_users()
                adm = next((x for x in users if x.get("companyId") == cid
                            and x.get("role") == "admin"), None)
                adm_user = str(d.get("adminUsername", "")).strip()
                adm_pw = str(d.get("adminPassword", ""))
                if adm_pw and len(adm_pw) < 6:
                    return self.send_json(400, {"error": "كلمة مرور مدير المنشأة 6 أحرف على الأقل"})
                if adm_user:
                    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", adm_user) or adm_user == ADMIN_USER:
                        return self.send_json(400, {"error": "اسم مستخدم مدير المنشأة غير صالح"})
                    if any(x.get("companyId") == cid and x["username"] == adm_user
                           and x is not adm for x in users):
                        return self.send_json(400, {"error": "اسم المستخدم موجود في هذه المنشأة"})
                if adm is None and (adm_user or adm_pw):
                    if not adm_user or len(adm_pw) < 6:
                        return self.send_json(400, {"error": "لإنشاء مدير للمنشأة أدخل اسم المستخدم وكلمة مرور 6 أحرف على الأقل"})
                    salt = secrets.token_hex(16)
                    adm = {"username": adm_user,
                           "name": str(d.get("adminName", "")).strip() or adm_user,
                           "role": "admin", "active": True, "perms": {},
                           "permsCustom": False, "companyId": cid,
                           "salt": salt, "hash": hash_pw(adm_pw, salt)}
                    users.append(adm)
                elif adm is not None:
                    if adm_user:
                        adm["username"] = adm_user
                    if str(d.get("adminName", "")).strip():
                        adm["name"] = str(d["adminName"]).strip()
                    if adm_pw:
                        adm["salt"] = secrets.token_hex(16)
                        adm["hash"] = hash_pw(adm_pw, adm["salt"])
                        adm["pwChangedAt"] = int(time.time()*1000)
                target["name"] = name
                target["code"] = code
                target["active"] = bool(active)
                target["subscriptionNote"] = str(
                    d.get("subscriptionNote",
                          target.get("subscriptionNote", ""))).strip()
                target["subscriptionStart"] = sub_start
                target["subscriptionEnd"] = sub_end
                try:
                    save_companies(companies)
                    save_users(users)
                except Exception:
                    return self.send_bytes(500, b'{"error":"database unavailable"}')
                return self.send_json(200, {"ok": True, "companies": [
                    public_company(c, True) for c in companies]})
            elif action == "renew":
                try:
                    months = int(d.get("months") if d.get("months") not in (None, "") else 1)
                except (TypeError, ValueError):
                    return self.send_json(400, {"error": "عدد الشهور غير صحيح"})
                if months < 1 or months > 60:
                    return self.send_json(400, {"error": "عدد الشهور من 1 إلى 60"})
                today = datetime.date.today()
                cur_end = target.get("subscriptionEnd") or ""
                try:
                    base = max(today, datetime.date.fromisoformat(cur_end))
                except Exception:
                    base = today
                y = base.year + (base.month - 1 + months) // 12
                m = (base.month - 1 + months) % 12 + 1
                import calendar as _cal
                day = min(base.day, _cal.monthrange(y, m)[1])
                if not target.get("subscriptionStart"):
                    target["subscriptionStart"] = today.isoformat()
                target["subscriptionEnd"] = datetime.date(y, m, day).isoformat()
                target["active"] = True
            elif action == "disable":
                if cid == DEFAULT_COMPANY_ID:
                    return self.send_json(400, {"error": "لا يمكن إيقاف المنشأة الافتراضية"})
                target["active"] = False
            elif action == "enable":
                target["active"] = True
            elif action == "delete":
                if cid == DEFAULT_COMPANY_ID:
                    return self.send_json(400, {"error": "لا يمكن حذف المنشأة الافتراضية"})
                companies = [c for c in companies if c["id"] != cid]
                users = [x for x in load_users() if x.get("companyId") != cid]
                try:
                    save_companies(companies)
                    save_users(users)
                    delete_company_state(cid)
                except Exception:
                    return self.send_bytes(500, b'{"error":"database unavailable"}')
                return self.send_json(200, {"ok": True, "companies": [
                    public_company(c, True) for c in companies]})
            else:
                return self.send_json(400, {"error": "إجراء غير معروف"})
            try:
                save_companies(companies)
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            return self.send_json(200, {"ok": True, "companies": [
                public_company(c, True) for c in companies]})
        if p == "/api/users":
            if not (me.get("super") or (me.get("role") == "admin"
                    and "edit" in perms_of(me).get("set", []))):
                return self.send_json(403, {"error": "إدارة المستخدمين لأدمن المنشأة فقط"})
            d = self.body_json()
            action = d.get("action", "")
            users = load_users()
            username = str(d.get("username", "")).strip()
            if action == "create":
                if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
                    return self.send_json(400, {"error": "اسم المستخدم حروف إنجليزية وأرقام، 3 على الأقل"})
                if username == ADMIN_USER or find_user(
                        username, me.get("companyId", DEFAULT_COMPANY_ID)):
                    return self.send_json(400, {"error": "اسم المستخدم موجود في هذه المنشأة"})
                pw = str(d.get("password", ""))
                if len(pw) < 6:
                    return self.send_json(400, {"error": "كلمة المرور 6 أحرف على الأقل"})
                role = d.get("role") if d.get("role") in ROLE_PERMS else "viewer"
                salt = secrets.token_hex(16)
                users.append({"username": username,
                              "name": str(d.get("name", "")).strip() or username,
                              "role": role, "active": True,
                              "companyId": me.get("companyId", DEFAULT_COMPANY_ID),
                              "perms": d.get("perms") or {},
                              "permsCustom": bool(d.get("perms")) and not _perms_equal(
                                  d.get("perms"), ROLE_PERMS.get(role, {})),
                              "salt": salt, "hash": hash_pw(pw, salt)})
            elif action == "resetDefaults":
                # Reapply corrected role defaults to non-customized users
                # (or one named user, clearing customization); customized
                # users are preserved in the bulk form.
                for x in users:
                    if x.get("companyId") != me.get("companyId", DEFAULT_COMPANY_ID):
                        continue
                    if username and x["username"] != username:
                        continue
                    if username or not is_customized(x):
                        x["perms"] = {}
                        x["permsCustom"] = False
            elif action in ("update", "disable", "enable", "reset", "delete"):
                target = next((x for x in users if x["username"] == username
                               and x.get("companyId") == me.get(
                                   "companyId", DEFAULT_COMPANY_ID)), None)
                if not target:
                    return self.send_json(404, {"error": "المستخدم غير موجود"})
                _admins = [x for x in users if x.get("companyId") == me.get(
                    "companyId", DEFAULT_COMPANY_ID)
                    and x.get("role") == "admin" and x.get("active", True)]
                if target.get("role") == "admin" and len(_admins) <= 1 and (
                        action in ("delete", "disable")
                        or (action == "update" and (
                            d.get("role") not in (None, "admin")
                            or d.get("active") is False))):
                    return self.send_json(400, {"error": "لا يمكن إزالة آخر مدير نشط للمنشأة"})
                if action == "update" and username == me["username"] \
                        and not me.get("super") and (
                        "perms" in d or d.get("role") not in (None, me.get("role"))):
                    return self.send_json(403, {"error": "لا يمكنك تعديل صلاحيات حسابك"})
                if action == "delete":
                    if username == me["username"] and not me.get("super"):
                        return self.send_json(400, {"error": "لا يمكنك حذف حسابك"})
                    users = [x for x in users if not (
                        x["username"] == username and x.get("companyId") == me.get(
                            "companyId", DEFAULT_COMPANY_ID))]
                elif action == "disable":
                    target["active"] = False
                elif action == "enable":
                    target["active"] = True
                elif action == "reset":
                    pw = str(d.get("password", ""))
                    if len(pw) < 6:
                        return self.send_json(400, {"error": "كلمة المرور 6 أحرف على الأقل"})
                    target["salt"] = secrets.token_hex(16)
                    target["hash"] = hash_pw(pw, target["salt"])
                    target["pwChangedAt"] = int(time.time()*1000)
                else:
                    if d.get("name"):
                        target["name"] = str(d["name"]).strip()
                    if d.get("role") in ROLE_PERMS:
                        target["role"] = d["role"]
                    if isinstance(d.get("perms"), dict):
                        if _perms_equal(d["perms"],
                                        ROLE_PERMS.get(target["role"], {})):
                            target["perms"] = {}
                            target["permsCustom"] = False
                        else:
                            target["perms"] = d["perms"]
                            target["permsCustom"] = True
                    if "active" in d:
                        target["active"] = bool(d["active"])
            else:
                return self.send_json(400, {"error": "إجراء غير معروف"})
            try:
                save_users(users)
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            return self.send_json(200, {"ok": True, "users": [
                public_user(x) for x in users
                if x.get("companyId") == me.get("companyId", DEFAULT_COMPANY_ID)]})
        if p == "/api/restore":
            if not (me.get("super") or me.get("role") == "admin"):
                return self.send_json(403, {"error": "الاستعادة لأدمن المنشأة فقط"})
            d = self.body_json()
            data = d.get("data") if isinstance(d, dict) else None
            if not isinstance(data, dict):
                return self.send_json(400, {"error": "ملف نسخة احتياطية غير صالح"})
            # strict structural integrity: known keys only, core
            # collections present, unique ids, numeric lines, balanced
            # posted journals, valid lockDate/settings shapes
            err = validate_state_structure(data, strict=True)
            if err:
                return self.send_json(400, {"error": err})
            cid = me.get("companyId", DEFAULT_COMPANY_ID)
            DATA_LOCK.acquire()
            self._data_lock_held = True
            try:
                old_state = load_state(cid)
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            err = restore_company_error(
                d.get("_backup"), data, old_state, company_by_id(cid))
            if err:
                return self.send_json(400, {"error": err})
            # audit trail of the restore itself survives in the new state
            log = data.get("auditLog") if isinstance(data.get("auditLog"), list) else []
            log.append({"id": "restore-" + secrets.token_hex(4),
                        "at": datetime.datetime.now().isoformat(timespec="seconds"),
                        "user": me["username"], "action": "استعادة نسخة احتياطية",
                        "mode": "استبدال كامل من الخادم"})
            data["auditLog"] = log
            data["_rev"] = int((old_state or {}).get("_rev") or 0) + 1
            body = json.dumps(data, ensure_ascii=False).encode()
            try:
                save_state(data, body, cid)  # keeps previous state as backup row/file
            except Exception:
                return self.send_bytes(500, b'{"error":"database unavailable"}')
            return self.send_json(200, {"ok": True, "rev": data["_rev"]})
        if p == "/api/alerts/email":
            u = self.session_user()
            if not u:
                return self.send_json(401, {"error": "login required"})
            if not (u.get("super") or u.get("role") == "admin"):
                return self.send_json(403, {"error": "إرسال التنبيهات لمدير المنشأة فقط"})
            host = os.environ.get("SMTP_HOST", "").strip()
            if not host:
                return self.send_json(501, {"error": "البريد غير مهيأ على الخادم: اضبط SMTP_HOST وSMTP_USER وSMTP_PASS وSMTP_FROM في متغيرات البيئة"})
            data = self.body_json()
            to = str(data.get("to") or "").strip()
            if "@" not in to or len(to) > 200:
                return self.send_json(400, {"error": "بريد مستلم غير صحيح"})
            try:
                import smtplib
                from email.message import EmailMessage
                msg = EmailMessage()
                msg["From"] = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER", "")
                msg["To"] = to
                msg["Subject"] = str(data.get("subject") or "تنبيهات")[:200]
                msg.set_content(str(data.get("body") or "")[:20000])
                port = int(os.environ.get("SMTP_PORT") or 587)
                with smtplib.SMTP(host, port, timeout=20) as s:
                    if os.environ.get("SMTP_TLS", "1") != "0":
                        s.starttls()
                    if os.environ.get("SMTP_USER"):
                        s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASS", ""))
                    s.send_message(msg)
                return self.send_json(200, {"ok": True})
            except Exception as e:
                return self.send_json(502, {"error": "تعذر إرسال البريد: " + str(e)[:160]})
        if p != "/api/data":
            return self.send_bytes(404, b"not found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        if n > 64 * 1024 * 1024:
            return self.send_json(413, {"error": "البيانات أكبر من الحد المسموح"})
        body = self.rfile.read(n)
        try:
            obj = json.loads(body.decode("utf-8"))
        except Exception:
            return self.send_bytes(400, b"bad json", "text/plain")
        cid = me.get("companyId", DEFAULT_COMPANY_ID)
        DATA_LOCK.acquire()
        self._data_lock_held = True
        try:
            old_state = load_state(cid)
        except Exception:
            old_state = None
        # unknown top-level keys / malformed collections / bad lockDate
        _err = validate_state_structure(obj, old=old_state)
        if _err:
            return self.send_json(400, {"error": _err})
        for _j in obj.get("journals") or []:
            if isinstance(_j, dict) and _j.get("state") == "posted":
                try:
                    _dr = sum(float(l.get("debit") or 0) for l in _j.get("lines") or [])
                    _cr = sum(float(l.get("credit") or 0) for l in _j.get("lines") or [])
                except Exception:
                    return self.send_json(400, {"error": "قيد غير صالح"})
                if abs(_dr - _cr) > 0.01:
                    return self.send_json(400, {"error": "قيد مرحّل غير متوازن: " + str(_j.get("ref") or "")})
        if old_state:
            obj = merge_hidden(me, old_state, obj)
            body = json.dumps(obj, ensure_ascii=False).encode()
        if old_state and not me.get("super"):
            _old_audit = old_state.get("auditLog") or []
            _new_audit = obj.get("auditLog") or []
            if len(_new_audit) < len(_old_audit) or \
                    _new_audit[:len(_old_audit)] != _old_audit:
                return self.send_json(403, {"error": "لا يمكن تعديل سجل التدقيق"})
        if old_state is not None and "_rev" in old_state and \
                obj.get("_rev") != old_state.get("_rev"):
            return self.send_json(409, {"error": "تعارض حفظ: البيانات تغيرت على السيرفر"})
        err = guard_save(me, old_state, obj)
        if err:
            return self.send_json(403, {"error": err})
        obj["_rev"] = int((old_state or {}).get("_rev") or 0) + 1
        body = json.dumps(obj, ensure_ascii=False).encode()
        try:
            save_state(obj, body, cid)
        except Exception:
            return self.send_bytes(500, b'{"error":"database unavailable"}')
        self.send_json(200, {"ok": True, "rev": obj.get("_rev")})


if __name__ == "__main__":
    print(f"ERP cloud on 0.0.0.0:{PORT}  user={ADMIN_USER}")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
