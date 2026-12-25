# -*- coding: utf-8 -*-
"""نظام ERP السحابي.
Env vars: PORT, ADMIN_USER, ADMIN_PASSWORD, SECRET_KEY, DATA_DIR, DATABASE_URL
If DATABASE_URL is set, state+auth persist in PostgreSQL (Neon/Supabase);
otherwise JSON files under DATA_DIR (local fallback).
"""
import base64, copy, hashlib, hmac, json, os, re, secrets, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get("PORT", "8000"))
APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", APP_DIR / "data"))
DATA_FILE = DATA_DIR / "data.json"
AUTH_FILE = DATA_DIR / "auth.json"
USERS_FILE = DATA_DIR / "users.json"
COMPANIES_FILE = DATA_DIR / "companies.json"
DEFAULT_COMPANY_ID = "default"
SECRET = (os.environ.get("SECRET_KEY") or secrets.token_hex(32)).encode()
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
DEFAULT_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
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

def public_company(c, include_admin=False):
    out = {"id": c["id"], "code": c.get("code", ""), "name": c.get("name", ""),
           "active": c.get("active", True), "seedMode": c.get("seedMode", "demo"),
           "subscriptionNote": c.get("subscriptionNote", ""),
           "subscriptionStart": c.get("subscriptionStart", ""),
           "subscriptionEnd": c.get("subscriptionEnd", "")}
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

# ---------- users / roles / permissions ----------
MODULES = ["dash", "acc", "inv", "sales", "purch", "pos", "mfg", "hr", "rep", "set"]
ACTIONS = ["view", "create", "edit", "delete", "post"]
def _p(**kw):
    base = {m: [] for m in MODULES}
    base.update(kw)
    return base
V, C, E, D, P = "view", "create", "edit", "delete", "post"
# Segregation of duties (v7.1): each role acts only in its own module;
# other modules are view-only where needed. No role except admin deletes
# by default, and posting never leaks into another module.
ROLE_PERMS = {
    "admin": {m: list(ACTIONS) for m in MODULES},
    "accountant": _p(dash=[V], acc=[V, C, E, P], inv=[V], sales=[V],
                     purch=[V], pos=[V], mfg=[V], hr=[V], rep=[V]),
    "sales": _p(dash=[V], sales=[V, C, E, P], pos=[V, C, E, P], inv=[V], acc=[V], rep=[V]),
    "purchases": _p(dash=[V], purch=[V, C, E, P], mfg=[V], inv=[V], acc=[V], rep=[V]),
    "inventory": _p(dash=[V], inv=[V, C, E, P], mfg=[V, C, E, P], sales=[V], purch=[V], rep=[V]),
    "cashier": _p(dash=[V], pos=[V, C, E, P], inv=[V], rep=[V]),
    "manufacturing": _p(dash=[V], mfg=[V, C, E, P], inv=[V], purch=[V], rep=[V]),
    "hr": _p(dash=[V], hr=[V, C, E, P], acc=[V], rep=[V]),
    "viewer": _p(dash=[V], acc=[V], inv=[V], sales=[V], purch=[V], pos=[V], mfg=[V], hr=[V], rep=[V]),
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
    if user_rec.get("super"):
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
    candidates = [u for u in load_users() if u.get("username") == user]
    if company:
        candidates = [u for u in candidates
                      if u.get("companyId") == company["id"]]
    if len(candidates) != 1:
        return None  # unknown, or same username in several companies: need code
    u = candidates[0]
    if not u.get("active", True):
        return None
    comp = company_by_id(u.get("companyId", DEFAULT_COMPANY_ID))
    if not comp or not comp.get("active", True):
        return None
    if hmac.compare_digest(hash_pw(pw, u["salt"]), u["hash"]):
        return u
    return None


def set_password(pw, username=None, company_id=None):
    salt = secrets.token_hex(16)
    if username and username != ADMIN_USER:
        users = load_users()
        for u in users:
            if u["username"] == username and \
                    (company_id is None or u.get("companyId") == company_id):
                u["salt"], u["hash"] = salt, hash_pw(pw, salt)
        save_users(users)
        return
    auth = {"salt": salt, "hash": hash_pw(pw, salt)}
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
    tmp = DATA_DIR / ("data-" + company_id + ".tmp")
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
    exp = str(int(time.time()) + 7 * 24 * 3600)
    user_b64 = base64.urlsafe_b64encode(username.encode()).decode().rstrip("=")
    payload = f"{exp}|{user_b64}|{company_id}"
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
            exp, user_b64, company_id = payload.split("|", 2)
            if int(exp) <= time.time():
                return None
            username = base64.urlsafe_b64decode(
                user_b64 + "=" * (-len(user_b64) % 4)).decode()
            return username, company_id or DEFAULT_COMPANY_ID
        bits = payload.split(".", 1)
        if int(bits[0]) <= time.time():
            return None
        return (bits[1] if len(bits) > 1 else ADMIN_USER), DEFAULT_COMPANY_ID
    except Exception:
        return None


def valid_token(tok):
    return token_user(tok) is not None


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

def _is_posted(rec):
    return bool(rec.get("posted")) or rec.get("state") in (
        "posted", "done", "confirmed", "approved", "paid", "معتمد", "مدفوع")

def guard_save(user_rec, old, new):
    """Return Arabic error string if the change exceeds permissions."""
    if user_rec.get("super"):
        return None
    perms = perms_of(user_rec)
    def can(module, action):
        return action in perms.get(module, [])
    if old is None:
        return "إنشاء البيانات الأولى للأدمن فقط" if not can("set", "edit") else None
    for key in SETTINGS_KEYS:
        if key not in old or old.get(key) is None:
            continue  # first-time migration adding the key
        ov, nv = old.get(key), new.get(key)
        if ov != nv and not can("set", "edit"):
            return "لا تملك صلاحية تعديل الإعدادات"
    if len(new.get("auditLog") or []) < len(old.get("auditLog") or []):
        return "لا يمكن حذف سجل التدقيق"
    # Legitimate side effects only from posting in the owning workflow:
    # sales/purchases posting creates journals, payments and stock ops;
    # HR payroll posting creates journals. Accounting posting alone must
    # NOT create stock operations (accountant cannot receive in warehouse).
    def _coll_changed(coll):
        o = {r.get("id"): r for r in (old.get(coll) or []) if isinstance(r, dict)}
        n = {r.get("id"): r for r in (new.get(coll) or []) if isinstance(r, dict)}
        return o != n
    side_allowed = set()
    if (can("sales", "post") and _coll_changed("sales")) or \
       (can("purch", "post") and _coll_changed("purch")):
        side_allowed |= {"journals", "payments", "stockOps", "movements"}
    if can("hr", "post") and (_coll_changed("payrollRuns") or
                              _coll_changed("employeeLoans")):
        side_allowed |= {"journals", "payments"}
    if can("pos", "post") and _coll_changed("posOrders"):
        side_allowed |= {"journals", "payments", "stockOps", "movements"}
    if can("mfg", "post") and _coll_changed("manufacturingOrders"):
        side_allowed |= {"journals", "payments", "stockOps", "movements", "items"}
    # products are also managed from Sales/Purchases; categories from Accounting settings
    # partners are also managed from Accounting (Customers/Vendors menus);
    # activities/attachments/approvals/landed costs from each app's daily menu
    MULTI_MODULE = {"items": ["inv", "sales", "purch"],
                    "productCategories": ["inv", "acc"],
                    "customers": ["sales", "acc"],
                    "suppliers": ["purch"],
                    "activities": ["acc", "inv", "sales", "purch", "hr"],
                    "attachmentsMeta": ["acc", "inv", "sales", "purch", "hr"],
                    "approvals": ["purch", "hr"],
                    "landedCosts": ["purch", "inv"],
                    "savedFilters": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
                    "chatterNotes": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
                    "customFields": ["set", "acc", "inv", "sales", "purch"]}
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
        if added and not (can_any("create") or side):
            return f"لا تملك صلاحية إنشاء في وحدة {module}"
        if removed and not can_any("delete"):
            return f"لا تملك صلاحية حذف في وحدة {module}"
        if changed and not (can_any("edit") or side):
            # post-only users may flip state/posted flags, nothing else
            def _state_only(r):
                o = old_by.get(r.get("id"), {})
                keys = set(o) | set(r)
                return all(o.get(k) == r.get(k) for k in keys
                           if k not in ("state", "posted", "postedAt",
                                        "reversedBy", "reversalOf"))
            if not (can_any("post") and all(_state_only(r) for r in changed)):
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
            if _is_posted(r) and not was and not (can_any("post") or side):
                return f"لا تملك صلاحية ترحيل/اعتماد في وحدة {module}"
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
              "customers": ["sales", "pos"],
              "suppliers": ["purch"],
              "activities": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
              "attachmentsMeta": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
              "savedFilters": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
              "chatterNotes": ["acc", "inv", "sales", "purch", "hr", "pos", "mfg"],
              "approvals": ["purch", "hr"],
              "landedCosts": ["purch", "inv"],
              "customFields": ["set", "acc", "inv", "sales", "purch"]}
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

def filter_state(user_rec, state):
    hidden = hidden_collections(user_rec)
    if not hidden or not isinstance(state, dict):
        return state
    out = copy.deepcopy(state)
    for coll in hidden:
        if coll in out:
            out[coll] = []
    return out

def merge_hidden(user_rec, old, new):
    """Restore hidden collections from old; auditLog keeps old + appends."""
    if not isinstance(old, dict) or not isinstance(new, dict):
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
    return new

_login_fails = {}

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

    def session_user(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            part = part.strip()
            if part.startswith("session="):
                parsed = token_user(part[8:])
                if not parsed:
                    return None
                username, company_id = parsed
                if username == ADMIN_USER:
                    if not company_by_id(company_id):
                        company_id = DEFAULT_COMPANY_ID
                    return {"username": ADMIN_USER, "name": "مدير النظام العام",
                            "role": "admin", "active": True, "super": True,
                            "companyId": company_id}
                u = find_user(username, company_id)
                comp = company_by_id(company_id)
                if u and u.get("active", True) and comp and comp.get("active", True):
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
        if n > 20 * 1024 * 1024:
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
        if rel != "index.html" and not (rel.startswith("fonts/")
                                        and rel.endswith(".ttf")
                                        and "/" not in rel[6:]):
            return self.send_bytes(404, b"not found", "text/plain")
        f = (APP_DIR / rel).resolve()
        if APP_DIR not in f.parents and f != APP_DIR:
            return self.send_bytes(403, b"forbidden", "text/plain")
        if not f.is_file():
            return self.send_bytes(404, b"not found", "text/plain")
        ctype = {".html": "text/html; charset=utf-8", ".ttf": "font/ttf",
                 ".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8"}.get(
                     f.suffix.lower(), "application/octet-stream")
        self.send_bytes(200, f.read_bytes(), ctype)

    def do_POST(self):
        p = self.path.split("?")[0]
        if p == "/api/login":
            _key = (self.client_address[0] if self.client_address else "?")
            _now = time.time()
            _fails = [t for t in _login_fails.get(_key, []) if _now - t < 600]
            if len(_fails) >= 20:
                return self.send_json(429, {"error": "محاولات دخول كثيرة — انتظر قليلًا"})
            d = self.body_json()
            rec = authenticate(str(d.get("user", "")).strip(),
                               str(d.get("password", "")),
                               str(d.get("company", "")).strip())
            if rec:
                cookie = (f"session={make_token(rec['username'], rec.get('companyId', DEFAULT_COMPANY_ID))}; HttpOnly; "
                          "Path=/; Max-Age=604800; SameSite=Lax")
                _login_fails.pop(_key, None)
                return self.send_bytes(200, b'{"ok":true}', extra={"Set-Cookie": cookie})
            _login_fails[_key] = _fails + [_now]
            return self.send_bytes(401, b'{"error":"bad credentials"}')
        if p == "/api/logout":
            return self.send_bytes(200, b'{"ok":true}',
                                   extra={"Set-Cookie": "session=; HttpOnly; Path=/; Max-Age=0"})
        if not self.authed():
            return self.send_bytes(401, b'{"error":"login required"}')
        me = self.session_user()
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
            return self.send_json(200, {"ok": True, "rev": obj.get("_rev")})
        if p == "/api/switch-company":
            if not me.get("super"):
                return self.send_json(403, {"error": "التبديل بين المنشآت لمدير النظام العام فقط"})
            d = self.body_json()
            comp = company_by_id(str(d.get("companyId", "")))
            if not comp:
                return self.send_json(404, {"error": "المنشأة غير موجودة"})
            cookie = (f"session={make_token(me['username'], comp['id'])}; "
                      "HttpOnly; Path=/; Max-Age=604800; SameSite=Lax")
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
        if p != "/api/data":
            return self.send_bytes(404, b"not found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        if n > 20 * 1024 * 1024:
            return self.send_json(413, {"error": "البيانات أكبر من الحد المسموح"})
        body = self.rfile.read(n)
        try:
            obj = json.loads(body.decode("utf-8"))
        except Exception:
            return self.send_bytes(400, b"bad json", "text/plain")
        cid = me.get("companyId", DEFAULT_COMPANY_ID)
        try:
            old_state = load_state(cid)
        except Exception:
            old_state = None
        if not isinstance(obj, dict) or not isinstance(obj.get("accounts"), list):
            return self.send_json(400, {"error": "بيانات غير صالحة"})
        for _j in obj.get("journals") or []:
            if isinstance(_j, dict) and _j.get("state") == "posted":
                try:
                    _dr = sum(float(l.get("debit") or 0) for l in _j.get("lines") or [])
                    _cr = sum(float(l.get("credit") or 0) for l in _j.get("lines") or [])
                except Exception:
                    return self.send_json(400, {"error": "قيد غير صالح"})
                if abs(_dr - _cr) > 0.01:
                    return self.send_json(400, {"error": "قيد مرحّل غير متوازن: " + str(_j.get("ref") or "")})
        for _coll in COLLECTION_MODULE:
            _lst = obj.get(_coll)
            if _lst is None:
                continue
            if not isinstance(_lst, list) or any(
                    not isinstance(r, dict) or not r.get("id") for r in _lst):
                return self.send_json(400, {"error": "سجلات غير صالحة في " + _coll})
            _ids = [r["id"] for r in _lst]
            if len(_ids) != len(set(_ids)):
                return self.send_json(400, {"error": "معرفات مكررة في " + _coll})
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
