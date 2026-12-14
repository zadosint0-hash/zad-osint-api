import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote
from urllib.request import Request as UrlRequest, urlopen

import duckdb
from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

# ============================================================================
# .ENV LOADER & CONFIG (4 CORE / 8 GB RAM TUNED)
# ============================================================================

def _load_dotenv() -> None:
    candidates = [
        Path(__file__).resolve().parent / ".env",
        Path.cwd() / ".env",
        Path.home() / ".env",
    ]
    for env_path in candidates:
        if env_path.is_file():
            for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and os.getenv(k) is None:
                    os.environ[k] = v

_load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR") or (BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

PARQUET_DIR = Path(os.getenv("PARQUET_DIR") or (DATA_DIR / "parquet"))
PARQUET_DIR.mkdir(parents=True, exist_ok=True)

SQLITE_DB_PATH = Path(os.getenv("SQLITE_DB_PATH") or (DATA_DIR / "platform.db"))
HF_TOKEN = (os.getenv("HF_TOKEN") or "").strip()
HF_REPO_ID = (os.getenv("HF_REPO_ID") or "Zadosint556/Inddatainonefile-bucket").strip()
HF_REPO_TYPE = (os.getenv("HF_REPO_TYPE") or "bucket").strip().lower()
HF_DEFAULT_FILE = (os.getenv("HF_DEFAULT_FILE") or "users_data.parquet").strip()
HF_AUTO_DISCOVER = (os.getenv("HF_AUTO_DISCOVER") or "1").strip() in ("1", "true", "yes")

RAW_PARQUET_URLS = (os.getenv("PARQUET_URLS") or "").strip()
PARQUET_SOURCES: list[str] = [u.strip() for u in RAW_PARQUET_URLS.split(",") if u.strip()]

OWNER_USER = (os.getenv("ADMIN_USER") or "MAFIA").strip()
OWNER_PASS = os.getenv("ADMIN_PASS") or "MAFIA@2026"
SESSION_SECRET = os.getenv("SESSION_SECRET") or hashlib.sha256(
    f"{__file__}|{OWNER_USER}|{OWNER_PASS}".encode()
).hexdigest()
SESSION_TTL = max(300, int(os.getenv("SESSION_TTL") or "86400"))

DEV_TAG = os.getenv("DEVELOPER_TAG") or "SN X MAFIA X H4X"
PAID_NOTICE = os.getenv("PAID_API_NOTICE") or "Paid API also available - Contact Telegram @zadosint"

DUCK_THREADS = max(1, min(8, int(os.getenv("DUCK_THREADS") or "4")))
DUCK_MEM_LIMIT = os.getenv("DUCK_MEM_LIMIT") or "3GB"

app = FastAPI(title="ZAD OSINT Number-to-Info Platform", version="2.3.0")

# ============================================================================
# SQLITE STORE
# ============================================================================

_db_lock = threading.Lock()

def _get_sqlite() -> sqlite3.Connection:
    conn = sqlite3.connect(str(SQLITE_DB_PATH), check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn

def _init_sqlite() -> None:
    with _db_lock:
        conn = _get_sqlite()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin',
                can_manage_keys INTEGER NOT NULL DEFAULT 1,
                can_manage_admins INTEGER NOT NULL DEFAULT 0,
                can_view_logs INTEGER NOT NULL DEFAULT 0,
                active INTEGER NOT NULL DEFAULT 1,
                created_by TEXT NOT NULL DEFAULT 'owner',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                api_key TEXT UNIQUE NOT NULL,
                label TEXT NOT NULL DEFAULT 'Client Key',
                owner_admin TEXT NOT NULL,
                daily_limit INTEGER NOT NULL DEFAULT 500,
                used_today INTEGER NOT NULL DEFAULT 0,
                day_stamp TEXT NOT NULL,
                expires_at INTEGER NOT NULL DEFAULT 0,
                active INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                theme TEXT NOT NULL DEFAULT 'white-blue',
                rate_limit_per_min INTEGER NOT NULL DEFAULT 60,
                blocked_ips TEXT NOT NULL DEFAULT '[]',
                allowed_ips TEXT NOT NULL DEFAULT '[]',
                maintenance_mode INTEGER NOT NULL DEFAULT 0,
                require_key INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS api_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                endpoint TEXT NOT NULL,
                query_val TEXT NOT NULL,
                api_key TEXT NOT NULL,
                actor TEXT NOT NULL,
                ip_addr TEXT NOT NULL,
                status_ok INTEGER NOT NULL,
                engine TEXT NOT NULL,
                hits INTEGER NOT NULL
            );
            """
        )
        now = int(time.time())
        today = time.strftime("%Y-%m-%d")

        owner_hash = hashlib.sha256(OWNER_PASS.encode()).hexdigest()
        existing_owner = conn.execute("SELECT id FROM admins WHERE username = ?", (OWNER_USER,)).fetchone()
        if not existing_owner:
            conn.execute(
                """
                INSERT INTO admins (username, password_hash, role, can_manage_keys, can_manage_admins, can_view_logs, active, created_by, created_at)
                VALUES (?, ?, 'owner', 1, 1, 1, 1, 'env', ?)
                """,
                (OWNER_USER, owner_hash, now),
            )
        else:
            conn.execute(
                "UPDATE admins SET password_hash = ?, role = 'owner', can_manage_keys = 1, can_manage_admins = 1, can_view_logs = 1, active = 1 WHERE username = ?",
                (owner_hash, OWNER_USER),
            )

        if not conn.execute("SELECT id FROM security_settings WHERE id = 1").fetchone():
            conn.execute(
                """
                INSERT INTO security_settings (id, theme, rate_limit_per_min, blocked_ips, allowed_ips, maintenance_mode, require_key)
                VALUES (1, 'white-blue', 60, '[]', '[]', 0, 1)
                """
            )

        if conn.execute("SELECT COUNT(*) FROM api_keys").fetchone()[0] == 0:
            default_key = "ZAD-OWNER-" + secrets.token_hex(6).upper()
            conn.execute(
                """
                INSERT INTO api_keys (api_key, label, owner_admin, daily_limit, used_today, day_stamp, expires_at, active, created_at)
                VALUES (?, 'Default Owner Key', ?, 100000, 0, ?, 0, 1, ?)
                """,
                (default_key, OWNER_USER, today, now),
            )
        conn.commit()
        conn.close()

_init_sqlite()

def _get_security() -> dict[str, Any]:
    with _db_lock:
        conn = _get_sqlite()
        row = conn.execute("SELECT * FROM security_settings WHERE id = 1").fetchone()
        conn.close()
    blocked = json.loads(row["blocked_ips"] or "[]")
    allowed = json.loads(row["allowed_ips"] or "[]")
    theme = row["theme"] if row["theme"] in ("white-blue", "white-red", "black-red") else "white-blue"
    return {
        "theme": theme,
        "rate_limit_per_min": int(row["rate_limit_per_min"]),
        "blocked_ips": blocked,
        "allowed_ips": allowed,
        "maintenance_mode": bool(row["maintenance_mode"]),
        "require_key": bool(row["require_key"]),
    }

# ============================================================================
# AUTH & SESSION HELPERS
# ============================================================================

def _sign_token(username: str, role: str) -> str:
    exp = int(time.time()) + SESSION_TTL
    payload = f"{username}|{role}|{exp}"
    sig = hmac.new(SESSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"

def _verify_session(request: Request) -> Optional[dict[str, str]]:
    cookie = request.cookies.get("zad_session") or ""
    parts = cookie.split("|")
    if len(parts) != 4:
        return None
    username, role, exp_s, sig = parts
    try:
        exp = int(exp_s)
    except ValueError:
        return None
    if exp < int(time.time()):
        return None
    payload = f"{username}|{role}|{exp}"
    expected = hmac.new(SESSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None

    with _db_lock:
        conn = _get_sqlite()
        adm = conn.execute(
            "SELECT username, role, can_manage_keys, can_manage_admins, can_view_logs, active FROM admins WHERE username = ?",
            (username,),
        ).fetchone()
        conn.close()
    if not adm or not adm["active"]:
        return None
    return {
        "username": adm["username"],
        "role": adm["role"],
        "can_manage_keys": str(adm["can_manage_keys"]),
        "can_manage_admins": str(adm["can_manage_admins"]),
        "can_view_logs": str(adm["can_view_logs"]),
    }

def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "0.0.0.0"

_rate_buckets: dict[str, list[float]] = {}
_rate_lock = threading.Lock()

def _check_rate_limit(ip: str, limit_per_min: int) -> bool:
    now = time.time()
    window = now - 60.0
    with _rate_lock:
        arr = [t for t in _rate_buckets.get(ip, []) if t > window]
        if len(arr) >= limit_per_min:
            _rate_buckets[ip] = arr
            return False
        arr.append(now)
        _rate_buckets[ip] = arr
    return True

# ============================================================================
# HUGGING FACE HUB / BUCKET / DATASET HELPERS
# ============================================================================

_hf_cache_lock = threading.Lock()
_hf_discovered_cache: dict[str, Any] = {"ts": 0.0, "files": [], "parquet_urls": []}

def _hf_headers() -> dict[str, str]:
    h = {"User-Agent": "ZAD-OSINT-HF/2.3"}
    if HF_TOKEN:
        h["Authorization"] = f"Bearer {HF_TOKEN}"
    return h

def _hf_resolve_url(repo_id: str, filename: str, repo_type: str = "bucket") -> str:
    enc_file = quote(filename.lstrip("/"), safe="/")
    if repo_type == "bucket":
        return f"https://huggingface.co/buckets/{repo_id}/resolve/main/{enc_file}"
    if repo_type == "model":
        return f"https://huggingface.co/{repo_id}/resolve/main/{enc_file}"
    return f"https://huggingface.co/datasets/{repo_id}/resolve/main/{enc_file}"

def _hf_list_files(repo_id: Optional[str] = None, repo_type: Optional[str] = None, force: bool = False) -> list[dict[str, Any]]:
    rid = (repo_id or HF_REPO_ID).strip()
    rtype = (repo_type or HF_REPO_TYPE).strip().lower()
    if not rid:
        return []

    now = time.time()
    with _hf_cache_lock:
        if not force and (now - float(_hf_discovered_cache["ts"])) < 120.0 and _hf_discovered_cache["files"]:
            return list(_hf_discovered_cache["files"])

    api_urls: list[str] = []
    if rtype == "bucket":
        api_urls.append(f"https://huggingface.co/api/buckets/{rid}/tree/main?recursive=1")
        api_urls.append(f"https://huggingface.co/api/datasets/{rid}/tree/main?recursive=1")
    elif rtype == "model":
        api_urls.append(f"https://huggingface.co/api/models/{rid}/tree/main?recursive=1")
    else:
        api_urls.append(f"https://huggingface.co/api/datasets/{rid}/tree/main?recursive=1")
        api_urls.append(f"https://huggingface.co/api/buckets/{rid}/tree/main?recursive=1")

    entries: list[dict[str, Any]] = []
    for api_url in api_urls:
        try:
            req = UrlRequest(api_url, headers=_hf_headers())
            with urlopen(req, timeout=10) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if isinstance(payload, list):
                for item in payload:
                    if isinstance(item, dict) and item.get("type") in ("file", None) and item.get("path"):
                        path_str = str(item["path"])
                        entries.append(
                            {
                                "path": path_str,
                                "size": int(item.get("size") or 0),
                                "url": _hf_resolve_url(rid, path_str, rtype),
                            }
                        )
                if entries:
                    break
        except Exception:
            continue

    with _hf_cache_lock:
        _hf_discovered_cache["ts"] = now
        _hf_discovered_cache["files"] = entries
        _hf_discovered_cache["parquet_urls"] = [e["url"] for e in entries if e["path"].lower().endswith(".parquet")]
    return entries

def _hf_discover_parquet_urls() -> list[str]:
    urls: list[str] = []
    if HF_AUTO_DISCOVER and HF_REPO_ID:
        _hf_list_files(HF_REPO_ID, HF_REPO_TYPE, force=False)
        with _hf_cache_lock:
            urls.extend(list(_hf_discovered_cache["parquet_urls"]))
    return urls

def _hf_bucket_stats(repo_id: Optional[str] = None, repo_type: Optional[str] = None) -> dict[str, Any]:
    files = _hf_list_files(repo_id=repo_id, repo_type=repo_type, force=False)
    total_bytes = sum(int(f.get("size") or 0) for f in files)
    parquet_files = [f for f in files if str(f.get("path", "")).lower().endswith(".parquet")]
    return {
        "repo_id": (repo_id or HF_REPO_ID).strip(),
        "repo_type": (repo_type or HF_REPO_TYPE).strip().lower(),
        "total_files": len(files),
        "parquet_files": len(parquet_files),
        "total_bytes": total_bytes,
    }

# ============================================================================
# DUCKDB PARQUET ENGINE (MAPPED TO ACTUAL COLUMNS)
# ============================================================================

_duck_lock = threading.Lock()
_duck_con: Optional[duckdb.DuckDBPyConnection] = None

def _discover_parquet_targets() -> list[str]:
    targets: list[str] = list(PARQUET_SOURCES)
    for u in _hf_discover_parquet_urls():
        if u not in targets:
            targets.append(u)
    for p in sorted(PARQUET_DIR.glob("*.parquet")):
        if p.is_file() and p.stat().st_size > 0:
            sp = str(p)
            if sp not in targets:
                targets.append(sp)
    return targets

def _get_duck() -> duckdb.DuckDBPyConnection:
    global _duck_con
    with _duck_lock:
        if _duck_con is not None:
            return _duck_con
        con = duckdb.connect()
        con.execute(f"SET threads = {DUCK_THREADS};")
        con.execute(f"SET memory_limit = '{DUCK_MEM_LIMIT}';")
        try:
            con.execute("INSTALL httpfs; LOAD httpfs;")
            if HF_TOKEN:
                escaped = HF_TOKEN.replace("'", "''")
                con.execute(
                    f"CREATE SECRET IF NOT EXISTS hf_sec (TYPE HUGGINGFACE, TOKEN '{escaped}');"
                )
        except Exception:
            pass
        _duck_con = con
        return _duck_con

def _phone_variants(raw: str) -> list[str]:
    digits = "".join(ch for ch in raw if ch.isdigit())
    if not digits:
        return []
    out = {digits}
    if len(digits) == 10:
        out.add("91" + digits)
        out.add("0" + digits)
    elif digits.startswith("91") and len(digits) == 12:
        base = digits[2:]
        out.add(base)
        out.add("0" + base)
    elif digits.startswith("0") and len(digits) == 11:
        base = digits[1:]
        out.add(base)
        out.add("91" + base)
    return list(out)

def _clean_field_val(val: Any) -> str:
    if val is None:
        return ""
    s = str(val).strip()
    if s.lower() in ("null", "none", "nullll", "nan", "na"):
        return ""
    return s

def _format_parquet_rows(raw_rows: list[tuple[Any, ...]], col_names: list[str]) -> list[dict[str, Any]]:
    formatted: list[dict[str, Any]] = []
    for r in raw_rows:
        item = dict(zip(col_names, r))
        lower_map = {str(k).lower(): v for k, v in item.items()}

        def get_c(*keys: str) -> str:
            for k in keys:
                if k in item and _clean_field_val(item[k]) != "":
                    return _clean_field_val(item[k])
                kl = k.lower()
                if kl in lower_map and _clean_field_val(lower_map[kl]) != "":
                    return _clean_field_val(lower_map[kl])
            return ""

        mob = get_c("phoneNumber", "mobile", "mobile no.", "phone", "number", "contact")
        alt = get_c("otherNumber", "alt", "alternative_number", "alt_mobile")
        name = get_c("name", "full_name")
        fname = get_c("fathersName", "fname", "father_name", "father")
        addr = get_c("address", "addr")
        district = get_c("district")
        pincode = get_c("pincode")
        state = get_c("state")
        town = get_c("town")
        source = get_c("source", "circle", "operator")

        formatted.append(
            {
                "phoneNumber": mob,
                "mobile": mob,
                "otherNumber": alt,
                "alt": alt,
                "name": name,
                "fathersName": fname,
                "fname": fname,
                "address": addr,
                "district": district,
                "pincode": pincode,
                "state": state,
                "town": town,
                "source": source,
            }
        )
    return formatted

def _query_parquet(
    number: str = "",
    limit: int = 25,
    name: str = "",
    city: str = "",
    pincode: str = "",
    fname: str = "",
    state: str = "",
    district: str = "",
    source: str = "",
) -> tuple[list[dict[str, Any]], str]:
    targets = _discover_parquet_targets()
    if not targets:
        return [], "parquet-no-source"

    sql_list = ", ".join("'" + t.replace("'", "''") + "'" for t in targets)
    con = _get_duck()
    with _duck_lock:
        desc_rows = con.execute(f"DESCRIBE SELECT * FROM read_parquet([{sql_list}]) LIMIT 1").fetchall()
        cols = {str(r[0]).lower(): str(r[0]) for r in desc_rows}
        if not cols:
            return [], "parquet-empty-schema"

        def pick(*names: str) -> Optional[str]:
            for n in names:
                if n.lower() in cols:
                    return cols[n.lower()]
            return None

        phone_cols = [
            c
            for c in (
                pick("phoneNumber", "mobile", "phone", "number"),
                pick("otherNumber", "alt", "alternative_number", "alt_mobile"),
            )
            if c
        ]
        name_col = pick("name", "full_name")
        fname_col = pick("fathersName", "fname", "father_name", "father")
        addr_col = pick("address", "addr")
        dist_col = pick("district")
        pin_col = pick("pincode")
        state_col = pick("state")
        town_col = pick("town")
        src_col = pick("source", "circle", "operator")

        clauses: list[str] = []
        variants = _phone_variants(number) if number else []
        if variants and phone_cols:
            var_sql = ", ".join("'" + v.replace("'", "''") + "'" for v in variants)
            or_phone = [
                f"regexp_replace(CAST(\"{pc}\" AS VARCHAR), '[^0-9]', '', 'g') IN ({var_sql})"
                for pc in phone_cols
            ]
            clauses.append("(" + " OR ".join(or_phone) + ")")

        if name.strip() and name_col:
            esc = name.strip().replace("'", "''")
            clauses.append(f"CAST(\"{name_col}\" AS VARCHAR) ILIKE '%{esc}%'")

        if fname.strip() and fname_col:
            esc = fname.strip().replace("'", "''")
            clauses.append(f"CAST(\"{fname_col}\" AS VARCHAR) ILIKE '%{esc}%'")

        if city.strip():
            esc = city.strip().replace("'", "''")
            loc_cols = [c for c in (addr_col, town_col, dist_col) if c]
            if loc_cols:
                clauses.append("(" + " OR ".join(f"CAST(\"{c}\" AS VARCHAR) ILIKE '%{esc}%'" for c in loc_cols) + ")")

        if pincode.strip() and pin_col:
            esc = pincode.strip().replace("'", "''")
            clauses.append(f"CAST(\"{pin_col}\" AS VARCHAR) ILIKE '%{esc}%'")

        if state.strip() and state_col:
            esc = state.strip().replace("'", "''")
            clauses.append(f"CAST(\"{state_col}\" AS VARCHAR) ILIKE '%{esc}%'")

        if district.strip() and dist_col:
            esc = district.strip().replace("'", "''")
            clauses.append(f"CAST(\"{dist_col}\" AS VARCHAR) ILIKE '%{esc}%'")

        if source.strip() and src_col:
            esc = source.strip().replace("'", "''")
            clauses.append(f"CAST(\"{src_col}\" AS VARCHAR) ILIKE '%{esc}%'")

        if not clauses:
            return [], "parquet-no-filter"

        where_sql = " AND ".join(clauses)
        safe_limit = max(1, min(100, limit))
        cur = con.execute(
            f"SELECT * FROM read_parquet([{sql_list}]) WHERE {where_sql} LIMIT {safe_limit}"
        )
        raw_rows = cur.fetchall()
        col_names = [d[0] for d in cur.description]

    return _format_parquet_rows(raw_rows, col_names), "hf-parquet-duckdb"

# ============================================================================
# API KEY VALIDATION & LOGGING
# ============================================================================

def _validate_and_consume_key(api_key: str) -> tuple[bool, str, int, str]:
    today = time.strftime("%Y-%m-%d")
    now = int(time.time())
    with _db_lock:
        conn = _get_sqlite()
        row = conn.execute("SELECT * FROM api_keys WHERE api_key = ?", (api_key,)).fetchone()
        if not row:
            conn.close()
            return False, "Invalid API key", 0, "unknown"
        if not row["active"]:
            conn.close()
            return False, "API key disabled", 0, row["owner_admin"]
        if int(row["expires_at"]) > 0 and int(row["expires_at"]) < now:
            conn.close()
            return False, "API key expired", 0, row["owner_admin"]

        used = int(row["used_today"])
        if row["day_stamp"] != today:
            used = 0
        limit_val = int(row["daily_limit"])
        if used >= limit_val:
            conn.close()
            return False, "Daily request quota exceeded", 0, row["owner_admin"]

        used += 1
        conn.execute(
            "UPDATE api_keys SET used_today = ?, day_stamp = ? WHERE id = ?",
            (used, today, row["id"]),
        )
        conn.commit()
        conn.close()
        return True, "OK", max(0, limit_val - used), row["owner_admin"]

def _record_log(
    endpoint: str,
    query_val: str,
    api_key: str,
    actor: str,
    ip_addr: str,
    status_ok: bool,
    engine: str,
    hits: int,
) -> None:
    with _db_lock:
        conn = _get_sqlite()
        conn.execute(
            """
            INSERT INTO api_logs (ts, endpoint, query_val, api_key, actor, ip_addr, status_ok, engine, hits)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (int(time.time()), endpoint, query_val, api_key, actor, ip_addr, 1 if status_ok else 0, engine, hits),
        )
        conn.commit()
        conn.close()

# ============================================================================
# PUBLIC & NUMBER-TO-INFO API ENDPOINTS
# ============================================================================

@app.get("/health")
def health():
    sec = _get_security()
    targets = _discover_parquet_targets()
    return {
        "status": True,
        "version": "2.3.0",
        "developer": DEV_TAG,
        "maintenance": sec["maintenance_mode"],
        "theme": sec["theme"],
        "hf_repo": HF_REPO_ID,
        "hf_repo_type": HF_REPO_TYPE,
        "parquet_sources": targets,
        "parquet_sources_count": len(targets),
        "duckdb_threads": DUCK_THREADS,
        "duckdb_memory_limit": DUCK_MEM_LIMIT,
    }

@app.get("/num")
async def lookup_number(
    request: Request,
    key: str = Query(default=""),
    number: str = Query(default=""),
    limit: int = Query(default=25, ge=1, le=100),
):
    ip = _client_ip(request)
    sec = _get_security()

    if ip in sec["blocked_ips"]:
        _record_log("/num", number, key or "none", "blocked", ip, False, "security-block", 0)
        return JSONResponse(
            status_code=403,
            content={"status": False, "developer": DEV_TAG, "paid_api": PAID_NOTICE, "detail": "IP blocked"},
        )

    if sec["allowed_ips"] and ip not in sec["allowed_ips"]:
        _record_log("/num", number, key or "none", "ip-restricted", ip, False, "security-allowlist", 0)
        return JSONResponse(
            status_code=403,
            content={"status": False, "developer": DEV_TAG, "paid_api": PAID_NOTICE, "detail": "IP not in allowlist"},
        )

    if sec["maintenance_mode"]:
        return JSONResponse(
            status_code=503,
            content={"status": False, "developer": DEV_TAG, "paid_api": PAID_NOTICE, "detail": "Platform in maintenance mode"},
        )

    if not _check_rate_limit(ip, sec["rate_limit_per_min"]):
        _record_log("/num", number, key or "none", "rate-limit", ip, False, "rate-limit", 0)
        return JSONResponse(
            status_code=429,
            content={"status": False, "developer": DEV_TAG, "paid_api": PAID_NOTICE, "detail": "Too many requests"},
        )

    remaining = 999999
    actor = "guest"
    if sec["require_key"]:
        ok, msg, remaining, actor = _validate_and_consume_key(key.strip())
        if not ok:
            _record_log("/num", number, key or "missing", "invalid-key", ip, False, "auth", 0)
            return JSONResponse(
                status_code=401,
                content={"status": False, "developer": DEV_TAG, "paid_api": PAID_NOTICE, "detail": msg},
            )

    clean_num = "".join(ch for ch in number if ch.isdigit())
    if len(clean_num) < 6:
        _record_log("/num", number, key or "none", actor, ip, False, "validation", 0)
        return JSONResponse(
            status_code=400,
            content={
                "status": False,
                "developer": DEV_TAG,
                "paid_api": PAID_NOTICE,
                "number": number,
                "count": 0,
                "remaining_requests": remaining,
                "data": [],
            },
        )

    t0 = time.time()
    try:
        rows, engine = _query_parquet(number=clean_num, limit=limit)
    except Exception as exc:
        _record_log("/num", clean_num, key or "none", actor, ip, False, "duckdb-error", 0)
        return JSONResponse(
            status_code=500,
            content={
                "status": False,
                "developer": DEV_TAG,
                "paid_api": PAID_NOTICE,
                "number": clean_num,
                "count": 0,
                "remaining_requests": remaining,
                "meta": {"engine": "hf-parquet-duckdb", "error": str(exc)},
                "data": [],
            },
        )

    elapsed_ms = round((time.time() - t0) * 1000.0, 2)
    _record_log("/num", clean_num, key or "none", actor, ip, True, engine, len(rows))

    base_url = str(request.base_url).rstrip("/")
    share_url = f"{base_url}/num?key={quote(key)}&number={quote(clean_num)}"

    return {
        "status": True,
        "developer": DEV_TAG,
        "paid_api": PAID_NOTICE,
        "number": clean_num,
        "count": len(rows),
        "remaining_requests": remaining,
        "api_url": share_url,
        "meta": {
            "engine": engine,
            "latency_ms": elapsed_ms,
            "sources_active": len(_discover_parquet_targets()),
        },
        "data": rows,
    }

class BatchNumReq(BaseModel):
    key: str = ""
    numbers: list[str]
    limit_per_number: int = 10

@app.post("/api/batch-num")
async def batch_lookup_number(req: BatchNumReq, request: Request):
    ip = _client_ip(request)
    sec = _get_security()
    if ip in sec["blocked_ips"] or sec["maintenance_mode"]:
        raise HTTPException(status_code=403, detail="Access denied")
    if not _check_rate_limit(ip, sec["rate_limit_per_min"]):
        raise HTTPException(status_code=429, detail="Too many requests")

    remaining = 999999
    actor = "guest"
    if sec["require_key"]:
        ok, msg, remaining, actor = _validate_and_consume_key(req.key.strip())
        if not ok:
            raise HTTPException(status_code=401, detail=msg)

    targets_num = ["".join(ch for ch in n if ch.isdigit()) for n in (req.numbers or [])[:20]]
    targets_num = [n for n in targets_num if len(n) >= 6]
    if not targets_num:
        raise HTTPException(status_code=400, detail="Provide at least one valid phone number")

    results: dict[str, list[dict[str, Any]]] = {}
    for num in targets_num:
        rows, _ = _query_parquet(number=num, limit=max(1, min(25, req.limit_per_number)))
        results[num] = rows

    _record_log("/api/batch-num", ",".join(targets_num), req.key or "none", actor, ip, True, "hf-parquet-duckdb", len(targets_num))
    return {
        "status": True,
        "developer": DEV_TAG,
        "paid_api": PAID_NOTICE,
        "queried_count": len(targets_num),
        "remaining_requests": remaining,
        "results": results,
    }

@app.get("/search")
async def search_multi_field(
    request: Request,
    key: str = Query(default=""),
    number: str = Query(default=""),
    name: str = Query(default=""),
    fname: str = Query(default=""),
    city: str = Query(default=""),
    pincode: str = Query(default=""),
    state: str = Query(default=""),
    district: str = Query(default=""),
    source: str = Query(default=""),
    limit: int = Query(default=25, ge=1, le=100),
):
    ip = _client_ip(request)
    sec = _get_security()

    if ip in sec["blocked_ips"]:
        return JSONResponse(status_code=403, content={"status": False, "developer": DEV_TAG, "detail": "IP blocked"})
    if sec["allowed_ips"] and ip not in sec["allowed_ips"]:
        return JSONResponse(status_code=403, content={"status": False, "developer": DEV_TAG, "detail": "IP not in allowlist"})
    if sec["maintenance_mode"]:
        return JSONResponse(status_code=503, content={"status": False, "developer": DEV_TAG, "detail": "Platform in maintenance mode"})
    if not _check_rate_limit(ip, sec["rate_limit_per_min"]):
        return JSONResponse(status_code=429, content={"status": False, "developer": DEV_TAG, "detail": "Too many requests"})

    remaining = 999999
    actor = "guest"
    if sec["require_key"]:
        ok, msg, remaining, actor = _validate_and_consume_key(key.strip())
        if not ok:
            return JSONResponse(status_code=401, content={"status": False, "developer": DEV_TAG, "detail": msg})

    clean_num = "".join(ch for ch in number if ch.isdigit())
    q_label = clean_num or name.strip() or fname.strip() or city.strip() or pincode.strip() or state.strip() or district.strip() or source.strip()
    if not q_label:
        return JSONResponse(
            status_code=400,
            content={"status": False, "developer": DEV_TAG, "count": 0, "remaining_requests": remaining, "data": []},
        )

    t0 = time.time()
    try:
        rows, engine = _query_parquet(
            number=clean_num,
            limit=limit,
            name=name,
            city=city,
            pincode=pincode,
            fname=fname,
            state=state,
            district=district,
            source=source,
        )
    except Exception as exc:
        _record_log("/search", q_label, key or "none", actor, ip, False, "duckdb-error", 0)
        return JSONResponse(
            status_code=500,
            content={"status": False, "developer": DEV_TAG, "count": 0, "remaining_requests": remaining, "error": str(exc), "data": []},
        )

    elapsed_ms = round((time.time() - t0) * 1000.0, 2)
    _record_log("/search", q_label, key or "none", actor, ip, True, engine, len(rows))
    return {
        "status": True,
        "developer": DEV_TAG,
        "paid_api": PAID_NOTICE,
        "query": q_label,
        "count": len(rows),
        "remaining_requests": remaining,
        "meta": {"engine": engine, "latency_ms": elapsed_ms, "sources_active": len(_discover_parquet_targets())},
        "data": rows,
    }

# ============================================================================
# ADMIN / OWNER AUTH & MANAGEMENT APIs
# ============================================================================

@app.post("/login")
def login_submit(username: str = Form(...), password: str = Form(...)):
    u = username.strip()
    pw_hash = hashlib.sha256(password.encode()).hexdigest()
    with _db_lock:
        conn = _get_sqlite()
        adm = conn.execute(
            "SELECT username, password_hash, role, active FROM admins WHERE username = ?",
            (u,),
        ).fetchone()
        conn.close()

    if not adm or not adm["active"] or not hmac.compare_digest(adm["password_hash"], pw_hash):
        return RedirectResponse(url="/login?err=1", status_code=303)

    token = _sign_token(adm["username"], adm["role"])
    resp = RedirectResponse(url="/dashboard", status_code=303)
    resp.set_cookie(
        key="zad_session",
        value=token,
        max_age=SESSION_TTL,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return resp

@app.get("/logout")
def logout():
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie("zad_session", path="/")
    return resp

class CreateAdminReq(BaseModel):
    username: str
    password: str
    role: str = "admin"
    can_manage_keys: bool = True
    can_manage_admins: bool = False
    can_view_logs: bool = False

@app.post("/api/admins")
def api_create_admin(req: CreateAdminReq, request: Request):
    sess = _verify_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")
    if sess["role"] != "owner" and sess["can_manage_admins"] != "1":
        raise HTTPException(status_code=403, detail="Owner or admin-manager permission required")

    u = req.username.strip()
    if len(u) < 3 or len(req.password) < 6:
        raise HTTPException(status_code=400, detail="Username >= 3 chars and password >= 6 chars required")

    target_role = "owner" if (req.role == "owner" and sess["role"] == "owner") else "admin"
    pw_hash = hashlib.sha256(req.password.encode()).hexdigest()
    now = int(time.time())

    with _db_lock:
        conn = _get_sqlite()
        try:
            conn.execute(
                """
                INSERT INTO admins (username, password_hash, role, can_manage_keys, can_manage_admins, can_view_logs, active, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    u,
                    pw_hash,
                    target_role,
                    1 if req.can_manage_keys else 0,
                    1 if (req.can_manage_admins and sess["role"] == "owner") else 0,
                    1 if (req.can_view_logs or sess["role"] == "owner") else 0,
                    sess["username"],
                    now,
                ),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            raise HTTPException(status_code=409, detail="Admin username already exists")
        conn.close()
    return {"status": True, "username": u, "role": target_role}

@app.get("/api/overview")
def api_overview(request: Request):
    sess = _verify_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")

    is_owner = sess["role"] == "owner"
    can_view_logs = is_owner or sess["can_view_logs"] == "1"

    with _db_lock:
        conn = _get_sqlite()
        if is_owner:
            admins = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, username, role, can_manage_keys, can_manage_admins, can_view_logs, active, created_by, created_at FROM admins ORDER BY id ASC"
                ).fetchall()
            ]
            keys = [dict(r) for r in conn.execute("SELECT * FROM api_keys ORDER BY id DESC").fetchall()]
        else:
            admins = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, username, role, can_manage_keys, can_manage_admins, can_view_logs, active, created_by, created_at FROM admins WHERE username = ?",
                    (sess["username"],),
                ).fetchall()
            ]
            keys = [
                dict(r)
                for r in conn.execute("SELECT * FROM api_keys WHERE owner_admin = ? ORDER BY id DESC", (sess["username"],)).fetchall()
            ]

        logs: list[dict[str, Any]] = []
        if can_view_logs:
            raw_logs = conn.execute("SELECT * FROM api_logs ORDER BY id DESC LIMIT 100").fetchall()
            for lr in raw_logs:
                entry = dict(lr)
                if not is_owner:
                    entry["ip_addr"] = "owner-only"
                    entry["api_key"] = "***"
                logs.append(entry)
        conn.close()

    sec = _get_security()
    if not is_owner:
        sec["blocked_ips"] = ["owner-only"]
        sec["allowed_ips"] = ["owner-only"]

    return {
        "status": True,
        "session": sess,
        "is_owner": is_owner,
        "security": sec,
        "hf_repo": HF_REPO_ID,
        "hf_stats": _hf_bucket_stats(),
        "parquet_sources": _discover_parquet_targets(),
        "admins": admins,
        "keys": keys,
        "logs": logs,
    }

class CreateKeyReq(BaseModel):
    label: str = "API Key"
    daily_limit: int = 1000
    days_valid: int = 30
    owner_admin: Optional[str] = None

@app.post("/api/keys")
def api_create_key(req: CreateKeyReq, request: Request):
    sess = _verify_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")
    if sess["role"] != "owner" and sess["can_manage_keys"] != "1":
        raise HTTPException(status_code=403, detail="Key management not permitted")

    new_key = "ZAD-" + secrets.token_hex(8).upper()
    now = int(time.time())
    exp = now + (max(1, req.days_valid) * 86400) if req.days_valid > 0 else 0
    today = time.strftime("%Y-%m-%d")
    assigned = req.owner_admin.strip() if (req.owner_admin and sess["role"] == "owner") else sess["username"]

    with _db_lock:
        conn = _get_sqlite()
        conn.execute(
            """
            INSERT INTO api_keys (api_key, label, owner_admin, daily_limit, used_today, day_stamp, expires_at, active, created_at)
            VALUES (?, ?, ?, ?, 0, ?, ?, 1, ?)
            """,
            (new_key, req.label.strip() or "API Key", assigned, max(1, req.daily_limit), today, exp, now),
        )
        conn.commit()
        conn.close()
    return {"status": True, "api_key": new_key, "owner_admin": assigned, "expires_at": exp}

@app.post("/api/keys/{key_id}/toggle")
def api_toggle_key(key_id: int, request: Request):
    sess = _verify_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")
    with _db_lock:
        conn = _get_sqlite()
        row = conn.execute("SELECT id, owner_admin, active FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Key not found")
        if sess["role"] != "owner" and row["owner_admin"] != sess["username"]:
            conn.close()
            raise HTTPException(status_code=403, detail="Forbidden")
        conn.execute("UPDATE api_keys SET active = ? WHERE id = ?", (0 if row["active"] else 1, key_id))
        conn.commit()
        conn.close()
    return {"status": True}

@app.delete("/api/keys/{key_id}")
def api_delete_key(key_id: int, request: Request):
    sess = _verify_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")
    with _db_lock:
        conn = _get_sqlite()
        row = conn.execute("SELECT id, owner_admin FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Key not found")
        if sess["role"] != "owner" and row["owner_admin"] != sess["username"]:
            conn.close()
            raise HTTPException(status_code=403, detail="Forbidden")
        conn.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
        conn.commit()
        conn.close()
    return {"status": True}

@app.post("/api/logs/clear")
def api_clear_logs(request: Request):
    sess = _verify_session(request)
    if not sess or sess["role"] != "owner":
        raise HTTPException(status_code=403, detail="Only owner can clear logs")
    with _db_lock:
        conn = _get_sqlite()
        conn.execute("DELETE FROM api_logs")
        conn.commit()
        conn.close()
    return {"status": True}

class SecurityUpdateReq(BaseModel):
    theme: Optional[str] = None
    rate_limit_per_min: Optional[int] = None
    blocked_ips: Optional[list[str]] = None
    allowed_ips: Optional[list[str]] = None
    maintenance_mode: Optional[bool] = None
    require_key: Optional[bool] = None

@app.post("/api/security")
def api_update_security(req: SecurityUpdateReq, request: Request):
    sess = _verify_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")
    if sess["role"] != "owner":
        raise HTTPException(status_code=403, detail="Only owner can modify platform security")

    cur = _get_security()
    theme = req.theme if req.theme in ("white-blue", "white-red", "black-red") else cur["theme"]
    rpm = max(5, min(1000, int(req.rate_limit_per_min))) if req.rate_limit_per_min is not None else cur["rate_limit_per_min"]
    blocked = req.blocked_ips if req.blocked_ips is not None else cur["blocked_ips"]
    allowed = req.allowed_ips if req.allowed_ips is not None else cur["allowed_ips"]
    maint = 1 if (req.maintenance_mode if req.maintenance_mode is not None else cur["maintenance_mode"]) else 0
    req_key = 1 if (req.require_key if req.require_key is not None else cur["require_key"]) else 0

    with _db_lock:
        conn = _get_sqlite()
        conn.execute(
            """
            UPDATE security_settings
            SET theme = ?, rate_limit_per_min = ?, blocked_ips = ?, allowed_ips = ?, maintenance_mode = ?, require_key = ?
            WHERE id = 1
            """,
            (theme, rpm, json.dumps(blocked), json.dumps(allowed), maint, req_key),
        )
        conn.commit()
        conn.close()
    return {"status": True, "security": _get_security()}

class ParquetSourceReq(BaseModel):
    url: str

@app.post("/api/parquet-sources")
def api_add_parquet_source(req: ParquetSourceReq, request: Request):
    global _duck_con
    sess = _verify_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")
    if sess["role"] != "owner":
        raise HTTPException(status_code=403, detail="Only owner can add parquet sources")
    u = req.url.strip()
    if not u.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Valid http(s) parquet URL required")
    if u not in PARQUET_SOURCES:
        PARQUET_SOURCES.append(u)
    with _duck_lock:
        _duck_con = None
    return {"status": True, "parquet_sources": _discover_parquet_targets()}

@app.get("/api/parquet/inspect")
def api_parquet_inspect(request: Request):
    sess = _verify_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")
    targets = _discover_parquet_targets()
    if not targets:
        return {"status": False, "sources": [], "columns": []}
    sql_list = ", ".join("'" + t.replace("'", "''") + "'" for t in targets)
    con = _get_duck()
    with _duck_lock:
        try:
            desc = con.execute(f"DESCRIBE SELECT * FROM read_parquet([{sql_list}]) LIMIT 1").fetchall()
            cols = [{"name": str(r[0]), "type": str(r[1])} for r in desc]
            return {"status": True, "sources": targets, "columns": cols}
        except Exception as exc:
            return {"status": False, "sources": targets, "error": str(exc)}

@app.get("/api/hf/files")
def api_hf_files(request: Request, repo_id: Optional[str] = None, repo_type: Optional[str] = None, refresh: bool = False):
    sess = _verify_session(request)
    if not sess:
        raise HTTPException(status_code=401, detail="Unauthorized")
    files = _hf_list_files(repo_id=repo_id, repo_type=repo_type, force=refresh)
    return {"status": True, "repo_id": repo_id or HF_REPO_ID, "count": len(files), "files": files}

# ============================================================================
# GLASSMORPHISM UI
# ============================================================================

def _render_shell(title: str, active_theme: str, body_html: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en" data-theme="{active_theme}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title} - {DEV_TAG}</title>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css">
<style>
  :root {{
    --bg-grad: linear-gradient(135deg, #f4f8ff 0%, #e6f0ff 55%, #dbeafe 100%);
    --glass-bg: rgba(255, 255, 255, 0.72);
    --glass-border: rgba(37, 99, 235, 0.22);
    --text-main: #0f172a;
    --text-muted: #475569;
    --accent: #2563eb;
    --accent-soft: rgba(37, 99, 235, 0.12);
    --input-bg: rgba(255, 255, 255, 0.88);
    --row-hover: rgba(37, 99, 235, 0.06);
  }}
  html[data-theme="white-red"] {{
    --bg-grad: linear-gradient(135deg, #fff6f6 0%, #ffe6e6 55%, #ffd6d6 100%);
    --glass-bg: rgba(255, 255, 255, 0.74);
    --glass-border: rgba(220, 38, 38, 0.24);
    --text-main: #18181b;
    --text-muted: #52525b;
    --accent: #dc2626;
    --accent-soft: rgba(220, 38, 38, 0.12);
    --input-bg: rgba(255, 255, 255, 0.9);
    --row-hover: rgba(220, 38, 38, 0.06);
  }}
  html[data-theme="black-red"] {{
    --bg-grad: radial-gradient(circle at top left, #2a070b 0%, #09090b 60%, #050506 100%);
    --glass-bg: rgba(18, 18, 22, 0.72);
    --glass-border: rgba(239, 68, 68, 0.28);
    --text-main: #f4f4f5;
    --text-muted: #a1a1aa;
    --accent: #ef4444;
    --accent-soft: rgba(239, 68, 68, 0.16);
    --input-bg: rgba(24, 24, 28, 0.85);
    --row-hover: rgba(239, 68, 68, 0.09);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    min-height: 100vh;
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg-grad);
    color: var(--text-main);
    padding: 20px;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  .glass {{
    background: var(--glass-bg);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border: 1px solid var(--glass-border);
    border-radius: 18px;
    box-shadow: 0 12px 34px rgba(0, 0, 0, 0.12);
  }}
  .topbar {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 14px 20px;
    margin-bottom: 18px;
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 700;
    font-size: 1.05rem;
  }}
  .brand i {{ color: var(--accent); font-size: 1.25rem; }}
  .theme-switch {{ display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }}
  .t-btn {{
    border: 1px solid var(--glass-border);
    background: var(--input-bg);
    color: var(--text-main);
    padding: 7px 12px;
    border-radius: 10px;
    cursor: pointer;
    font-size: 0.82rem;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }}
  .t-btn.active {{
    background: var(--accent);
    color: #ffffff;
    border-color: var(--accent);
  }}
  .btn {{
    border: 1px solid var(--accent);
    background: var(--accent);
    color: #ffffff;
    padding: 9px 14px;
    border-radius: 10px;
    cursor: pointer;
    font-weight: 600;
    font-size: 0.88rem;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    text-decoration: none;
  }}
  .btn.ghost {{
    background: var(--accent-soft);
    color: var(--text-main);
    border-color: var(--glass-border);
  }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 18px; margin-bottom: 18px; }}
  .card {{ padding: 18px; }}
  .card-title {{
    display: flex;
    align-items: center;
    gap: 8px;
    font-weight: 700;
    margin-bottom: 14px;
    font-size: 0.98rem;
  }}
  .card-title i {{ color: var(--accent); }}
  .field {{ margin-bottom: 11px; }}
  .field label {{
    display: block;
    font-size: 0.78rem;
    color: var(--text-muted);
    margin-bottom: 5px;
    font-weight: 600;
  }}
  .input {{
    width: 100%;
    padding: 9px 12px;
    border-radius: 10px;
    border: 1px solid var(--glass-border);
    background: var(--input-bg);
    color: var(--text-main);
    font-size: 0.9rem;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--glass-border); }}
  tr:hover td {{ background: var(--row-hover); }}
  .muted {{ color: var(--text-muted); font-size: 0.82rem; }}
  .pill {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 8px;
    border-radius: 999px;
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 0.75rem;
    font-weight: 700;
  }}
  pre {{
    background: var(--input-bg);
    border: 1px solid var(--glass-border);
    border-radius: 12px;
    padding: 12px;
    overflow-x: auto;
    font-size: 0.8rem;
    margin: 10px 0 0 0;
  }}
</style>
</head>
<body>
<div class="wrap">
  <div class="glass topbar">
    <div class="brand">
      <i class="fa-solid fa-shield-halved"></i>
      <span>ZAD OSINT // NUMBER-TO-INFO</span>
      <span class="pill"><i class="fa-solid fa-database"></i> DUCKDB PARQUET v2.3</span>
    </div>
    <div class="theme-switch">
      <button type="button" class="t-btn" data-t="white-blue" onclick="setTheme('white-blue')"><i class="fa-solid fa-droplet"></i> White Blue</button>
      <button type="button" class="t-btn" data-t="white-red" onclick="setTheme('white-red')"><i class="fa-solid fa-heart-pulse"></i> White Red</button>
      <button type="button" class="t-btn" data-t="black-red" onclick="setTheme('black-red')"><i class="fa-solid fa-skull-crossbones"></i> Black Red</button>
      <a class="btn ghost" href="/dashboard"><i class="fa-solid fa-gauge-high"></i> Panel</a>
      <a class="btn ghost" href="/logout"><i class="fa-solid fa-right-from-bracket"></i> Exit</a>
    </div>
  </div>
  {body_html}
</div>
<script>
  function syncThemeButtons() {{
    const cur = document.documentElement.getAttribute("data-theme") || "white-blue";
    document.querySelectorAll(".t-btn").forEach(b => {{
      b.classList.toggle("active", b.getAttribute("data-t") === cur);
    }});
  }}
  async function setTheme(t) {{
    document.documentElement.setAttribute("data-theme", t);
    syncThemeButtons();
    try {{
      await fetch("/api/security", {{
        method: "POST",
        headers: {{"Content-Type": "application/json"}},
        body: JSON.stringify({{theme: t}})
      }});
    }} catch (e) {{}}
  }}
  syncThemeButtons();
</script>
</body>
</html>"""

@app.get("/", response_class=HTMLResponse)
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, err: Optional[str] = None):
    if _verify_session(request):
        return RedirectResponse(url="/dashboard", status_code=303)
    sec = _get_security()
    err_box = (
        '<div class="field"><span class="pill"><i class="fa-solid fa-triangle-exclamation"></i> Invalid username or password</span></div>'
        if err
        else ""
    )
    body = f"""
    <div class="glass card" style="max-width:440px;margin:48px auto;">
      <div class="card-title"><i class="fa-solid fa-lock"></i> Admin & Owner Authentication</div>
      <p class="muted"><i class="fa-solid fa-circle-info"></i> Sign in with your configured owner or admin account.</p>
      {err_box}
      <form method="post" action="/login">
        <div class="field">
          <label><i class="fa-solid fa-user"></i> Username</label>
          <input class="input" type="text" name="username" required autocomplete="username">
        </div>
        <div class="field">
          <label><i class="fa-solid fa-key"></i> Password</label>
          <input class="input" type="password" name="password" required autocomplete="current-password">
        </div>
        <button class="btn" type="submit" style="width:100%;justify-content:center;"><i class="fa-solid fa-right-to-bracket"></i> Sign In</button>
      </form>
    </div>
    """
    return _render_shell("Login", sec["theme"], body)

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request):
    sess = _verify_session(request)
    if not sess:
        return RedirectResponse(url="/login", status_code=303)
    sec = _get_security()
    body = """
    <div class="grid-2">
      <div class="glass card">
        <div class="card-title"><i class="fa-solid fa-magnifying-glass"></i> Live Number & Batch Lookup</div>
        <div class="field">
          <label><i class="fa-solid fa-key"></i> API Key</label>
          <input class="input" id="qKey" placeholder="ZAD-...">
        </div>
        <div class="field">
          <label><i class="fa-solid fa-phone"></i> Target Number (or comma-separated for Batch)</label>
          <input class="input" id="qNum" placeholder="9740833852">
        </div>
        <div class="field">
          <label><i class="fa-solid fa-link"></i> Direct API Endpoint</label>
          <input class="input" id="apiEndpointBox" readonly placeholder="/num?key=...&number=...">
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn" onclick="runLookup()"><i class="fa-solid fa-bolt"></i> Query /num</button>
          <button class="btn ghost" onclick="runBatch()"><i class="fa-solid fa-layer-group"></i> Batch Lookup</button>
          <button class="btn ghost" onclick="copyApiUrl()"><i class="fa-solid fa-copy"></i> Copy URL</button>
        </div>
        <pre id="qOut">Ready.</pre>
      </div>

      <div class="glass card">
        <div class="card-title"><i class="fa-solid fa-key"></i> Issue API Key</div>
        <div class="field">
          <label><i class="fa-solid fa-tag"></i> Label</label>
          <input class="input" id="kLabel" value="Client Key">
        </div>
        <div class="field">
          <label><i class="fa-solid fa-gauge"></i> Daily Limit</label>
          <input class="input" id="kLimit" type="number" value="1000">
        </div>
        <div class="field">
          <label><i class="fa-solid fa-calendar-days"></i> Validity (Days)</label>
          <input class="input" id="kDays" type="number" value="30">
        </div>
        <button class="btn" onclick="createKey()"><i class="fa-solid fa-plus"></i> Generate Key</button>
        <pre id="kMsg"></pre>
      </div>
    </div>

    <div class="grid-2" id="ownerSection" style="display:none;">
      <div class="glass card">
        <div class="card-title"><i class="fa-solid fa-user-plus"></i> Owner: Add Sub-Admin</div>
        <div class="field">
          <label><i class="fa-solid fa-user"></i> New Admin Username</label>
          <input class="input" id="aUser" placeholder="subadmin1">
        </div>
        <div class="field">
          <label><i class="fa-solid fa-lock"></i> Password</label>
          <input class="input" id="aPass" type="password" placeholder="StrongPass123">
        </div>
        <div class="field">
          <label><i class="fa-solid fa-sliders"></i> Permissions</label>
          <div class="muted">
            <input type="checkbox" id="pKeys" checked> <i class="fa-solid fa-key"></i> Manage Keys &nbsp;
            <input type="checkbox" id="pLogs"> <i class="fa-solid fa-list"></i> View Logs
          </div>
        </div>
        <button class="btn" onclick="createAdmin()"><i class="fa-solid fa-user-shield"></i> Create Admin</button>
        <pre id="aMsg"></pre>
      </div>

      <div class="glass card">
        <div class="card-title"><i class="fa-solid fa-shield"></i> Owner: Security & Parquet Sources</div>
        <div class="field">
          <label><i class="fa-solid fa-tachometer-alt"></i> Rate Limit / Min</label>
          <input class="input" id="sRpm" type="number" value="60">
        </div>
        <div class="field">
          <label><i class="fa-solid fa-ban"></i> Blocked IPs (comma separated)</label>
          <input class="input" id="sBlocked" placeholder="1.2.3.4, 5.6.7.8">
        </div>
        <div class="field">
          <label><i class="fa-solid fa-link"></i> Direct Parquet URL</label>
          <input class="input" id="pUrl" placeholder="https://huggingface.co/.../users_data.parquet">
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn" onclick="saveSecurity()"><i class="fa-solid fa-floppy-disk"></i> Save Security</button>
          <button class="btn ghost" onclick="addParquetUrl()"><i class="fa-solid fa-plus"></i> Add Parquet</button>
          <button class="btn ghost" onclick="inspectParquet()"><i class="fa-solid fa-table-columns"></i> Inspect Schema</button>
        </div>
        <pre id="sMsg"></pre>
      </div>
    </div>

    <div class="glass card" style="margin-bottom:18px;">
      <div class="card-title"><i class="fa-solid fa-users-gear"></i> Admins & API Keys</div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th><i class="fa-solid fa-user"></i> Admin</th>
              <th><i class="fa-solid fa-id-badge"></i> Role</th>
              <th><i class="fa-solid fa-circle-check"></i> Status</th>
            </tr>
          </thead>
          <tbody id="admTbody"></tbody>
        </table>
      </div>
      <div style="overflow-x:auto;margin-top:14px;">
        <table>
          <thead>
            <tr>
              <th><i class="fa-solid fa-key"></i> Key</th>
              <th><i class="fa-solid fa-tag"></i> Label</th>
              <th><i class="fa-solid fa-user-tie"></i> Owner</th>
              <th><i class="fa-solid fa-chart-simple"></i> Usage</th>
              <th><i class="fa-solid fa-toggle-on"></i> Actions</th>
            </tr>
          </thead>
          <tbody id="keyTbody"></tbody>
        </table>
      </div>
    </div>

    <div class="glass card" id="logsCard" style="display:none;">
      <div class="card-title" style="justify-content:space-between;">
        <span><i class="fa-solid fa-clipboard-list"></i> API Audit & Security Logs</span>
        <button class="t-btn" onclick="clearLogs()"><i class="fa-solid fa-trash"></i> Clear Logs</button>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th><i class="fa-solid fa-route"></i> Route</th>
              <th><i class="fa-solid fa-hashtag"></i> Query</th>
              <th><i class="fa-solid fa-network-wired"></i> IP</th>
              <th><i class="fa-solid fa-microchip"></i> Engine</th>
              <th><i class="fa-solid fa-check"></i> Hits</th>
            </tr>
          </thead>
          <tbody id="logTbody"></tbody>
        </table>
      </div>
    </div>

    <script>
      function buildApiUrl() {
        const k = encodeURIComponent(document.getElementById("qKey").value.trim());
        const n = encodeURIComponent(document.getElementById("qNum").value.split(",")[0].trim());
        const full = `${window.location.origin}/num?key=${k}&number=${n}`;
        document.getElementById("apiEndpointBox").value = full;
        return full;
      }

      async function copyApiUrl() {
        const url = buildApiUrl();
        try {
          await navigator.clipboard.writeText(url);
          document.getElementById("qOut").textContent = "Copied API URL:\\n" + url;
        } catch (e) {
          document.getElementById("qOut").textContent = url;
        }
      }

      async function loadOverview() {
        const r = await fetch("/api/overview");
        if (!r.ok) return;
        const d = await r.json();
        document.documentElement.setAttribute("data-theme", d.security.theme);
        if (typeof syncThemeButtons === "function") syncThemeButtons();

        if (d.keys && d.keys.length && !document.getElementById("qKey").value) {
          document.getElementById("qKey").value = d.keys[0].api_key;
        }
        buildApiUrl();

        if (d.is_owner) {
          document.getElementById("ownerSection").style.display = "grid";
          document.getElementById("sRpm").value = d.security.rate_limit_per_min;
          document.getElementById("sBlocked").value = (d.security.blocked_ips || []).join(", ");
        }

        document.getElementById("admTbody").innerHTML = (d.admins || []).map(a => `
          <tr>
            <td>${a.username}</td>
            <td><span class="pill">${a.role}</span></td>
            <td>${a.active ? "Active" : "Disabled"}</td>
          </tr>
        `).join("");

        document.getElementById("keyTbody").innerHTML = (d.keys || []).map(k => `
          <tr>
            <td><code>${k.api_key}</code></td>
            <td>${k.label}</td>
            <td>${k.owner_admin}</td>
            <td>${k.used_today} / ${k.daily_limit}</td>
            <td style="display:flex;gap:6px;">
              <button class="t-btn" onclick="toggleKey(${k.id})"><i class="fa-solid fa-power-off"></i> ${k.active ? "Disable" : "Enable"}</button>
              <button class="t-btn" onclick="deleteKey(${k.id})"><i class="fa-solid fa-trash"></i></button>
            </td>
          </tr>
        `).join("");

        if (d.logs && d.logs.length) {
          document.getElementById("logsCard").style.display = "block";
          document.getElementById("logTbody").innerHTML = d.logs.map(l => `
            <tr>
              <td>${l.endpoint}</td>
              <td>${l.query_val}</td>
              <td>${l.ip_addr}</td>
              <td>${l.engine}</td>
              <td>${l.hits}</td>
            </tr>
          `).join("");
        } else {
          document.getElementById("logsCard").style.display = "none";
        }
      }

      async function runLookup() {
        const url = buildApiUrl();
        const r = await fetch(url);
        const j = await r.json();
        document.getElementById("qOut").textContent = JSON.stringify(j, null, 2);
        loadOverview();
      }

      async function runBatch() {
        const nums = document.getElementById("qNum").value.split(",").map(s => s.trim()).filter(Boolean);
        const r = await fetch("/api/batch-num", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            key: document.getElementById("qKey").value.trim(),
            numbers: nums,
            limit_per_number: 10
          })
        });
        document.getElementById("qOut").textContent = JSON.stringify(await r.json(), null, 2);
        loadOverview();
      }

      async function createKey() {
        const r = await fetch("/api/keys", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            label: document.getElementById("kLabel").value,
            daily_limit: parseInt(document.getElementById("kLimit").value || "1000", 10),
            days_valid: parseInt(document.getElementById("kDays").value || "30", 10)
          })
        });
        document.getElementById("kMsg").textContent = JSON.stringify(await r.json(), null, 2);
        loadOverview();
      }

      async function toggleKey(id) {
        await fetch(`/api/keys/${id}/toggle`, {method: "POST"});
        loadOverview();
      }

      async function deleteKey(id) {
        await fetch(`/api/keys/${id}`, {method: "DELETE"});
        loadOverview();
      }

      async function clearLogs() {
        await fetch("/api/logs/clear", {method: "POST"});
        loadOverview();
      }

      async function createAdmin() {
        const r = await fetch("/api/admins", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            username: document.getElementById("aUser").value,
            password: document.getElementById("aPass").value,
            can_manage_keys: document.getElementById("pKeys").checked,
            can_view_logs: document.getElementById("pLogs").checked
          })
        });
        document.getElementById("aMsg").textContent = JSON.stringify(await r.json(), null, 2);
        loadOverview();
      }

      async function saveSecurity() {
        const blocked = document.getElementById("sBlocked").value
          .split(",").map(s => s.trim()).filter(Boolean);
        const r = await fetch("/api/security", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            rate_limit_per_min: parseInt(document.getElementById("sRpm").value || "60", 10),
            blocked_ips: blocked
          })
        });
        document.getElementById("sMsg").textContent = JSON.stringify(await r.json(), null, 2);
      }

      async function addParquetUrl() {
        const r = await fetch("/api/parquet-sources", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({url: document.getElementById("pUrl").value})
        });
        document.getElementById("sMsg").textContent = JSON.stringify(await r.json(), null, 2);
      }

      async function inspectParquet() {
        const r = await fetch("/api/parquet/inspect");
        document.getElementById("sMsg").textContent = JSON.stringify(await r.json(), null, 2);
      }

      document.getElementById("qKey").addEventListener("input", buildApiUrl);
      document.getElementById("qNum").addEventListener("input", buildApiUrl);
      loadOverview();
    </script>
    """
    return _render_shell("Dashboard", sec["theme"], body)
