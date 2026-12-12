"""CampusFind — Smart India Hackathon (SIH) & Archathon Lost-and-Found Backend."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).parent
DATA_DIR = ROOT / "data"
OBJECTS = DATA_DIR / "objects"  # stands in for S3 object storage
DB_PATH = DATA_DIR / "app.db"  # stands in for DynamoDB persistence
DATA_DIR.mkdir(parents=True, exist_ok=True)
OBJECTS.mkdir(parents=True, exist_ok=True)

LOCATIONS = [
    "Library",
    "Student Center",
    "Cafeteria",
    "Gym",
    "Science Block",
    "Hostels",
    "Parking",
    "Auditorium",
    "C Block",
    "B Block",
    "Ground Canteen",
    "Aryabhatt Bhavan",
]

SESSION_COOKIE = "campusfind_session"
SESSION_TTL_SECONDS = 7 * 86400
MAX_ABUSE_STRIKES = 4
ABUSE_WINDOW_SECONDS = 3600

STOP_WORDS = {
    "the", "and", "with", "lost", "found", "item", "for", "from", "near",
    "around", "has", "have", "was", "were", "black", "white", "blue", "red"
}

SYNONYM_GROUPS = [
    {"bottle", "flask", "thermos", "sipper", "waterbottle"},
    {"laptop", "notebook", "macbook", "thinkpad", "chromebook"},
    {"earbuds", "airpods", "buds", "earphones", "headphones", "tws"},
    {"charger", "adapter", "cable", "brick", "powerbank", "power"},
    {"wallet", "purse", "cardholder", "pouch"},
    {"calculator", "casio", "scientific"},
    {"watch", "smartwatch", "band", "timepiece"},
    {"pen", "pencil", "marker", "stylus"},
    {"keys", "keychain", "fob", "lanyard"},
    {"id", "card", "idcard", "badge"},
]

SYNONYM_MAP = {}
for idx, grp in enumerate(SYNONYM_GROUPS):
    for tok in grp:
        SYNONYM_MAP[tok] = f"syn_{idx}"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    trust_score INTEGER NOT NULL DEFAULT 100,
    abuse_strikes INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions(
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS items(
    id TEXT PRIMARY KEY,
    owner_user_id TEXT,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    location TEXT NOT NULL,
    occurred INTEGER NOT NULL,
    created INTEGER NOT NULL,
    photo TEXT,
    email TEXT NOT NULL,
    claim_hint TEXT NOT NULL DEFAULT '',
    token TEXT NOT NULL,
    status TEXT DEFAULT 'open'
);
CREATE INDEX IF NOT EXISTS by_filter ON items(status, type, location, occurred);
CREATE INDEX IF NOT EXISTS by_owner ON items(owner_user_id);

CREATE TABLE IF NOT EXISTS tags(
    tag TEXT NOT NULL,
    item_id TEXT NOT NULL,
    PRIMARY KEY(tag, item_id)
);

CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT NOT NULL,
    done INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS notices(
    item_id TEXT NOT NULL,
    other_id TEXT NOT NULL,
    score INTEGER NOT NULL,
    reason TEXT NOT NULL,
    created INTEGER NOT NULL,
    PRIMARY KEY(item_id, other_id)
);

CREATE TABLE IF NOT EXISTS claims(
    id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL,
    claimer_user_id TEXT NOT NULL,
    guess TEXT NOT NULL,
    status TEXT NOT NULL,
    handover_code TEXT,
    created INTEGER NOT NULL,
    FOREIGN KEY(item_id) REFERENCES items(id),
    FOREIGN KEY(claimer_user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS by_claim_item ON claims(item_id, claimer_user_id);

CREATE TABLE IF NOT EXISTS audit_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    created INTEGER NOT NULL
);
"""


def ensure_schema_compat(con):
    user_cols = {r[1] for r in con.execute("PRAGMA table_info(users)").fetchall()}
    if user_cols:
        if "trust_score" not in user_cols:
            con.execute("ALTER TABLE users ADD COLUMN trust_score INTEGER NOT NULL DEFAULT 100")
        if "abuse_strikes" not in user_cols:
            con.execute("ALTER TABLE users ADD COLUMN abuse_strikes INTEGER NOT NULL DEFAULT 0")

    item_cols = {r[1] for r in con.execute("PRAGMA table_info(items)").fetchall()}
    if item_cols:
        if "owner_user_id" not in item_cols:
            con.execute("ALTER TABLE items ADD COLUMN owner_user_id TEXT")
        if "claim_hint" not in item_cols:
            con.execute("ALTER TABLE items ADD COLUMN claim_hint TEXT NOT NULL DEFAULT ''")


@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA foreign_keys = ON")
        with con:
            yield con
    finally:
        con.close()


def log_audit(con, user_id: str | None, action: str, detail: str) -> None:
    con.execute(
        "INSERT INTO audit_logs(user_id, action, detail, created) VALUES(?,?,?,?)",
        (user_id, action, detail[:300], int(time.time())),
    )


def hash_password(password: str, salt_hex: str | None = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, expected_hex = stored_hash.split("$", 1)
        candidate = hash_password(password, salt_hex).split("$", 1)[1]
        return hmac.compare_digest(candidate, expected_hex)
    except Exception:
        return False


def create_session(con, user_id: str) -> tuple[str, int]:
    now = int(time.time())
    expires = now + SESSION_TTL_SECONDS
    token = secrets.token_urlsafe(32)
    con.execute(
        "INSERT INTO sessions(token, user_id, created, expires) VALUES(?,?,?,?)",
        (token, user_id, now, expires),
    )
    return token, expires


def get_current_user(con, headers) -> dict | None:
    raw_cookie = headers.get("Cookie")
    if not raw_cookie:
        return None
    cookie = SimpleCookie()
    try:
        cookie.load(raw_cookie)
    except Exception:
        return None
    morsel = cookie.get(SESSION_COOKIE)
    if not morsel or not morsel.value:
        return None
    now = int(time.time())
    con.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
    row = con.execute(
        """
        SELECT u.id, u.name, u.email, u.trust_score, u.abuse_strikes, u.created
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ? AND s.expires > ?
        """,
        (morsel.value, now),
    ).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "name": row["name"],
        "email": row["email"],
        "trust_score": row["trust_score"],
        "abuse_strikes": row["abuse_strikes"],
        "created": row["created"],
    }


def register_user(body: dict) -> dict:
    name = str(body.get("name", "")).strip()
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))
    if not name or len(name) > 80:
        raise ValueError("Enter your name (1 to 80 characters)")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 120:
        raise ValueError("Enter a valid email address")
    if len(password) < 6 or len(password) > 128:
        raise ValueError("Password must be at least 6 characters")

    user_id = uuid.uuid4().hex
    now = int(time.time())
    pw_hash = hash_password(password)
    with db() as con:
        existing = con.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            raise ValueError("An account with this email already exists. Please sign in.")
        con.execute(
            "INSERT INTO users(id, name, email, password_hash, trust_score, abuse_strikes, created) VALUES(?,?,?,?,100,0,?)",
            (user_id, name, email, pw_hash, now),
        )
        # Claim any legacy unowned items that used this exact email
        con.execute(
            "UPDATE items SET owner_user_id = ? WHERE owner_user_id IS NULL AND lower(email) = ?",
            (user_id, email),
        )
        log_audit(con, user_id, "auth.register", f"Registered {email}")
        session_token, expires = create_session(con, user_id)
    return {
        "user": {
            "id": user_id,
            "name": name,
            "email": email,
            "trust_score": 100,
            "abuse_strikes": 0,
            "created": now,
        },
        "session_token": session_token,
        "expires": expires,
    }


def login_user(body: dict) -> dict:
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))
    if not email or not password:
        raise ValueError("Enter both email and password")
    with db() as con:
        row = con.execute(
            "SELECT id, name, email, password_hash, trust_score, abuse_strikes, created FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            raise ValueError("Invalid email or password")
        # Ensure legacy unowned items with same email are linked on login too
        con.execute(
            "UPDATE items SET owner_user_id = ? WHERE owner_user_id IS NULL AND lower(email) = ?",
            (row["id"], row["email"].lower()),
        )
        log_audit(con, row["id"], "auth.login", f"Signed in {email}")
        session_token, expires = create_session(con, row["id"])
    return {
        "user": {
            "id": row["id"],
            "name": row["name"],
            "email": row["email"],
            "trust_score": row["trust_score"],
            "abuse_strikes": row["abuse_strikes"],
            "created": row["created"],
        },
        "session_token": session_token,
        "expires": expires,
    }


def logout_user(con, headers) -> None:
    raw_cookie = headers.get("Cookie")
    if not raw_cookie:
        return
    cookie = SimpleCookie()
    try:
        cookie.load(raw_cookie)
    except Exception:
        return
    morsel = cookie.get(SESSION_COOKIE)
    if morsel and morsel.value:
        row = con.execute("SELECT user_id FROM sessions WHERE token = ?", (morsel.value,)).fetchone()
        uid = row["user_id"] if row else None
        con.execute("DELETE FROM sessions WHERE token = ?", (morsel.value,))
        log_audit(con, uid, "auth.logout", "Signed out")


def tags_of(con, item_id: str) -> set[str]:
    return {r[0] for r in con.execute("SELECT tag FROM tags WHERE item_id=?", (item_id,))}


def mask_email(email: str) -> str:
    if "@" not in email:
        return "relay@campus.local"
    local, domain = email.split("@", 1)
    prefix = local[:2] if len(local) >= 2 else local[:1]
    return f"{prefix}***@{domain}"


def public(con, row) -> dict:
    keys = ("id", "type", "title", "description", "location", "occurred", "photo", "status")
    owner_trust = 100
    if row["owner_user_id"]:
        u = con.execute("SELECT trust_score FROM users WHERE id=?", (row["owner_user_id"],)).fetchone()
        if u:
            owner_trust = u["trust_score"]
    return {
        **{k: row[k] for k in keys},
        "has_claim_hint": bool((row["claim_hint"] or "").strip()),
        "relay_contact": mask_email(row["email"] or ""),
        "owner_trust_score": owner_trust,
        "tags": sorted(tags_of(con, row["id"])),
    }


TYPO_FIXES = {
    "bottel": "bottle",
    "botle": "bottle",
    "watr": "water",
    "walet": "wallet",
    "earbud": "earbuds",
    "earphne": "earphones",
    "calulator": "calculator",
    "calculatr": "calculator",
    "leptop": "laptop",
}

def normalize_token(tok: str) -> str:
    t = re.sub(r"[^a-z0-9]", "", tok.lower())
    if t in TYPO_FIXES:
        t = TYPO_FIXES[t]
    if len(t) > 4 and t.endswith("es"):
        t = t[:-2]
    elif len(t) > 3 and t.endswith("s"):
        t = t[:-1]
    if t in TYPO_FIXES:
        t = TYPO_FIXES[t]
    return t


def words(text: str) -> set[str]:
    out = set()
    for raw in re.findall(r"[a-z0-9]{2,}", text.lower()):
        norm = normalize_token(raw)
        if len(norm) >= 2 and norm not in STOP_WORDS:
            out.add(norm)
    return out


def concept_set(raw_tokens: set[str]) -> set[str]:
    concepts = set()
    for tok in raw_tokens:
        norm = normalize_token(tok)
        concepts.add(norm)
        if norm in SYNONYM_MAP:
            concepts.add(SYNONYM_MAP[norm])
        if tok in SYNONYM_MAP:
            concepts.add(SYNONYM_MAP[tok])
    return concepts


def score(con, lost, found) -> tuple[int, str]:
    gap_sec = abs(found["occurred"] - lost["occurred"])
    if gap_sec > 30 * 86400:
        return 0, ""

    lost_tags = tags_of(con, lost["id"])
    found_tags = tags_of(con, found["id"])

    lost_title_w = words(lost["title"])
    found_title_w = words(found["title"])
    lost_desc_w = words(lost["description"] or "")
    found_desc_w = words(found["description"] or "")

    lost_c_tags = concept_set(lost_tags)
    found_c_tags = concept_set(found_tags)
    lost_c_title = concept_set(lost_title_w)
    found_c_title = concept_set(found_title_w)
    lost_c_all = concept_set(lost_tags | lost_title_w | lost_desc_w)
    found_c_all = concept_set(found_tags | found_title_w | found_desc_w)

    shared_tags = lost_c_tags & found_c_tags
    shared_title = lost_c_title & found_c_title
    shared_all = lost_c_all & found_c_all

    # Require at least one direct or synonym match across tags, title, or combined text
    if not shared_all:
        return 0, ""

    # Tag similarity (up to 35 pts across concepts)
    tag_denom = max(len(lost_c_tags | found_c_tags), 1)
    tag_pts = 35.0 * (len(shared_tags) / tag_denom) if (lost_c_tags and found_c_tags) else 0.0

    # Title similarity (up to 30 pts across concepts)
    title_denom = max(len(lost_c_title | found_c_title), 1)
    title_pts = 30.0 * (len(shared_title) / title_denom) if (lost_c_title and found_c_title) else 0.0

    # Combined semantic overlap across title, tags, and description (up to 25 pts)
    all_pts = min(25.0, 15.0 * len(shared_all))

    # Location proximity (20 pts exact match, 10 pts same campus zone group)
    same_loc = lost["location"] == found["location"]
    indoor_zones = {"Library", "C Block", "B Block", "Science Block", "Auditorium", "Aryabhatt Bhavan"}
    social_zones = {"Cafeteria", "Ground Canteen", "Student Center", "Gym"}
    same_zone = (
        (lost["location"] in indoor_zones and found["location"] in indoor_zones)
        or (lost["location"] in social_zones and found["location"] in social_zones)
    )
    loc_pts = 20.0 if same_loc else (10.0 if same_zone else 0.0)

    # Time closeness (up to 10 pts; full points within 24h, decays smoothly over 30 days)
    if gap_sec <= 86400:
        time_pts = 10.0
    else:
        time_pts = max(0.0, 10.0 * (1.0 - (gap_sec - 86400) / (29 * 86400)))

    total = round(min(100.0, tag_pts + title_pts + all_pts + loc_pts + time_pts))
    if total < 45:
        return 0, ""

    reasons = []
    if shared_tags:
        reasons.append("tags: " + ", ".join(sorted(shared_tags)))
    if shared_title:
        reasons.append("title: " + ", ".join(sorted(shared_title)))
    if same_loc:
        reasons.append("exact location")
    elif same_zone:
        reasons.append("nearby campus zone")
    if gap_sec <= 86400:
        reasons.append("within 24h")
    if not reasons:
        reasons.append("signals: " + ", ".join(sorted(shared_all)))

    return total, "; ".join(reasons)


def recompute_all_matches(con) -> None:
    open_lost = con.execute("SELECT * FROM items WHERE type='lost' AND status='open'").fetchall()
    open_found = con.execute("SELECT * FROM items WHERE type='found' AND status='open'").fetchall()
    con.execute("DELETE FROM notices")
    now = int(time.time())
    for l_item in open_lost:
        for f_item in open_found:
            pts, why = score(con, l_item, f_item)
            if pts >= 45:
                for mine, theirs in ((l_item, f_item), (f_item, l_item)):
                    con.execute(
                        "INSERT OR IGNORE INTO notices VALUES(?,?,?,?,?)",
                        (mine["id"], theirs["id"], pts, why, now),
                    )


def match(con, item_id: str) -> None:
    item = con.execute("SELECT * FROM items WHERE id=? AND status='open'", (item_id,)).fetchone()
    if not item:
        return
    other_type = "found" if item["type"] == "lost" else "lost"
    for other in con.execute("SELECT * FROM items WHERE type=? AND status='open'", (other_type,)).fetchall():
        lost, found = (item, other) if item["type"] == "lost" else (other, item)
        points, why = score(con, lost, found)
        if points >= 45:
            for mine, theirs in ((item, other), (other, item)):
                added = con.execute(
                    "INSERT OR IGNORE INTO notices VALUES(?,?,?,?,?)",
                    (mine["id"], theirs["id"], points, why, int(time.time())),
                ).rowcount
                if added:
                    print(f"[relay-alert] to {mask_email(mine['email'])}: possible match for '{mine['title']}' ({points}/100)")


def worker() -> None:
    while True:
        try:
            with db() as con:
                for ev in con.execute("SELECT * FROM events WHERE done=0 ORDER BY id").fetchall():
                    match(con, ev["item_id"])
                    con.execute("UPDATE events SET done=1 WHERE id=?", (ev["id"],))
        except Exception as e:
            print("matcher error:", e)
        time.sleep(1)


def field(body: dict, name: str, limit: int, required: bool = True) -> str:
    value = str(body.get(name, "")).strip()
    if (required and not value) or len(value) > limit:
        raise ValueError(f"{name}: enter 1 to {limit} characters")
    return value


def save_photo(data_url) -> str | None:
    if not data_url:
        return None
    raw = base64.b64decode(str(data_url).split(",", 1)[-1], validate=True)
    if len(raw) > 3_000_000:
        raise ValueError("Photo must be under 3 MB")
    if raw[:3] == b"\xff\xd8\xff":
        ext = "jpg"
    elif raw[:8] == b"\x89PNG\r\n\x1a\n":
        ext = "png"
    else:
        raise ValueError("Photo must be a JPG or PNG")
    name = f"{uuid.uuid4().hex}.{ext}"
    (OBJECTS / name).write_bytes(raw)
    return name


def create(body: dict, user: dict) -> dict:
    now = int(time.time())
    kind, location = body.get("type"), body.get("location")
    if kind not in ("lost", "found") or location not in LOCATIONS:
        raise ValueError("Choose lost or found, and a listed location")
    title, desc = field(body, "title", 80), field(body, "description", 500, False)
    claim_hint = field(body, "claim_hint", 120, False)
    raw_email = str(body.get("email", "")).strip().lower()
    email = raw_email if raw_email else user["email"]
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ValueError("Enter a valid email")
    tags = {t.strip().lower() for t in field(body, "tags", 200).split(",") if t.strip()}
    if not tags or len(tags) > 8:
        raise ValueError("Add 1 to 8 tags, separated by commas")
    occurred = int(body.get("occurred", 0))
    if not 0 < occurred <= now + 300:
        raise ValueError("Date and time can't be in the future")

    with db() as con:
        recent_count = con.execute(
            "SELECT COUNT(*) FROM items WHERE owner_user_id=? AND created >= ?",
            (user["id"], now - 600),
        ).fetchone()[0]
        if recent_count >= 15:
            raise ValueError("Anti-spam rate limit: too many reports submitted in 10 minutes")

        dup = con.execute(
            "SELECT id FROM items WHERE owner_user_id=? AND type=? AND location=? AND lower(title)=? AND status='open' AND created >= ?",
            (user["id"], kind, location, title.lower(), now - 3600),
        ).fetchone()
        if dup:
            raise ValueError("Duplicate report detected: you already have an open report with this title and location")

        item_id, token = uuid.uuid4().hex, secrets.token_urlsafe(24)
        photo = save_photo(body.get("photo"))
        con.execute(
            """
            INSERT INTO items(id, owner_user_id, type, title, description, location, occurred, created, photo, email, claim_hint, token)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (item_id, user["id"], kind, title, desc, location, occurred, now, photo, email, claim_hint, token),
        )
        con.executemany("INSERT INTO tags VALUES(?,?)", [(t, item_id) for t in tags])
        con.execute("INSERT INTO events(item_id) VALUES(?)", (item_id,))
        con.execute("UPDATE users SET trust_score = MIN(100, trust_score + 2) WHERE id=?", (user["id"],))
        log_audit(con, user["id"], "item.create", f"Created {kind} item '{title}' at {location}")
    return {"id": item_id, "token": token}


def search(q: dict) -> list[dict]:
    sql, args = "SELECT * FROM items WHERE status='open'", []
    for key in ("type", "location"):
        if q.get(key):
            sql += f" AND {key}=?"
            args.append(q[key])
    for key, op in (("from", ">="), ("to", "<=")):
        if q.get(key):
            sql += f" AND occurred{op}?"
            args.append(int(q[key]))

    with db() as con:
        rows = con.execute(sql + " ORDER BY occurred DESC LIMIT 500", args).fetchall()
        results = [public(con, row) for row in rows]

    tag_terms = [part.strip().lower() for part in q.get("tag", "").split(",") if part.strip()]
    keyword_terms = [part.lower() for part in q.get("q", "").split() if part]

    filtered = []
    for item in results:
        tags = [str(tag).lower() for tag in item.get("tags", [])]
        if any(not any(term in tag for tag in tags) for term in tag_terms):
            continue
        searchable = " ".join([item.get("title", ""), item.get("description", ""), *tags]).lower()
        if any(term not in searchable for term in keyword_terms):
            continue
        filtered.append(item)
    return filtered[:100]


def mine(tokens: list[str], user: dict | None) -> list[dict]:
    out = []
    seen_ids = set()
    with db() as con:
        candidate_rows = []
        if user:
            for r in con.execute(
                "SELECT * FROM items WHERE owner_user_id=? OR lower(email)=? ORDER BY created DESC",
                (user["id"], user["email"].lower()),
            ).fetchall():
                if r["id"] not in seen_ids:
                    seen_ids.add(r["id"])
                    candidate_rows.append(r)

        for token in tokens[:50]:
            r = con.execute("SELECT * FROM items WHERE token=?", (token,)).fetchone()
            if r and r["id"] not in seen_ids:
                seen_ids.add(r["id"])
                candidate_rows.append(r)

        for row in candidate_rows:
            found = []
            for n in con.execute("SELECT * FROM notices WHERE item_id=? ORDER BY score DESC", (row["id"],)).fetchall():
                other = con.execute("SELECT * FROM items WHERE id=? AND status='open'", (n["other_id"],)).fetchone()
                if other and row["status"] == "open":
                    found.append({"score": n["score"], "reason": n["reason"], "item": public(con, other)})
            out.append({"item": public(con, row), "token": row["token"], "matches": found})
    return out


def verify_claim(body: dict, user: dict) -> dict:
    item_id = str(body.get("item_id", "")).strip()
    guess = str(body.get("guess", "")).strip().lower()
    if not item_id or not guess:
        raise ValueError("Enter a verification detail to check claim")

    now = int(time.time())
    with db() as con:
        u = con.execute("SELECT abuse_strikes, trust_score FROM users WHERE id=?", (user["id"],)).fetchone()
        if u and u["abuse_strikes"] >= MAX_ABUSE_STRIKES:
            raise ValueError("Claim verification temporarily locked due to repeated failed attempts. Contact campus desk.")

        row = con.execute("SELECT id, title, claim_hint, status, owner_user_id FROM items WHERE id=?", (item_id,)).fetchone()
        if not row:
            raise ValueError("Item not found")
        if row["status"] != "open":
            raise ValueError("Item is already resolved/closed")

        failed_attempts = con.execute(
            "SELECT COUNT(*) FROM claims WHERE item_id=? AND claimer_user_id=? AND status='rejected' AND created >= ?",
            (item_id, user["id"], now - ABUSE_WINDOW_SECONDS),
        ).fetchone()[0]
        if failed_attempts >= 3:
            raise ValueError("Too many failed claim attempts on this item. Try again later or ask campus security.")

        hint = (row["claim_hint"] or "").strip().lower()
        claim_id = uuid.uuid4().hex
        if not hint:
            handover_code = f"CF-{secrets.token_hex(3).upper()}"
            con.execute(
                "INSERT INTO claims(id, item_id, claimer_user_id, guess, status, handover_code, created) VALUES(?,?,?,?,?,?,?)",
                (claim_id, item_id, user["id"], guess, "verified", handover_code, now),
            )
            log_audit(con, user["id"], "claim.verified_no_hint", f"Claim code {handover_code} issued for item {item_id}")
            return {
                "verified": True,
                "handover_code": handover_code,
                "message": f"Verified! Present handover code {handover_code} at campus collection point.",
            }

        matched = (guess in hint) or (hint in guess and len(guess) >= 3)
        if matched:
            handover_code = f"CF-{secrets.token_hex(3).upper()}"
            con.execute(
                "INSERT INTO claims(id, item_id, claimer_user_id, guess, status, handover_code, created) VALUES(?,?,?,?,?,?,?)",
                (claim_id, item_id, user["id"], guess, "verified", handover_code, now),
            )
            con.execute("UPDATE users SET trust_score = MIN(100, trust_score + 3) WHERE id=?", (user["id"],))
            log_audit(con, user["id"], "claim.verified", f"Claim verified for item {item_id} with code {handover_code}")
            return {
                "verified": True,
                "handover_code": handover_code,
                "message": f"Hidden detail matched! Handover code: {handover_code}.",
            }
        else:
            con.execute(
                "INSERT INTO claims(id, item_id, claimer_user_id, guess, status, handover_code, created) VALUES(?,?,?,?,?,?,?)",
                (claim_id, item_id, user["id"], guess, "rejected", None, now),
            )
            con.execute(
                "UPDATE users SET abuse_strikes = abuse_strikes + 1, trust_score = MAX(10, trust_score - 15) WHERE id=?",
                (user["id"],),
            )
            log_audit(con, user["id"], "claim.rejected", f"Failed claim guess on item {item_id}")
            return {
                "verified": False,
                "message": "Verification detail did not match. False/repeated guesses lower trust score.",
            }


def campus_analytics() -> dict:
    with db() as con:
        users_count = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        items_count = con.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        open_lost = con.execute("SELECT COUNT(*) FROM items WHERE status='open' AND type='lost'").fetchone()[0]
        open_found = con.execute("SELECT COUNT(*) FROM items WHERE status='open' AND type='found'").fetchone()[0]
        resolved_count = con.execute("SELECT COUNT(*) FROM items WHERE status='resolved'").fetchone()[0]
        matches_count = con.execute("SELECT COUNT(*) FROM notices").fetchone()[0]
        verified_claims = con.execute("SELECT COUNT(*) FROM claims WHERE status='verified'").fetchone()[0]
        rejected_claims = con.execute("SELECT COUNT(*) FROM claims WHERE status='rejected'").fetchone()[0]

        by_loc = [
            {"location": r["location"], "count": r["cnt"]}
            for r in con.execute(
                "SELECT location, COUNT(*) AS cnt FROM items GROUP BY location ORDER BY cnt DESC, location ASC"
            ).fetchall()
        ]
        recent_logs = [
            {"action": r["action"], "detail": r["detail"], "created": r["created"]}
            for r in con.execute(
                "SELECT action, detail, created FROM audit_logs ORDER BY id DESC LIMIT 12"
            ).fetchall()
        ]

    recovery_rate = round((resolved_count / items_count) * 100, 1) if items_count else 0.0
    estimated_savings_inr = resolved_count * 350
    return {
        "users": users_count,
        "total_items": items_count,
        "open_lost": open_lost,
        "open_found": open_found,
        "resolved_items": resolved_count,
        "recovery_rate_pct": recovery_rate,
        "estimated_savings_inr": estimated_savings_inr,
        "matches": matches_count,
        "verified_claims": verified_claims,
        "rejected_claims": rejected_claims,
        "by_location": by_loc,
        "recent_audit_logs": recent_logs,
    }


def storage_stats() -> dict:
    db_bytes = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    photo_files = [f for f in OBJECTS.glob("*") if f.is_file()]
    photo_bytes = sum(f.stat().st_size for f in photo_files)
    with db() as con:
        users_count = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        items_count = con.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        open_count = con.execute("SELECT COUNT(*) FROM items WHERE status='open'").fetchone()[0]
        resolved_count = con.execute("SELECT COUNT(*) FROM items WHERE status='resolved'").fetchone()[0]
        notices_count = con.execute("SELECT COUNT(*) FROM notices").fetchone()[0]
        claims_count = con.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
        logs_count = con.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
    return {
        "db_path": str(DB_PATH),
        "objects_path": str(OBJECTS),
        "db_bytes": db_bytes,
        "photo_count": len(photo_files),
        "photo_bytes": photo_bytes,
        "users": users_count,
        "items": items_count,
        "open_items": open_count,
        "resolved_items": resolved_count,
        "matches": notices_count,
        "claims": claims_count,
        "audit_logs": logs_count,
    }


class Handler(BaseHTTPRequestHandler):
    def send(self, status: int, body, kind: str = "application/json", extra_headers: list[tuple[str, str]] | None = None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        try:
            if url.path == "/":
                html_path = ROOT / "index.html"
                if not html_path.is_file():
                    return self.send(500, {"error": "index.html missing next to server.py"})
                return self.send(200, html_path.read_bytes(), "text/html; charset=utf-8")
            if url.path == "/api/locations":
                return self.send(200, LOCATIONS)
            if url.path == "/api/auth/me":
                with db() as con:
                    user = get_current_user(con, self.headers)
                return self.send(200, {"authenticated": bool(user), "user": user})
            if url.path == "/api/storage":
                return self.send(200, storage_stats())
            if url.path == "/api/analytics":
                return self.send(200, campus_analytics())
            if url.path == "/api/items":
                return self.send(200, search({k: v[0] for k, v in parse_qs(url.query).items()}))
            m = re.fullmatch(r"/photos/([0-9a-f]{32}\.(jpg|png))", url.path)
            if m and (OBJECTS / m[1]).is_file():
                return self.send(200, (OBJECTS / m[1]).read_bytes(), "image/png" if m[2] == "png" else "image/jpeg")
            self.send(404, {"error": "Not found"})
        except (ValueError, OverflowError):
            self.send(400, {"error": "Invalid filter"})

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", 0))
            if self.headers.get("Content-Type") != "application/json" or not 0 < size <= 4_500_000:
                return self.send(400, {"error": "Send JSON under 4.5 MB"})
            body = json.loads(self.rfile.read(size).decode("utf-8"))

            if self.path == "/api/auth/register":
                result = register_user(body)
                cookie_hdr = (
                    "Set-Cookie",
                    f"{SESSION_COOKIE}={result['session_token']}; HttpOnly; Path=/; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}",
                )
                return self.send(201, {"user": result["user"]}, extra_headers=[cookie_hdr])

            if self.path == "/api/auth/login":
                result = login_user(body)
                cookie_hdr = (
                    "Set-Cookie",
                    f"{SESSION_COOKIE}={result['session_token']}; HttpOnly; Path=/; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}",
                )
                return self.send(200, {"user": result["user"]}, extra_headers=[cookie_hdr])

            if self.path == "/api/auth/logout":
                with db() as con:
                    logout_user(con, self.headers)
                cookie_hdr = ("Set-Cookie", f"{SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0")
                return self.send(200, {"ok": True}, extra_headers=[cookie_hdr])

            with db() as con:
                user = get_current_user(con, self.headers)

            if self.path == "/api/items":
                if not user:
                    return self.send(401, {"error": "Sign up or sign in first before reporting a lost or found item."})
                return self.send(201, create(body, user))

            if self.path == "/api/mine":
                return self.send(200, mine(list(map(str, body.get("tokens", []))), user))

            if self.path == "/api/claim/verify":
                if not user:
                    return self.send(401, {"error": "Sign up or sign in first to verify a claim."})
                return self.send(200, verify_claim(body, user))

            if self.path == "/api/resolve":
                if not user:
                    return self.send(401, {"error": "Sign up or sign in first to resolve an item."})
                token = str(body.get("token", "")).strip()
                item_id = str(body.get("item_id", "")).strip()
                with db() as con:
                    if token:
                        n = con.execute(
                            "UPDATE items SET status='resolved' WHERE token=? AND (owner_user_id=? OR lower(email)=?)",
                            (token, user["id"], user["email"].lower()),
                        ).rowcount
                    elif item_id:
                        n = con.execute(
                            "UPDATE items SET status='resolved' WHERE id=? AND (owner_user_id=? OR lower(email)=?)",
                            (item_id, user["id"], user["email"].lower()),
                        ).rowcount
                    else:
                        n = 0
                    if n:
                        log_audit(con, user["id"], "item.resolve", f"Marked item resolved (id={item_id or token[:8]})")
                return self.send(200 if n else 404, {"resolved": bool(n)})

            self.send(404, {"error": "Not found"})
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, json.JSONDecodeError) as e:
            self.send(400, {"error": str(e)})

    def log_message(self, format, *args):
        print("[http]", format % args)


if __name__ == "__main__":
    with db() as con:
        ensure_schema_compat(con)
        con.executescript(SCHEMA)
        con.execute("CREATE INDEX IF NOT EXISTS by_owner ON items(owner_user_id)")
        recompute_all_matches(con)
    threading.Thread(target=worker, daemon=True).start()
    host, port = "127.0.0.1", int(os.environ.get("PORT", "8000"))
    print(f"CampusFind (SIH Edition) running at http://{host}:{port}")
    print(f"Persistent storage -> DB: {DB_PATH} | Photos: {OBJECTS}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
