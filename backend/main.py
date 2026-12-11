
import os, sqlite3, secrets, hashlib, hmac
from datetime import datetime, timedelta
from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

DB = os.getenv("DATABASE_PATH", "data.db")
app = FastAPI(title="DHI QAR SOCIAL API")

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, salt TEXT, password_hash TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, expires_at TEXT);
        CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, user_id INTEGER, body TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS verification_requests(id INTEGER PRIMARY KEY, user_id INTEGER, plan TEXT, status TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS offers(id INTEGER PRIMARY KEY, title TEXT, description TEXT, active INTEGER DEFAULT 1);
        """)

init()

class Register(BaseModel):
    username: str
    password: str

class Login(BaseModel):
    username: str
    password: str

class PostIn(BaseModel):
    body: str

class VerifyIn(BaseModel):
    plan: str

def hash_password(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()

def current_user(authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "يلزم تسجيل الدخول")
    token = authorization[7:]
    with db() as c:
        row = c.execute(
            "SELECT users.* FROM sessions JOIN users ON users.id=sessions.user_id WHERE token=? AND expires_at>?",
            (token, datetime.utcnow().isoformat())
        ).fetchone()
    if not row:
        raise HTTPException(401, "الجلسة غير صالحة")
    return row

@app.post("/api/register")
def register(data: Register):
    if len(data.username.strip()) < 3 or len(data.password) < 8:
        raise HTTPException(400, "اسم المستخدم 3 أحرف على الأقل وكلمة المرور 8 أحرف على الأقل")
    salt = secrets.token_hex(16)
    with db() as c:
        try:
            cur = c.execute(
                "INSERT INTO users(username,salt,password_hash,created_at) VALUES(?,?,?,?)",
                (data.username.strip(), salt, hash_password(data.password, salt), datetime.utcnow().isoformat())
            )
            return {"ok": True, "user_id": cur.lastrowid}
        except sqlite3.IntegrityError:
            raise HTTPException(409, "اسم المستخدم مستخدم مسبقاً")

@app.post("/api/login")
def login(data: Login):
    with db() as c:
        user = c.execute("SELECT * FROM users WHERE username=?", (data.username.strip(),)).fetchone()
        if not user or not hmac.compare_digest(hash_password(data.password, user["salt"]), user["password_hash"]):
            raise HTTPException(401, "بيانات الدخول غير صحيحة")
        token = secrets.token_urlsafe(32)
        c.execute(
            "INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)",
            (token, user["id"], (datetime.utcnow()+timedelta(days=7)).isoformat())
        )
    return {"token": token, "username": user["username"]}

@app.get("/api/me")
def me(authorization: str = Header(default="")):
    u = current_user(authorization)
    return {"id": u["id"], "username": u["username"]}

@app.get("/api/posts")
def posts():
    with db() as c:
        rows = c.execute(
            "SELECT posts.id, users.username, posts.body, posts.created_at FROM posts JOIN users ON users.id=posts.user_id ORDER BY posts.id DESC"
        ).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/posts")
def create_post(data: PostIn, authorization: str = Header(default="")):
    u = current_user(authorization)
    if not data.body.strip():
        raise HTTPException(400, "المنشور فارغ")
    with db() as c:
        cur = c.execute(
            "INSERT INTO posts(user_id,body,created_at) VALUES(?,?,?)",
            (u["id"], data.body.strip(), datetime.utcnow().isoformat())
        )
    return {"ok": True, "id": cur.lastrowid}

@app.post("/api/verification")
def verification(data: VerifyIn, authorization: str = Header(default="")):
    u = current_user(authorization)
    if data.plan not in ("monthly", "yearly", "lifetime"):
        raise HTTPException(400, "الباقة غير معروفة")
    with db() as c:
        cur = c.execute(
            "INSERT INTO verification_requests(user_id,plan,status,created_at) VALUES(?,?,?,?)",
            (u["id"], data.plan, "pending", datetime.utcnow().isoformat())
        )
    return {"ok": True, "request_id": cur.lastrowid, "status": "pending"}

@app.get("/api/admin/summary")
def admin_summary(authorization: str = Header(default="")):
    u = current_user(authorization)
    if u["username"] != os.getenv("OWNER_USERNAME", "owner"):
        raise HTTPException(403, "للمالك فقط")
    with db() as c:
        return {
            "users": c.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "posts": c.execute("SELECT COUNT(*) FROM posts").fetchone()[0],
            "verification_requests": c.execute("SELECT COUNT(*) FROM verification_requests").fetchone()[0]
        }

app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/")
def home():
    return FileResponse("static/index.html")
