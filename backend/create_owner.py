
import os
import sqlite3
import secrets
import hashlib

db_path = os.getenv("DATABASE_PATH", "data.db")
username = os.getenv("OWNER_USERNAME", "owner")
password = os.getenv("OWNER_PASSWORD")

if not password:
    raise SystemExit("Set OWNER_PASSWORD before running this script.")

salt = secrets.token_hex(16)
pw_hash = hashlib.scrypt(
    password.encode(),
    salt=bytes.fromhex(salt),
    n=2**14,
    r=8,
    p=1
).hex()

con = sqlite3.connect(db_path)
con.execute("""
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE,
    salt TEXT,
    password_hash TEXT,
    created_at TEXT
)
""")

con.execute(
    "INSERT OR REPLACE INTO users(username,salt,password_hash,created_at) VALUES(?,?,?,datetime('now'))",
    (username, salt, pw_hash)
)

con.commit()
print("Owner account prepared:", username)
