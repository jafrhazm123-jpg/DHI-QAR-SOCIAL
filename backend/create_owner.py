import os
import secrets
import hashlib
import psycopg
from datetime import datetime, timezone

DATABASE_URL = os.getenv("DATABASE_URL")
username = os.getenv("OWNER_USERNAME", "owner")
password = os.getenv("OWNER_PASSWORD")

if not DATABASE_URL or not password:
    raise SystemExit("DATABASE_URL and OWNER_PASSWORD are required.")

salt = secrets.token_hex(16)

pw_hash = hashlib.scrypt(
    password.encode(),
    salt=bytes.fromhex(salt),
    n=2**14,
    r=8,
    p=1
).hex()

with psycopg.connect(DATABASE_URL) as con:
    con.execute("""
        INSERT INTO users(username, salt, password_hash, created_at)
        VALUES(%s, %s, %s, %s)
        ON CONFLICT(username) DO UPDATE SET
            salt = EXCLUDED.salt,
            password_hash = EXCLUDED.password_hash
    """, (
        username,
        salt,
        pw_hash,
        datetime.now(timezone.utc)
    ))

print("Owner account prepared:", username)