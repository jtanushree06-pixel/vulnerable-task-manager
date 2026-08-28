"""
VulnDemo - Intentionally Vulnerable Flask Application
=======================================================
FOR SECURITY EDUCATION / TRAINING PURPOSES ONLY.
Do NOT deploy this application to any public or production environment.

This app deliberately implements 6 OWASP Top 10 (2021) vulnerabilities.
Each vulnerability is labeled with:
  - # VULNERABLE: <OWASP category>  -> the active, insecure code
  - # FIX (commented out):          -> the secure replacement, commented out

To "fix" the app, comment out the VULNERABLE block and uncomment the FIX block.
"""

import sqlite3
import subprocess
import requests
from flask import Flask, request, jsonify, session, g

app = Flask(__name__)

# ---------------------------------------------------------------------------
# FLAW #2 (part A) — A02:2021 Cryptographic Failures
# Hardcoded, weak, publicly-committed secret key used to sign session cookies.
# Anyone with read access to this repo can forge valid session cookies.
# ---------------------------------------------------------------------------
# VULNERABLE: A02:2021 - Cryptographic Failures (hardcoded weak secret key)
app.secret_key = "dev12345"

# FIX (commented out): load a high-entropy secret from the environment,
# never commit it to source control, and rotate it periodically.
# import os
# app.secret_key = os.environ["FLASK_SECRET_KEY"]  # e.g. generated via secrets.token_hex(32)

DB_PATH = "vulndemo.db"


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH)
    return db


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.execute(
        """CREATE TABLE IF NOT EXISTS users (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               username TEXT UNIQUE NOT NULL,
               password TEXT NOT NULL,
               email TEXT NOT NULL,
               is_admin INTEGER DEFAULT 0
           )"""
    )
    # ---------------------------------------------------------------------
    # FLAW #2 (part B) — A02:2021 Cryptographic Failures
    # Passwords stored in plaintext instead of a salted hash.
    # ---------------------------------------------------------------------
    # VULNERABLE: A02:2021 - Cryptographic Failures (plaintext password storage)
    db.execute(
        "INSERT OR IGNORE INTO users (id, username, password, email, is_admin) "
        "VALUES (1, 'alice', 'alicepass123', 'alice@example.com', 0)"
    )
    db.execute(
        "INSERT OR IGNORE INTO users (id, username, password, email, is_admin) "
        "VALUES (2, 'bob', 'bobpass456', 'bob@example.com', 1)"
    )

    # FIX (commented out): hash passwords with a slow, salted KDF before storing.
    # from werkzeug.security import generate_password_hash
    # db.execute(
    #     "INSERT OR IGNORE INTO users (id, username, password, email, is_admin) "
    #     "VALUES (1, 'alice', ?, 'alice@example.com', 0)",
    #     (generate_password_hash('alicepass123'),)
    # )
    # db.execute(
    #     "INSERT OR IGNORE INTO users (id, username, password, email, is_admin) "
    #     "VALUES (2, 'bob', ?, 'bobpass456', 'bob@example.com', 1)"
    #     (generate_password_hash('bobpass456'),)
    # )
    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# FLAW #1 — A03:2021 Injection (SQL Injection)
# User input is concatenated directly into a SQL query string.
# Example exploit: username = "' OR '1'='1' -- "
# ---------------------------------------------------------------------------
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    db = get_db()
    cur = db.cursor()

    # VULNERABLE: A03:2021 - Injection (string-formatted SQL query)
    query = f"SELECT id, username, is_admin FROM users WHERE username = '{username}' AND password = '{password}'"
    cur.execute(query)
    user = cur.fetchone()

    # FIX (commented out): use parameterized queries so the DB driver
    # treats user input strictly as data, never as executable SQL.
    # cur.execute(
    #     "SELECT id, username, is_admin FROM users WHERE username = ? AND password = ?",
    #     (username, password),
    # )
    # user = cur.fetchone()

    if user:
        # -----------------------------------------------------------------
        # FLAW #5 — A07:2021 Identification and Authentication Failures
        # No brute-force protection: unlimited login attempts are allowed
        # with no rate limiting, lockout, or CAPTCHA, enabling credential
        # stuffing / password-spraying attacks.
        # -----------------------------------------------------------------
        # VULNERABLE: A07:2021 - Auth Failures (no attempt throttling/lockout)
        session["user_id"] = user[0]
        session["is_admin"] = user[2]
        return jsonify({"status": "ok", "user_id": user[0]})

        # FIX (commented out): track failed attempts per username/IP (e.g. in
        # Redis), lock the account or add exponential backoff after N
        # failures, and use Flask-Limiter for endpoint-level rate limiting.
        # @limiter.limit("5 per minute")
        # def login(): ...
        # if too_many_recent_failures(username, request.remote_addr):
        #     return jsonify({"error": "Too many attempts, try again later"}), 429

    return jsonify({"status": "error", "message": "invalid credentials"}), 401


# ---------------------------------------------------------------------------
# FLAW #3 — A01:2021 Broken Access Control (Insecure Direct Object Reference)
# Any authenticated user can view ANY other user's profile just by changing
# the numeric ID in the URL — there is no ownership/authorization check.
# ---------------------------------------------------------------------------
@app.route("/api/user/<int:user_id>")
def get_user(user_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT id, username, email FROM users WHERE id = ?", (user_id,))
    row = cur.fetchone()

    # VULNERABLE: A01:2021 - Broken Access Control (missing ownership check / IDOR)
    if row:
        return jsonify({"id": row[0], "username": row[1], "email": row[2]})
    return jsonify({"error": "not found"}), 404

    # FIX (commented out): verify the requester is either the resource owner
    # or has an authorized role before returning the data.
    # if "user_id" not in session:
    #     return jsonify({"error": "unauthorized"}), 401
    # if session["user_id"] != user_id and not session.get("is_admin"):
    #     return jsonify({"error": "forbidden"}), 403
    # if row:
    #     return jsonify({"id": row[0], "username": row[1], "email": row[2]})
    # return jsonify({"error": "not found"}), 404


# ---------------------------------------------------------------------------
# FLAW #4 — A10:2021 Server-Side Request Forgery (SSRF)
# The server fetches an arbitrary, user-supplied URL with no allow-listing
# or validation, letting an attacker probe internal network services
# (e.g. http://169.254.169.254/latest/meta-data/ on cloud hosts).
# ---------------------------------------------------------------------------
@app.route("/fetch-url")
def fetch_url():
    target = request.args.get("url", "")

    # VULNERABLE: A10:2021 - Server-Side Request Forgery (no URL validation)
    resp = requests.get(target, timeout=5)
    return resp.text, resp.status_code

    # FIX (commented out): resolve and validate the host against an
    # allow-list of known-safe domains/IP ranges, reject internal/link-local
    # addresses, and disable redirects.
    # from urllib.parse import urlparse
    # import ipaddress, socket
    # ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}
    # parsed = urlparse(target)
    # if parsed.scheme not in ("http", "https") or parsed.hostname not in ALLOWED_HOSTS:
    #     return jsonify({"error": "URL not allowed"}), 400
    # resolved_ip = socket.gethostbyname(parsed.hostname)
    # if ipaddress.ip_address(resolved_ip).is_private:
    #     return jsonify({"error": "URL not allowed"}), 400
    # resp = requests.get(target, timeout=5, allow_redirects=False)
    # return resp.text, resp.status_code


# ---------------------------------------------------------------------------
# FLAW #6 — A05:2021 Security Misconfiguration
# Debug mode is enabled in what is effectively a "production" entry point,
# exposing the Werkzeug interactive debugger (remote code execution risk)
# and verbose stack traces to any client on error, plus a wide-open CORS
# policy that allows any origin to read API responses.
# ---------------------------------------------------------------------------
@app.after_request
def add_headers(response):
    # VULNERABLE: A05:2021 - Security Misconfiguration (wide-open CORS)
    response.headers["Access-Control-Allow-Origin"] = "*"

    # FIX (commented out): restrict to known, trusted origins only.
    # response.headers["Access-Control-Allow-Origin"] = "https://trusted-frontend.example.com"
    return response


if __name__ == "__main__":
    init_db()

    # VULNERABLE: A05:2021 - Security Misconfiguration (debug mode + exposed debugger)
    app.run(host="0.0.0.0", port=5000, debug=True)

    # FIX (commented out): disable debug mode outside local development,
    # bind only where required, and run behind a proper WSGI server (e.g.
    # gunicorn) with debug/testing flags off and generic error pages on.
    # app.run(host="127.0.0.1", port=5000, debug=False)
