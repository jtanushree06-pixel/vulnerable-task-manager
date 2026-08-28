# VulnTaskManager

**A deliberately vulnerable Flask task-manager built for OWASP Top 10 (2021) education.**

> ⚠️ **DO NOT DEPLOY.** This app is intentionally insecure. Run it only on
> `localhost` in an isolated sandbox/VM, never on a public network.

## Purpose

This repo demonstrates five OWASP Top 10 (2021) vulnerability categories in a
small, readable codebase. Every vulnerable code block in `app.py` is tagged
`# VULNERABLE (A0X:2021 - ...)` and is immediately followed by a
commented-out `# FIX:` block showing the secure alternative.

## Vulnerabilities included

| # | OWASP Category | Location |
|---|---|---|
| 1 | A03:2021 - Injection (SQL Injection) | `app.py` → `dashboard()` |
| 2 | A07:2021 - Identification and Authentication Failures | `app.py` → `hash_password()`, `make_session_token()`, `register()` |
| 3 | A01:2021 - Broken Access Control (IDOR) | `app.py` → `view_task()` |
| 4 | A03:2021 - Injection (Stored XSS) | `app.py` → `comments_raw()` |
| 5 | A08:2021 - Software and Data Integrity Failures (Unrestricted File Upload) | `app.py` → `upload_avatar()` |

## Running locally

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Visit `http://127.0.0.1:5000`, register an account, and explore.

## Suggested exploit walkthroughs

- **SQLi**: On the dashboard search box, try `q=' OR '1'='1` to return every
  task in the database, not just your own.
- **IDOR**: Log in as user A, create a task, note its ID. Log in as user B and
  visit `/task/<A's task id>` directly — you can view and edit it.
- **XSS**: Post a comment containing `<script>alert(document.cookie)</script>`
  and view it via the "unescaped render" link on the task page.
- **Weak auth**: Register with a 1-character password — it succeeds.
- **File upload**: Upload a file named `../../app.py` or `shell.php` — it is
  saved with that name/path, unvalidated.

## Fixing a vulnerability

Each fix is written as a drop-in replacement directly beneath the vulnerable
code, e.g.:

```python
# VULNERABLE (A03:2021 - Injection)
sql = "SELECT * FROM tasks WHERE user_id = %s AND title LIKE '%%%s%%'" % (...)
tasks = db.execute(sql).fetchall()

# FIX:
# tasks = db.execute(
#     "SELECT * FROM tasks WHERE user_id = ? AND title LIKE ?",
#     (user["id"], f"%{query}%"),
# ).fetchall()
```

To apply a fix, delete the vulnerable line(s) and uncomment the `# FIX:`
block in its place.

## License

MIT — for educational use only.
