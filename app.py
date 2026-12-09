"""
Mini File Transfer Portal - a SQL injection lab inspired by the MOVEit Transfer breach (CVE-2023-34362).

Every page exists in two modes:
  mode=vuln  -> builds SQL by pasting user input into the query string (UNSAFE, like the MOVEit bug)
  mode=safe  -> uses parameterized queries ("?" placeholders), so input is always data, never code

Run it:   python app.py
Open:     http://127.0.0.1:8050

FOR LEARNING ONLY. It listens on 127.0.0.1 (your own computer) and must never be exposed to a network.
Only test SQL injection on systems you own or are explicitly allowed to test.
Uses only the Python standard library.
"""

import hashlib
import html
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HOST, PORT = "127.0.0.1", 8050
DB_PATH = Path(__file__).with_name("lab.db")


# --------------------------------------------------------------------------- database

def hash_password(password: str, salt: str) -> str:
    """Salted SHA-256. Real systems should use a slow hash such as bcrypt or Argon2."""
    return hashlib.sha256((salt + password).encode()).hexdigest()


def reset_database() -> None:
    """Create a fresh database with fake users and fake 'transferred files' every time the app starts."""
    DB_PATH.unlink(missing_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE users (username TEXT PRIMARY KEY, salt TEXT, password_hash TEXT, role TEXT);
        CREATE TABLE files (filename TEXT, owner TEXT, size_kb INTEGER);
        """
    )
    users = [("admin", "x9", "Adm1n-very-long-secret!", "administrator"),
             ("alice", "k2", "correct horse battery", "hr"),
             ("bob", "p7", "hunter2", "finance")]
    db.executemany(
        "INSERT INTO users VALUES (?, ?, ?, ?)",
        [(u, s, hash_password(p, s), r) for u, s, p, r in users],
    )
    db.executemany(
        "INSERT INTO files VALUES (?, ?, ?)",
        [("payroll_2023_05.csv", "alice", 812),
         ("benefits_enrollment.xlsx", "alice", 240),
         ("q2_invoices.pdf", "bob", 1530),
         ("vendor_contracts.zip", "bob", 9020)],
    )
    db.commit()
    db.close()


def run_query(sql: str, params: tuple = ()):
    """Run one SQL statement and return (rows, error_message)."""
    db = sqlite3.connect(DB_PATH)
    try:
        return db.execute(sql, params).fetchall(), None
    except sqlite3.Error as e:
        return [], str(e)
    finally:
        db.close()


# --------------------------------------------------------------------------- the two features

def login(mode: str, username: str, password: str):
    """Return (sql_shown, rows, error). Login succeeds if any row comes back."""
    if mode == "vuln":
        # UNSAFE: the username is pasted straight into the SQL text.
        # Typing   admin' --   ends the string early and comments out the password check.
        # (The password is looked up by hash, so this vulnerable version hashes with a fixed salt
        #  just to have something to compare; the point is the username field.)
        pw_hash = hash_password(password, "x9")
        sql = f"SELECT username, role FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
        rows, err = run_query(sql)
        return sql, rows, err

    # SAFE: placeholders. The database receives the username as a value, so quotes and
    # dashes inside it are just characters in a name that does not exist.
    rows, err = run_query("SELECT username, salt, password_hash, role FROM users WHERE username = ?", (username,))
    shown = "SELECT username, salt, password_hash, role FROM users WHERE username = ?   -- value: " + repr(username)
    if rows and hash_password(password, rows[0][1]) == rows[0][2]:
        return shown, [(rows[0][0], rows[0][3])], err
    return shown, [], err


def search_files(mode: str, q: str):
    """Return (sql_shown, rows, error) for the file search box."""
    if mode == "vuln":
        # UNSAFE: an attacker can close the LIKE string and add a UNION SELECT that reads
        # a completely different table, which is how bulk data theft happens.
        sql = f"SELECT filename, owner, size_kb FROM files WHERE filename LIKE '%{q}%'"
        rows, err = run_query(sql)
        return sql, rows, err

    sql = "SELECT filename, owner, size_kb FROM files WHERE filename LIKE ?"
    rows, err = run_query(sql, (f"%{q}%",))
    return sql + "   -- value: " + repr(f"%{q}%"), rows, err


# --------------------------------------------------------------------------- HTML

STYLE = """
body{font-family:Segoe UI,system-ui,sans-serif;background:#0b1a2b;color:#fff;margin:0;padding:32px;max-width:980px}
a{color:#2ec4b6}h1{margin:0 0 4px}p.sub{color:#a7b6c6;margin:0 0 24px}
.tabs a{display:inline-block;padding:8px 16px;border-radius:8px 8px 0 0;background:#13293f;color:#a7b6c6;text-decoration:none;margin-right:4px}
.tabs a.on.vuln{background:#5a1f25;color:#fff}.tabs a.on.safe{background:#123f3b;color:#fff}
.card{background:#13293f;border-radius:0 10px 10px 10px;padding:20px 24px;margin-bottom:20px}
.card.vuln{border-top:4px solid #f0605d}.card.safe{border-top:4px solid #2ec4b6}
label{display:block;color:#a7b6c6;font-size:13px;margin:10px 0 4px}
input{font:16px Consolas,monospace;padding:8px;width:420px;border-radius:6px;border:1px solid #33506e;background:#0b1a2b;color:#fff}
button{margin-top:14px;padding:9px 20px;font-size:15px;border:0;border-radius:6px;background:#2ec4b6;color:#0b1a2b;font-weight:600;cursor:pointer}
pre{background:#0b1a2b;border:1px solid #33506e;padding:12px;border-radius:6px;white-space:pre-wrap;word-break:break-all;font-size:14px}
table{border-collapse:collapse;width:100%}td,th{padding:6px 10px;border-bottom:1px solid #33506e;text-align:left;font-family:Consolas,monospace;font-size:14px}
.ok{color:#2ec4b6;font-weight:600}.bad{color:#f0605d;font-weight:600}.hint{color:#a7b6c6;font-size:14px}
code{background:#0b1a2b;padding:2px 6px;border-radius:4px}
"""


def page(title: str, body: str) -> bytes:
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{title}</title>
<style>{STYLE}</style></head><body>
<h1>Mini File Transfer Portal</h1>
<p class="sub">SQL injection lab inspired by MOVEit Transfer (CVE-2023-34362) &middot; runs only on your computer &middot;
<a href="/">home</a> &middot; <a href="/login?mode=vuln">login</a> &middot; <a href="/search?mode=vuln">file search</a></p>
{body}</body></html>""".encode()


def tabs(path: str, mode: str) -> str:
    v = "on vuln" if mode == "vuln" else ""
    s = "on safe" if mode == "safe" else ""
    return (f'<div class="tabs"><a class="{v}" href="{path}?mode=vuln">Vulnerable (string concatenation)</a>'
            f'<a class="{s}" href="{path}?mode=safe">Fixed (parameterized query)</a></div>')


def query_box(sql: str, err) -> str:
    out = f"<label>SQL the database actually ran</label><pre>{html.escape(sql)}</pre>"
    if err:
        out += f'<p class="bad">Database error: {html.escape(err)}</p>'
    return out


def rows_table(headers, rows) -> str:
    head = "".join(f"<th>{h}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def esc(s: str) -> str:
    return html.escape(s, quote=True)


# --------------------------------------------------------------------------- web server

class Handler(BaseHTTPRequestHandler):
    def _send(self, content: bytes, status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(content)

    def _params(self):
        url = urlparse(self.path)
        params = {k: v[0] for k, v in parse_qs(url.query).items()}
        if self.command == "POST":
            length = int(self.headers.get("Content-Length", 0))
            params.update({k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()})
        return url.path, params

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def route(self):
        path, p = self._params()
        mode = "safe" if p.get("mode") == "safe" else "vuln"
        if path == "/":
            return self._send(page("SQL injection lab", INDEX))
        if path == "/login":
            return self._send(page("Login", self.login_page(mode, p)))
        if path == "/search":
            return self._send(page("File search", self.search_page(mode, p)))
        self._send(page("Not found", "<p>Not found</p>"), 404)

    def login_page(self, mode, p):
        user, pw = p.get("username", ""), p.get("password", "")
        body = tabs("/login", mode) + f'<div class="card {mode}"><h2>Sign in</h2>'
        body += (f'<form method="post" action="/login?mode={mode}">'
                 f'<label>Username</label><input name="username" value="{esc(user)}" autocomplete="off">'
                 f'<label>Password</label><input name="password" type="password">'
                 f'<br><button>Sign in</button></form>')
        body += '<p class="hint">Try the username <code>admin\' --</code> with any password.</p>'
        if self.command == "POST":
            sql, rows, err = login(mode, user, pw)
            body += query_box(sql, err)
            if rows:
                body += f'<p class="bad">Signed in as {esc(rows[0][0])} (role: {esc(rows[0][1])})</p>' if mode == "vuln" \
                    else f'<p class="ok">Signed in as {esc(rows[0][0])} (correct password)</p>'
            else:
                body += '<p class="ok">Login rejected.</p>' if mode == "safe" else '<p>Login rejected.</p>'
        return body + "</div>"

    def search_page(self, mode, p):
        q = p.get("q", "")
        body = tabs("/search", mode) + f'<div class="card {mode}"><h2>Search transferred files</h2>'
        body += (f'<form method="get" action="/search"><input type="hidden" name="mode" value="{mode}">'
                 f'<label>File name contains</label><input name="q" value="{esc(q)}" autocomplete="off">'
                 f'<br><button>Search</button></form>')
        body += ("<p class=\"hint\">Normal search: <code>payroll</code> &nbsp; Attack: "
                 "<code>' UNION SELECT username, password_hash, role FROM users --</code></p>")
        if "q" in p:
            sql, rows, err = search_files(mode, q)
            body += query_box(sql, err)
            body += f"<p>{len(rows)} row(s) returned</p>" + rows_table(["filename", "owner", "size_kb"], rows)
        return body + "</div>"

    def log_message(self, fmt, *args):  # keep the console quiet
        pass


INDEX = """
<div class="card safe">
<h2>What this lab shows</h2>
<p>In May 2023, attackers used a SQL injection flaw in MOVEit Transfer to read its database and steal files
from thousands of organizations. This tiny portal has the same kind of bug, so you can see it happen safely.</p>
<ol>
<li><a href="/login?mode=vuln">Login bypass</a>: sign in as <code>admin</code> without knowing the password.</li>
<li><a href="/search?mode=vuln">Data theft with UNION</a>: make a file search return every user's password hash.</li>
<li>Switch each page to <b>Fixed</b> and repeat the attack: parameterized queries stop it.</li>
</ol>
<p class="hint">Each page prints the exact SQL the database ran, so you can see why the attack works.</p>
</div>
"""


if __name__ == "__main__":
    reset_database()
    print(f"SQL injection lab running at http://{HOST}:{PORT}  (Ctrl+C to stop)")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
