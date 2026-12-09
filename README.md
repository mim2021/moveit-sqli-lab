# Mini File Transfer Portal: a SQL injection lab

A tiny, deliberately vulnerable web app inspired by the **MOVEit Transfer breach** (May 2023, CVE-2023-34362).
It shows how SQL injection lets an attacker bypass a login and steal a whole database table, and how
parameterized queries stop both attacks.

**Video presentation:** https://youtu.be/s1EnibR93c0

**Slides:** [presentation/MOVEit-final-project.pptx](presentation/MOVEit-final-project.pptx) (narration script in the speaker notes)

> **For learning only.** The server listens on `127.0.0.1`, so only your own computer can reach it.
> Never expose it to a network, and only test SQL injection on systems you own or are explicitly allowed to test.

## Run it

Requires Python 3 (standard library only, nothing to install).

```
python app.py
```

Then open <http://127.0.0.1:8050>. The database (`lab.db`) is recreated with fake data each time the app starts.

## What's inside

The app has two pages, and each has two modes you can switch between with the tabs:

| Mode | How the SQL is built |
|---|---|
| **Vulnerable** | User input is pasted into the SQL string (`f"... WHERE name = '{input}'"`) |
| **Fixed** | A parameterized query (`"... WHERE name = ?"`, with the input passed separately) |

Every page prints **the exact SQL the database ran**, so you can see why each attack works or fails.

## Attack 1: login bypass

On **Login → Vulnerable**, sign in with username `admin' --` and any password.

The query becomes:

```sql
SELECT username, role FROM users WHERE username = 'admin' --' AND password_hash = '...'
```

The `'` closes the username string early, and `--` turns the rest of the line, including the password
check, into a comment. The database only checks that a user named `admin` exists, so you are signed in as
the administrator.

On **Login → Fixed**, the same input is looked up as a literal username (`admin' --`), which doesn't exist,
so the login is rejected.

## Attack 2: data theft with UNION (the MOVEit-style attack)

On **File search → Vulnerable**, search for:

```
' UNION SELECT username, password_hash, role FROM users --
```

The query becomes:

```sql
SELECT filename, owner, size_kb FROM files WHERE filename LIKE '%'
UNION SELECT username, password_hash, role FROM users --%'
```

`UNION` adds the results of a second query, against a completely different table, to the first one. The
page meant to list files now also lists every username and password hash. This is the same idea as the
MOVEit attack: one injectable input led to reading data the application was never supposed to hand out.

On **File search → Fixed**, the whole input is treated as text to search for inside file names. Nothing
matches, and zero rows come back.

## Why the fix works

With a parameterized query, the SQL text and the user's data travel to the database **separately**. The
database parses the SQL first, and only then fills in `?` with the value. However many quotes, dashes or
SQL keywords the value contains, it can never change the structure of the query.

```python
# Vulnerable
db.execute(f"SELECT ... WHERE filename LIKE '%{q}%'")

# Fixed
db.execute("SELECT ... WHERE filename LIKE ?", (f"%{q}%",))
```

## Other good practices shown

- **Salted password hashes**: passwords are never stored in plain text. (Real systems should use a slow
  algorithm such as bcrypt or Argon2, not SHA-256.)
- **Output escaping**: everything shown on the page goes through `html.escape`, which prevents cross-site
  scripting (XSS).
- **Localhost only**: the server binds to `127.0.0.1`, which reduces the attack surface.

## Connection to CS50 Cybersecurity

- *Securing Software*: SQL injection, prepared statements, XSS and escaping
- *Securing Accounts*: password hashing and salting
- *Securing Data*: why a single injectable input can expose an entire database

## References

- NVD entry for CVE-2023-34362: <https://nvd.nist.gov/vuln/detail/CVE-2023-34362>
- CISA and FBI advisory AA23-158A: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a>
- Python `sqlite3` docs on placeholders: <https://docs.python.org/3/library/sqlite3.html#sqlite3-placeholders>
