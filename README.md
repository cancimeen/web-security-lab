# Web Security Lab

A small web app with **4 vulnerabilities on purpose**.
I built it to learn how web attacks work and how to fix them.

**Build it. Break it. Fix it.**

> ⚠️ This app is vulnerable on purpose. It runs only on `127.0.0.1` (my own computer).
> Never put it on the internet. Only test systems you own.

## Tech stack

- Python + Flask
- SQLite
- HTML / Jinja2 templates

## How to run

```bash
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

In `app.py` there is one switch:

```python
SECURE_MODE = False   # False = vulnerable, True = fixed
```

Test user: `john / john123`

---

## Vulnerabilities

| # | Vulnerability | Page | OWASP Top 10 | Severity |
|---|---------------|------|--------------|----------|
| 1 | SQL Injection | /login | A03 Injection | Critical |
| 2 | Reflected XSS | /search | A03 Injection | Medium |
| 3 | Stored XSS | /comments | A03 Injection | High |
| 4 | IDOR | /profile/<id> | A01 Broken Access Control | High |

---

### 1. SQL Injection (Login)

**Problem:** The app puts user input directly into the SQL query.

```python
query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
```

**Attack:** Username: `admin' --` and any password.
The query becomes:

```sql
SELECT * FROM users WHERE username = 'admin' --' AND password = 'x'
```

`--` is a comment in SQL, so the password check is gone. I logged in as admin without a password.

![SQL Injection](screenshots/sqli.png)

**Fix:** Parameterized query. The database treats input only as data, never as code.

```python
db.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password))
```

---

### 2. Reflected XSS (Search)

**Problem:** The search word is printed on the page as real HTML (`|safe`).

**Attack:** Search for:

```html
<script>alert('XSS')</script>
```

The browser runs the script. An attacker can send this link to a victim and steal their session cookie.

![Reflected XSS](screenshots/reflected-xss.png)

**Fix:** Escape the output (`{{ q }}` instead of `{{ q|safe }}`). Now `<script>` is shown as plain text.

---

### 3. Stored XSS (Comments)

**Problem:** Comments are saved in the database and shown as real HTML.

**Attack:** Post this comment:

```html
<img src=x onerror="alert('Stored XSS')">
```

Now the script runs for **every user** who opens the page. This is more dangerous than reflected XSS.

![Stored XSS](screenshots/stored-xss.png)

**Fix:** Escape the output when showing comments.

---

### 4. IDOR – Insecure Direct Object Reference (Profile)

**Problem:** The app does not check if the profile belongs to the logged-in user.

**Attack:** Log in as `john`. My profile is `/profile/2`. I changed the URL to `/profile/1` and saw the admin's secret note.

![IDOR](screenshots/idor.png)

**Fix:** Check the owner on the server:

```python
if session["user_id"] != user_id:
    return "403 – Access denied", 403
```

---

## Secure mode

With `SECURE_MODE = True`, all 4 attacks fail. Here john tries to open the admin profile again:

![Secure mode](screenshots/secure-mode.png)

---

## What I learned

- Never trust user input.
- Use parameterized queries against SQL Injection.
- Escape output against XSS.
- Always check access on the server, not only in the UI.
- How to write a simple vulnerability report (problem → attack → fix).

## Future ideas

- Hash passwords with bcrypt (now they are plain text).
- Add CSRF protection.
- Add Command Injection and File Upload vulnerabilities.
- Test the app with Burp Suite and sqlmap.
