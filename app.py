"""
Web Security Lab
A small, INTENTIONALLY VULNERABLE web app for learning.
It runs only on your own computer (127.0.0.1). Never put it on the internet.

Change SECURE_MODE to True to turn on the fixed (safe) code.
"""

import os
import sqlite3
from flask import Flask, request, session, redirect, render_template_string

# ======================================================
SECURE_MODE = False   # False = vulnerable, True = fixed
# ======================================================

app = Flask(__name__)
app.secret_key = os.urandom(16)
DB = "lab.db"


# ---------------- Database ----------------
def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create a fresh database every time the app starts."""
    if os.path.exists(DB):
        os.remove(DB)
    db = get_db()
    db.execute("""CREATE TABLE users (
        id INTEGER PRIMARY KEY, username TEXT, password TEXT,
        email TEXT, secret_note TEXT)""")
    db.execute("CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT, text TEXT)")
    db.executemany(
        "INSERT INTO users (username, password, email, secret_note) VALUES (?, ?, ?, ?)",
        [
            ("admin", "S3cretAdm1n!", "admin@lab.local", "FLAG{admin_secret_found}"),
            ("john", "john123", "john@lab.local", "My bank PIN is 4321"),
            ("maria", "maria2024", "maria@lab.local", "Meeting with HR on Monday"),
        ],
    )
    db.execute("INSERT INTO comments (author, text) VALUES ('john', 'Hello everyone!')")
    db.commit()
    db.close()


# ---------------- Page template ----------------
BASE = """
<!doctype html>
<html><head><title>Web Security Lab</title>
<style>
 body { font-family: Arial; background:#111; color:#eee; max-width:800px; margin:auto; padding:20px; }
 a { color:#4ea1ff; } input, textarea { padding:6px; margin:4px 0; width:300px; }
 .box { background:#1d1d1d; padding:15px; border-radius:8px; margin:15px 0; }
 .mode { padding:8px; border-radius:6px; font-weight:bold; text-align:center; }
 .vuln { background:#7a1010; } .safe { background:#11602a; }
 .err { color:#ff6b6b; } .ok { color:#6bff8e; }
</style></head><body>
<div class="mode {{ 'safe' if secure else 'vuln' }}">
  MODE: {{ 'SECURE (fixed code)' if secure else 'VULNERABLE' }}
</div>
<p>
 <a href="/">Home</a> |
 <a href="/login">Login</a> |
 <a href="/search">Search</a> |
 <a href="/comments">Comments</a> |
 {% if session.get('user_id') %}
   <a href="/profile/{{ session['user_id'] }}">My profile</a> |
   <a href="/logout">Logout ({{ session['username'] }})</a>
 {% endif %}
</p>
<div class="box">{{ content|safe }}</div>
</body></html>
"""


def page(content):
    return render_template_string(BASE, content=content, secure=SECURE_MODE)


# ---------------- Home ----------------
@app.route("/")
def home():
    return page("""
    <h2>Web Security Lab</h2>
    <p>This app has 4 vulnerabilities. Find them, exploit them, then fix them.</p>
    <ol>
      <li><b>SQL Injection</b> – Login page</li>
      <li><b>Reflected XSS</b> – Search page</li>
      <li><b>Stored XSS</b> – Comments page</li>
      <li><b>IDOR</b> – Profile page</li>
    </ol>
    <p>Test user: <b>john / john123</b></p>
    """)


# ---------------- 1. SQL Injection ----------------
@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()
        try:
            if SECURE_MODE:
                # FIXED: parameterized query. User input is never part of the SQL code.
                user = db.execute(
                    "SELECT * FROM users WHERE username = ? AND password = ?",
                    (username, password),
                ).fetchone()
            else:
                # VULNERABLE: user input goes directly into the SQL string.
                query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
                print("[SQL]", query)  # see the real query in the terminal
                user = db.execute(query).fetchone()
        except sqlite3.Error as e:
            user = None
            msg = f"<p class='err'>Database error: {e}</p>"
        db.close()

        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(f"/profile/{user['id']}")
        msg = msg or "<p class='err'>Wrong username or password.</p>"

    return page(f"""
    <h2>Login</h2>
    <form method="post">
      <input name="username" placeholder="Username"><br>
      <input name="password" type="password" placeholder="Password"><br>
      <button>Login</button>
    </form>{msg}
    """)


# ---------------- 2. Reflected XSS ----------------
SEARCH_TEMPLATE = """
<h2>Search</h2>
<form><input name="q" placeholder="Search..."><button>Search</button></form>
{% if q %}
  <p>Results for:
  {% if secure %}{{ q }}{% else %}{{ q|safe }}{% endif %}
  </p>
  <p>No results found.</p>
{% endif %}
"""


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # VULNERABLE: "|safe" prints the input as real HTML.
    # FIXED: "{{ q }}" escapes it, so <script> becomes plain text.
    content = render_template_string(SEARCH_TEMPLATE, q=q, secure=SECURE_MODE)
    return page(content)


# ---------------- 3. Stored XSS ----------------
COMMENTS_TEMPLATE = """
<h2>Comments</h2>
<form method="post">
  <input name="author" placeholder="Your name"><br>
  <textarea name="text" placeholder="Write a comment"></textarea><br>
  <button>Post</button>
</form>
<hr>
{% for c in comments %}
  <p><b>{{ c.author }}:</b>
  {% if secure %}{{ c.text }}{% else %}{{ c.text|safe }}{% endif %}
  </p>
{% endfor %}
"""


@app.route("/comments", methods=["GET", "POST"])
def comments():
    db = get_db()
    if request.method == "POST":
        db.execute(
            "INSERT INTO comments (author, text) VALUES (?, ?)",
            (request.form.get("author", "anon"), request.form.get("text", "")),
        )
        db.commit()
    rows = db.execute("SELECT * FROM comments").fetchall()
    db.close()
    content = render_template_string(COMMENTS_TEMPLATE, comments=rows, secure=SECURE_MODE)
    return page(content)


# ---------------- 4. IDOR ----------------
@app.route("/profile/<int:user_id>")
def profile(user_id):
    if "user_id" not in session:
        return redirect("/login")

    if SECURE_MODE and session["user_id"] != user_id:
        # FIXED: users can only see their own profile.
        return page("<p class='err'>403 – Access denied.</p>"), 403

    # VULNERABLE: no check. Any logged-in user can open any profile id.
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    db.close()
    if not user:
        return page("<p class='err'>User not found.</p>"), 404

    return page(render_template_string("""
    <h2>Profile #{{ u.id }}</h2>
    <p><b>Username:</b> {{ u.username }}</p>
    <p><b>Email:</b> {{ u.email }}</p>
    <p><b>Secret note:</b> {{ u.secret_note }}</p>
    """, u=user))


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    init_db()
    print("\n=== Web Security Lab ===")
    print("Mode:", "SECURE" if SECURE_MODE else "VULNERABLE")
    print("Open: http://127.0.0.1:5000\n")
    # 127.0.0.1 = only your computer can open it
    app.run(host="127.0.0.1", port=5000, debug=False)
