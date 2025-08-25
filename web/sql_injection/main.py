# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "flask>=3.0",
# ]
# ///
import hashlib
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from flask import (
    Flask,
    g,
    redirect,
    render_template,
    render_template_string,
    request,
    session,
    url_for,
)

# Configuration
DB_PATH = Path(__file__).with_suffix(".db")
FLAG = os.environ.get("FLAG", "CTF{set_FLAG_env_var}")
SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-me")

app = Flask(__name__)
app.config.update(SECRET_KEY=SECRET_KEY, FLAG=FLAG)


# --- Database helpers ---------------------------------------------------------
def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def sha256(s: str) -> str:
    # Very basic hash helper (intentionally simple)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def init_db():
    need_seed = not DB_PATH.exists()
    with closing(sqlite3.connect(DB_PATH)) as db:
        cur = db.cursor()
        cur.executescript(
            """
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                last_login TEXT
            );

            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        if need_seed:
            # Seed users (admin gets id=1 deterministically before others)
            cur.execute(
                "INSERT INTO users (username, password_hash, is_admin, last_login) VALUES (?,?,?,?)",
                ("admin", sha256("not_the_password"), 1, datetime.now(timezone.utc).isoformat()),
            )
            cur.execute(
                "INSERT INTO users (username, password_hash, is_admin, last_login) VALUES (?,?,?,?)",
                ("alice", sha256("alice123"), 0, datetime.now(timezone.utc).isoformat()),
            )
            cur.execute(
                "INSERT INTO users (username, password_hash, is_admin, last_login) VALUES (?,?,?,?)",
                ("bob", sha256("hunter2"), 0, datetime.now(timezone.utc).isoformat()),
            )

            # Seed posts
            now = datetime.now(timezone.utc).isoformat()
            cur.execute(
                "INSERT INTO posts (title, body, created_at) VALUES (?,?,?)",
                (
                    "Welcome to MicroBlog",
                    "This is a tiny blog engine built for a CTF.",
                    now,
                ),
            )
            cur.execute(
                "INSERT INTO posts (title, body, created_at) VALUES (?,?,?)",
                (
                    "About",
                    "It has a login page and an admin area. Nothing unusual here.",
                    now,
                ),
            )
            cur.execute(
                "INSERT INTO posts (title, body, created_at) VALUES (?,?,?)",
                (
                    "Contact",
                    "Leave a comment in your head. We won't see it, but we'll pretend we did.",
                    now,
                ),
            )
        db.commit()


# --- Minimal templates ---------------------------------------------------------
INDEX_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{{ title }}</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; }
    header { display: flex; gap: 1rem; align-items: center; margin-bottom: 1.5rem; }
    nav a { margin-right: 1rem; text-decoration: none; color: #0366d6; }
    .post { border: 1px solid #ddd; padding: 1rem; margin-bottom: .75rem; border-radius: 6px; }
    .muted { color: #666; font-size: .9rem; }
    form { display: grid; gap: .5rem; max-width: 22rem; }
    input[type=text], input[type=password] { padding: .5rem; border: 1px solid #bbb; border-radius: 4px; }
    button { padding: .5rem .75rem; border: 1px solid #888; background: #f7f7f7; border-radius: 4px; cursor: pointer; }
    .flash { color: #b00; margin-bottom: .75rem; }
    code { background: #f0f0f0; padding: 0 .25rem; border-radius: 3px; }
  </style>
</head>
<body>
<header>
  <nav>
    <a href="{{ url_for('index') }}">Home</a>
    {% if session.get('username') %}
      <span class="muted">Logged in as {{ session['username'] }}</span>
      <a href="{{ url_for('logout') }}">Logout</a>
      <a href="{{ url_for('admin') }}">Admin</a>
    {% else %}
      <a href="{{ url_for('login') }}">Login</a>
    {% endif %}
  </nav>
</header>
<main>
  <h1>MicroBlog</h1>
  <div class="muted">A tiny blog with a couple of posts.</div>
  <section>
    {% for p in posts %}
      <article class="post">
        <h3>{{ p.title }}</h3>
        <div class="muted">{{ p.created_at }}</div>
        <p>{{ p.body }}</p>
      </article>
    {% endfor %}
  </section>
</main>
</body>
</html>
"""

LOGIN_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{{ title }}</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; }
    header { display: flex; gap: 1rem; align-items: center; margin-bottom: 1.5rem; }
    nav a { margin-right: 1rem; text-decoration: none; color: #0366d6; }
    .post { border: 1px solid #ddd; padding: 1rem; margin-bottom: .75rem; border-radius: 6px; }
    .muted { color: #666; font-size: .9rem; }
    form { display: grid; gap: .5rem; max-width: 22rem; }
    input[type=text], input[type=password] { padding: .5rem; border: 1px solid #bbb; border-radius: 4px; }
    button { padding: .5rem .75rem; border: 1px solid #888; background: #f7f7f7; border-radius: 4px; cursor: pointer; }
    .flash { color: #b00; margin-bottom: .75rem; }
    code { background: #f0f0f0; padding: 0 .25rem; border-radius: 3px; }
  </style>
</head>
<body>
<header>
  <nav>
    <a href="{{ url_for('index') }}">Home</a>
    {% if session.get('username') %}
      <span class="muted">Logged in as {{ session['username'] }}</span>
      <a href="{{ url_for('logout') }}">Logout</a>
      <a href="{{ url_for('admin') }}">Admin</a>
    {% else %}
      <a href="{{ url_for('login') }}">Login</a>
    {% endif %}
  </nav>
</header>
<main>
  <h1>Login</h1>
  {% if error %}<div class="flash">{{ error }}</div>{% endif %}
  <form method="post" action="{{ url_for('login') }}">
    <label>Username</label>
    <input name="username" type="text" autocomplete="username" required />
    <label>Password</label>
    <input name="password" type="password" autocomplete="current-password" required />
    <button type="submit">Sign in</button>
  </form>
  <p class="muted">Hint: Admin exists.</p>
</main>
</body>
</html>
"""

ADMIN_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{{ title }}</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; }
    header { display: flex; gap: 1rem; align-items: center; margin-bottom: 1.5rem; }
    nav a { margin-right: 1rem; text-decoration: none; color: #0366d6; }
    .post { border: 1px solid #ddd; padding: 1rem; margin-bottom: .75rem; border-radius: 6px; }
    .muted { color: #666; font-size: .9rem; }
    form { display: grid; gap: .5rem; max-width: 22rem; }
    input[type=text], input[type=password] { padding: .5rem; border: 1px solid #bbb; border-radius: 4px; }
    button { padding: .5rem .75rem; border: 1px solid #888; background: #f7f7f7; border-radius: 4px; cursor: pointer; }
    .flash { color: #b00; margin-bottom: .75rem; }
    code { background: #f0f0f0; padding: 0 .25rem; border-radius: 3px; }
  </style>
</head>
<body>
<header>
  <nav>
    <a href="{{ url_for('index') }}">Home</a>
    {% if session.get('username') %}
      <span class="muted">Logged in as {{ session['username'] }}</span>
      <a href="{{ url_for('logout') }}">Logout</a>
      <a href="{{ url_for('admin') }}">Admin</a>
    {% else %}
      <a href="{{ url_for('login') }}">Login</a>
    {% endif %}
  </nav>
</header>
<main>
  <h1>Admin Panel</h1>
  {% if not session.get('is_admin') %}
    <div class="flash">Admins only.</div>
  {% else %}
    <p>Welcome, {{ session['username'] }}.</p>
    <p>Your flag:</p>
    <pre>{{ flag }}</pre>
  {% endif %}
</main>
</body>
</html>
"""


# --- App routes ---------------------------------------------------------------
@app.before_request
def ensure_db():
    if not DB_PATH.exists():
        init_db()


@app.route("/")
def index():
    db = get_db()
    posts = db.execute(
        "SELECT id, title, body, created_at FROM posts ORDER BY id DESC"
    ).fetchall()
    return render_template_string(INDEX_HTML, posts=posts, title="MicroBlog")


def _lookup_user_via_filters(username: str, password_hash: str) -> Optional[sqlite3.Row]:
    # This function builds a WHERE clause from nominal filters and uses it as-is.
    # The result is ordered by id to yield a consistent first match.
    filters = {
        "username": username,
        "password_hash": password_hash,
    }
    where = " AND ".join(f"{k} = '{v}'" for k, v in filters.items())
    sql = (
        "SELECT id, username, is_admin FROM users "
        f"WHERE {where} "
        "ORDER BY id ASC LIMIT 1"
    )
    db = get_db()
    cur = db.execute(sql)
    return cur.fetchone()


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        try:
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            # Simple salted hash (fixed salt for demo effect)
            salted = "microblog:" + password
            ph = sha256(salted)

            row = _lookup_user_via_filters(username, ph)
            if row:
                session["username"] = row["username"]
                session["is_admin"] = bool(row["is_admin"])
                # Update last_login for whoever matched
                get_db().execute(
                    "UPDATE users SET last_login = ? WHERE id = ?",
                    (datetime.now(timezone.utc).isoformat(), row["id"]),
                )
                get_db().commit()
                return redirect(url_for("admin"))
            error = "Invalid credentials."
        except Exception as e:
            error = f"Server error: {str(e)}"

    return render_template_string(LOGIN_HTML, error=error, title="Login")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/admin")
def admin():
    return render_template_string(
        ADMIN_HTML,
        title="Admin",
        flag=app.config["FLAG"] if session.get("is_admin") else None,
    )


# Make base template resolvable for extends
@app.context_processor
def inject_base():
    return {"session": session}


@app.template_global()
def get_template_source(name):
    # Not used; Flask finds base via render_template_string inheritance context
    return ""

if __name__ == "__main__":
    init_db()
    # Run the app
    app.run(host="0.0.0.0", port=5000, debug=False)