import os, secrets, sqlite3, urllib.parse, urllib.request
from datetime import datetime, timezone

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for

import rules

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=os.environ.get("DATABASE", "monitor.db"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",
)
ph = PasswordHasher()
DUMMY_HASH = ph.hash("dummy-password")  # same work for unknown users

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE,
  pw TEXT, totp TEXT, version INTEGER DEFAULT 0, must_reset INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, user_id INTEGER, username TEXT,
  ts TEXT, ip TEXT, device TEXT, country TEXT, success INTEGER, status TEXT,
  score INTEGER, reasons TEXT);
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.executescript(SCHEMA)
    return g.db


@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf")
        if not token or not secrets.compare_digest(token, request.form.get("csrf", "")):
            abort(400)


@app.context_processor
def csrf_token():
    session.setdefault("csrf", secrets.token_hex(16))
    return {"csrf": session["csrf"]}


def client():
    # Country comes from a form field ONLY in demo mode, to simulate travel.
    country = request.form.get("demo_country", "") if os.environ.get("DEMO") == "1" else ""
    return (request.remote_addr or "unknown",
            request.user_agent.string[:200], country[:2].upper())


def notify(text):
    token, chat = os.environ.get("TELEGRAM_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if token and chat:
        data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
        try:
            urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data, timeout=5)
        except OSError:
            app.logger.warning("Telegram alert failed")


def record(user, username, success, status, score, reasons):
    ip, device, country = client()
    db().execute(
        "INSERT INTO events(user_id,username,ts,ip,device,country,success,status,score,reasons) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (user["id"] if user else None, username, datetime.now(timezone.utc).isoformat(),
         ip, device, country, int(success), status, score, reasons))
    db().commit()
    if score >= rules.ALERT_AT:
        notify(f"Suspicious login on '{username}' from {ip}: {reasons} (risk {score})")


def current_user():
    user = db().execute("SELECT * FROM users WHERE id=?", (session.get("uid"),)).fetchone()
    if user and user["version"] == session.get("version"):
        return user


def start_session(user):
    session.clear()
    session["uid"], session["version"] = user["id"], user["version"]


@app.route("/")
def home():
    return redirect(url_for("dashboard" if current_user() else "login"))


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        name = request.form["username"].strip().lower()[:40]
        pw = request.form["password"]
        if not name or len(pw) < 10:
            flash("Enter a username and a password of at least 10 characters.")
        else:
            secret = pyotp.random_base32()
            try:
                db().execute("INSERT INTO users(username,pw,totp) VALUES(?,?,?)",
                             (name, ph.hash(pw), secret))
                db().commit()
                return render_template("secret.html", secret=secret)
            except sqlite3.IntegrityError:
                flash("That username is taken.")
    return render_template("form.html", mode="signup")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("form.html", mode="login")
    name = request.form["username"].strip().lower()[:40]
    ip, device, country = client()
    now = datetime.now(timezone.utc)
    user = db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()

    # Rate limit this IP + account pair, so an attacker can't lock out the real owner.
    recent = db().execute(
        "SELECT COUNT(*) FROM events WHERE username=? AND ip=? AND success=0 "
        "AND status='failed' AND ts>=?",
        (name, ip, (now - rules.WINDOW).isoformat())).fetchone()[0]
    if recent >= 8:
        record(user, name, False, "blocked", 60, "Rate limit hit")
        flash("Too many attempts. Try again in 10 minutes.")
        return render_template("form.html", mode="login"), 429

    try:
        ph.verify(user["pw"] if user else DUMMY_HASH, request.form["password"])
        ok = user is not None
    except VerificationError:
        ok = False
    score, reasons = rules.assess(db(), user["id"] if user else None,
                                  name, ip, device, country, ok, now)
    if not ok:
        record(user, name, False, "failed", score, reasons)
        flash("Wrong username or password.")
        return render_template("form.html", mode="login"), 401

    if score >= rules.VERIFY_AT:
        code = request.form.get("code", "").strip()
        if not pyotp.TOTP(user["totp"]).verify(code, valid_window=1):
            record(user, name, True, "challenged", score, reasons)
            flash("This login looks unusual. Enter your password again with your authenticator code.")
            return render_template("form.html", mode="login", need_code=True), 403

    record(user, name, True, "allowed", score, reasons)
    start_session(user)
    return redirect(url_for("reset" if user["must_reset"] else "dashboard"))


@app.route("/dashboard")
def dashboard():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if user["must_reset"]:
        return redirect(url_for("reset"))
    events = db().execute("SELECT * FROM events WHERE user_id=? ORDER BY id DESC LIMIT 50",
                          (user["id"],)).fetchall()
    stats = {"Attempts shown": len(events),
             "Failed": sum(not e["success"] for e in events),
             "Alerts": sum(e["score"] >= rules.ALERT_AT for e in events)}
    return render_template("dashboard.html", user=user, events=events,
                           stats=stats, alert_at=rules.ALERT_AT)


@app.post("/not-me")
def not_me():
    user = current_user()
    if not user:
        abort(401)
    db().execute("UPDATE users SET version=version+1, must_reset=1 WHERE id=?", (user["id"],))
    db().commit()
    session.clear()
    flash("All sessions signed out. Log in again to set a new password.")
    return redirect(url_for("login"))


@app.route("/reset", methods=["GET", "POST"])
def reset():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if request.method == "POST":
        pw = request.form["password"]
        # The code stops someone who only stole the password from taking over.
        if not pyotp.TOTP(user["totp"]).verify(request.form.get("code", ""), valid_window=1):
            flash("Wrong authenticator code.")
        elif len(pw) < 10 or pw_matches(user, pw):
            flash("Use a new password of at least 10 characters.")
        else:
            db().execute("UPDATE users SET pw=?, version=version+1, must_reset=0 WHERE id=?",
                         (ph.hash(pw), user["id"]))
            db().commit()
            start_session(db().execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone())
            return redirect(url_for("dashboard"))
    return render_template("form.html", mode="reset", need_code=True)


def pw_matches(user, pw):
    try:
        return ph.verify(user["pw"], pw)
    except VerificationError:
        return False


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
