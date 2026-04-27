import logging
import os
import re
import secrets

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import generate_password_hash

from config import SECRET_KEY
from database.db import get_db, init_db
from login import handle_login

# ------------------------------------------------------------------ #
# App setup                                                           #
# ------------------------------------------------------------------ #

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = SECRET_KEY

with app.app_context():
    init_db()


# ------------------------------------------------------------------ #
# CSRF helpers                                                        #
# ------------------------------------------------------------------ #

def _csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]

app.jinja_env.globals["csrf_token"] = _csrf_token


def _verify_csrf():
    if app.debug:
        return True
    if request.form.get("csrf_token") != session.get("csrf_token"):
        log.warning("CSRF token mismatch from %s", request.remote_addr)
        return False
    return True


# ------------------------------------------------------------------ #
# Validation                                                          #
# ------------------------------------------------------------------ #

_SPECIAL = re.compile(r'[!@#$%^&*()\[\]{}\-_=+|;:\'",.<>?/`~\\]')


def _validate_register(name, email, password, confirm):
    if not name or not email or not password or not confirm:
        return "All fields are required"

    if not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', email):
        return "Invalid email format"

    if (len(password) < 14
            or not re.search(r'[A-Z]', password)
            or not re.search(r'[0-9]', password)
            or not _SPECIAL.search(password)):
        return "Password does not meet criteria"

    if password != confirm:
        return "Passwords do not match"

    return None


# ------------------------------------------------------------------ #
# Routes                                                              #
# ------------------------------------------------------------------ #

@app.route("/")
def landing():
    return render_template("landing.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if not _verify_csrf():
            return render_template("register.html", error="Invalid request. Please try again.", name=""), 400

        name     = request.form.get("name", "").strip()
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")

        # Validation
        error = _validate_register(name, email, password, confirm)
        if error:
            return render_template("register.html", error=error, name=name, email=email)

        # Database operations
        try:
            db     = get_db()
            cursor = db.cursor()

            cursor.execute(
                "SELECT id FROM users WHERE email = %s", (email,)
            )
            existing = cursor.fetchone()

            if existing:
                cursor.close()
                db.close()
                return render_template("register.html",
                                       error="Email already registered",
                                       name=name, email=email)

            cursor.execute(
                "INSERT INTO users (name, email, password_hash) VALUES (%s, %s, %s)",
                (name, email, generate_password_hash(password))
            )
            db.commit()
            cursor.close()
            db.close()

            log.info("New user registered: %s", email)
            flash("Account created successfully", "success")
            return redirect(url_for("login"))

        except Exception:
            log.exception("Registration error for email: %s", email)
            return render_template("register.html",
                                   error="Something went wrong. Please try again.",
                                   name=name, email=email)

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        return handle_login()
    return render_template("login.html")


@app.route("/terms")
def terms():
    return render_template("terms.html")


@app.route("/privacy")
def privacy():
    return render_template("privacy.html")


# ------------------------------------------------------------------ #
# Placeholder routes — students will implement these                  #
# ------------------------------------------------------------------ #

@app.route("/logout", methods=["POST"])
def logout():
    user_id = session.get("user_id")
    if user_id:
        try:
            db     = get_db()
            cursor = db.cursor()
            cursor.execute("UPDATE users SET signed_in = 0 WHERE id = %s", (user_id,))
            db.commit()
            cursor.close()
            db.close()
        except Exception:
            log.exception("Logout DB error for user_id: %s", user_id)

    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("landing"))


@app.route("/profile")
def profile():
    return "Profile page — coming in Step 4"


@app.route("/expenses/add", methods=["GET", "POST"])
def add_expense():
    return "Add expense — coming in Step 7"


@app.route("/expenses/<int:id>/edit", methods=["GET", "POST"])
def edit_expense(id):
    return "Edit expense — coming in Step 8"


@app.route("/expenses/<int:id>/delete", methods=["POST"])
def delete_expense(id):
    return "Delete expense — coming in Step 9"


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1", port=5001)
