import logging
import re

from flask import flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from database.db import get_db

log = logging.getLogger(__name__)

MAX_FAILED_ATTEMPTS = 3


def handle_login():
    """
    Handles GET and POST for /login.

    Rules enforced:
      1. Email must be a valid format.
      2. If credentials don't match → "Email and/or Password is invalid."
      3. Valid credentials → set signed_in=1, redirect to landing.
      4. Three consecutive wrong passwords for a valid email → block account.
      5. Valid credentials but account blocked → contact admin message.
      6. Sign-out handled in app.py /logout route (sets signed_in=0).
    """
    if request.method == "GET":
        return render_template("login.html")

    email    = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    # ── 1. Email format validation ────────────────────────────────────
    if not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', email):
        return render_template("login.html", error="Please enter a valid email address.")

    if not password:
        return render_template("login.html",
                               error="All fields are required.", email=email)

    db     = get_db()
    cursor = db.cursor()

    try:
        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()

        # User not found — keep error generic to avoid email enumeration
        if not user:
            return render_template("login.html",
                                   error="Email and/or Password is invalid.",
                                   email=email)

        password_valid = check_password_hash(user["password_hash"], password)

        # ── 2 & 4. Wrong password ─────────────────────────────────────
        if not password_valid:
            # If already blocked, show generic invalid — don't expose block status
            # to someone who can't prove they own the account.
            if user["blocked"]:
                return render_template("login.html",
                                       error="Email and/or Password is invalid.",
                                       email=email)

            new_attempts = user["failed_attempts"] + 1

            if new_attempts >= MAX_FAILED_ATTEMPTS:
                cursor.execute(
                    "UPDATE users SET failed_attempts = %s, blocked = 1 WHERE email = %s",
                    (new_attempts, email)
                )
                db.commit()
                log.warning("Account blocked after %d failed attempts: %s", new_attempts, email)
                return render_template(
                    "login.html",
                    error=("Your account has been blocked after too many failed sign-in attempts. "
                           "Please contact the Administrator to unblock your account."),
                    email=email
                )

            cursor.execute(
                "UPDATE users SET failed_attempts = %s WHERE email = %s",
                (new_attempts, email)
            )
            db.commit()
            remaining = MAX_FAILED_ATTEMPTS - new_attempts
            return render_template(
                "login.html",
                error=(f"Email and/or Password is invalid. "
                       f"{remaining} attempt(s) remaining before your account is blocked."),
                email=email
            )

        # ── 5. Correct password but account is blocked ────────────────
        if user["blocked"]:
            return render_template(
                "login.html",
                error=("Your account has been blocked. "
                       "Please contact the Administrator to unblock your account."),
                email=email
            )

        # ── 3. Successful login ───────────────────────────────────────
        cursor.execute(
            "UPDATE users SET signed_in = 1, failed_attempts = 0 WHERE email = %s",
            (email,)
        )
        db.commit()

        session["user_id"]    = user["id"]
        session["user_name"]  = user["name"]
        session["user_email"] = user["email"]

        log.info("User signed in: %s", email)
        flash(f"Welcome back, {user['name']}!", "success")
        return redirect(url_for("landing"))

    except Exception:
        log.exception("Login error for email: %s", email)
        return render_template("login.html",
                               error="Something went wrong. Please try again.",
                               email=email)
    finally:
        cursor.close()
        db.close()
