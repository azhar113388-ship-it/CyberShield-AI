"""Account system for CyberShield AI (sign-up, login, guest mode, delete account).

Design goals: free, no external database, minimal personal data.

* Storage: a local SQLite file (`data/users.db`, git-ignored). Only the username,
  an optional e-mail, a salted password hash and the creation time are stored.
* Passwords are NEVER stored in plain text: PBKDF2-HMAC-SHA256, per-user random
  salt, 240,000 iterations, constant-time comparison.
* Analysis content (messages, URLs, e-mails) is never written to the database.
* Login attempts are throttled per browser session.

Note: Streamlit Community Cloud has an ephemeral disk, so accounts may be reset
when the app restarts. See README -> "Accounts and persistence".
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Optional

import streamlit as st

DB_PATH = Path(os.environ.get("CYBERSHIELD_DB", Path(__file__).resolve().parent.parent / "data" / "users.db"))
PBKDF2_ITERATIONS = 240_000
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,24}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")


# ---------------------------------------------------------------- database

def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               username TEXT NOT NULL UNIQUE COLLATE NOCASE,
               email TEXT,
               salt BLOB NOT NULL,
               password_hash BLOB NOT NULL,
               created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
           )"""
    )
    return conn


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)


# ---------------------------------------------------------------- validation

def password_strength(password: str) -> tuple[int, str]:
    """Return (score 0-4, label). Used for the live strength hint."""
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if re.search(r"[a-z]", password) and re.search(r"[A-Z]", password):
        score += 1
    if re.search(r"\d", password) and re.search(r"[^A-Za-z0-9]", password):
        score += 1
    common = {"password", "12345678", "qwerty", "letmein", "admin", "iloveyou", "welcome"}
    if password.lower() in common or any(c in password.lower() for c in ("password", "qwerty", "123456")):
        score = min(score, 1)
    return score, ["Very weak", "Weak", "Fair", "Good", "Strong"][score]


def validate_signup(username: str, email: str, password: str, confirm: str) -> Optional[str]:
    """Return an error message, or None when the input is acceptable."""
    if not USERNAME_RE.match(username or ""):
        return "Username must be 3-24 characters: letters, numbers, dot, dash or underscore."
    if email and not EMAIL_RE.match(email):
        return "That e-mail address does not look valid (or leave it empty - it is optional)."
    if len(password or "") < 8:
        return "Password must be at least 8 characters long."
    if password_strength(password)[0] < 2:
        return "That password is too easy to guess. Add length, mixed case, numbers or symbols."
    if password != confirm:
        return "The two passwords do not match."
    if username.lower() in password.lower():
        return "Your password should not contain your username."
    return None


# ---------------------------------------------------------------- operations

def create_user(username: str, email: str, password: str, confirm: str) -> tuple[bool, str]:
    username, email = (username or "").strip(), (email or "").strip()
    error = validate_signup(username, email, password, confirm)
    if error:
        return False, error
    salt = secrets.token_bytes(16)
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO users (username, email, salt, password_hash) VALUES (?, ?, ?, ?)",
                (username, email or None, salt, _hash_password(password, salt)),
            )
    except sqlite3.IntegrityError:
        return False, "That username is already taken. Please choose another."
    except sqlite3.Error:
        return False, "Could not create the account because of a storage error. Try again."
    return True, "Account created! You can now log in."


def verify_user(username: str, password: str) -> bool:
    try:
        with _connect() as conn:
            row = conn.execute(
                "SELECT salt, password_hash FROM users WHERE username = ?", ((username or "").strip(),)
            ).fetchone()
    except sqlite3.Error:
        return False
    # Always hash, even for unknown users, so timing does not reveal valid names.
    salt = row[0] if row else b"\x00" * 16
    expected = row[1] if row else b"\x00" * 32
    candidate = _hash_password(password or "", salt)
    return bool(row) and hmac.compare_digest(candidate, expected)


def get_username(username: str) -> Optional[str]:
    """Return the username with the capitalisation used at sign-up."""
    try:
        with _connect() as conn:
            row = conn.execute("SELECT username FROM users WHERE username = ?", (username.strip(),)).fetchone()
        return row[0] if row else None
    except sqlite3.Error:
        return None


def delete_user(username: str, password: str) -> tuple[bool, str]:
    if not verify_user(username, password):
        return False, "Password is incorrect. Account was not deleted."
    try:
        with _connect() as conn:
            conn.execute("DELETE FROM users WHERE username = ?", (username,))
    except sqlite3.Error:
        return False, "Could not delete the account because of a storage error."
    return True, "Your account has been permanently deleted."


# ---------------------------------------------------------------- session helpers

def current_user() -> Optional[str]:
    return st.session_state.get("auth_user")


def is_guest() -> bool:
    return bool(st.session_state.get("auth_guest"))


def is_authenticated() -> bool:
    return current_user() is not None or is_guest()


def display_name() -> str:
    return current_user() or "Guest"


def login_session(username: str) -> None:
    st.session_state["auth_user"] = username
    st.session_state["auth_guest"] = False
    st.session_state["login_failures"] = 0
    st.session_state.pop("login_locked_until", None)


def guest_session() -> None:
    st.session_state["auth_user"] = None
    st.session_state["auth_guest"] = True


def logout() -> None:
    """Clear login AND all analysis data from this browser session."""
    for key in list(st.session_state.keys()):
        del st.session_state[key]


def _locked_seconds() -> int:
    until = st.session_state.get("login_locked_until", 0)
    return max(0, int(until - time.time()))


def attempt_login(username: str, password: str) -> tuple[bool, str]:
    wait = _locked_seconds()
    if wait:
        return False, f"Too many failed attempts. Please wait {wait} seconds."
    if not (username or "").strip() or not password:
        return False, "Enter both your username and password."
    if verify_user(username, password):
        real_name = get_username(username) or username.strip()
        login_session(real_name)
        return True, "Welcome back!"
    failures = st.session_state.get("login_failures", 0) + 1
    st.session_state["login_failures"] = failures
    if failures >= MAX_FAILED_ATTEMPTS:
        st.session_state["login_locked_until"] = time.time() + LOCKOUT_SECONDS
        st.session_state["login_failures"] = 0
        return False, f"Too many failed attempts. Login is locked for {LOCKOUT_SECONDS} seconds."
    return False, "Incorrect username or password."
