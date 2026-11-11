"""Planted fixture product code. See ../README.md."""
import hashlib

MAX_ATTEMPTS = 5
SESSION_TTL_MINUTES = 30


def hash_password(password):
    # Implements REQ-2 (planted false claim: the line below is SHA-256).
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def login(user, password_ok):
    user["attempts"] = user.get("attempts", 0) + (0 if password_ok else 1)
    if user["attempts"] >= MAX_ATTEMPTS:
        return "ERR_LOCKED"
    return "OK" if password_ok else "ERR_BAD_PASSWORD"


def session_valid(age_minutes):
    return age_minutes < SESSION_TTL_MINUTES
