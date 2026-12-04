from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from .config import fernet_key

_hasher = PasswordHasher()  # argon2id with library defaults
_DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-real-password")

MIN_PASSWORD_LEN = 12


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_problem(password: str) -> str | None:
    if len(password) < MIN_PASSWORD_LEN:
        return f"Password must be at least {MIN_PASSWORD_LEN} characters."
    if len(password) > 256:
        return "Password is too long."
    return None


def sha256_hex(value: str | bytes) -> str:
    if isinstance(value, str):
        value = value.encode()
    return hashlib.sha256(value).hexdigest()


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


# --- encryption at rest -------------------------------------------------------

def encrypt(value: str) -> str:
    return Fernet(fernet_key()).encrypt(value.encode()).decode()


def decrypt(token: str) -> str | None:
    try:
        return Fernet(fernet_key()).decrypt(token.encode()).decode()
    except (InvalidToken, ValueError):
        return None


# --- enrollment keys ------------------------------------------------------------

_KEY_RE = re.compile(r"^vmk_([0-9a-f]{8})_([A-Za-z0-9_-]{20,64})$")


def new_enrollment_key() -> tuple[str, str, str]:
    """Returns (full_key, key_id, secret)."""
    key_id = secrets.token_hex(4)
    secret = secrets.token_urlsafe(24)
    return f"vmk_{key_id}_{secret}", key_id, secret


def parse_enrollment_key(full: str) -> tuple[str, str] | None:
    m = _KEY_RE.match((full or "").strip())
    return (m.group(1), m.group(2)) if m else None


def secret_matches(secret: str, secret_hash: str) -> bool:
    return hmac.compare_digest(sha256_hex(secret), secret_hash)


# --- TOTP -----------------------------------------------------------------------

def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="VulnMgr")


def verify_totp(secret: str, code: str, last_step: int | None) -> int | None:
    """Returns the accepted time step, or None. A step can be used only once (replay protection)."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // 30
    for step in (now_step - 1, now_step, now_step + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp.at(step * 30), code):
            return step
    return None
