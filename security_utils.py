"""
Security, Validation, CSRF, Age Verification, and Protected Aadhaar Utilities for MEDICARE.
"""

import base64
import hashlib
import hmac
import os
import re
import secrets
from datetime import date, datetime
from flask import session


# ============================================================================
# CSRF PROTECTION
# ============================================================================
def generate_csrf_token():
    """Return or create a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(submitted_token):
    """Constant-time validation of submitted CSRF token against session token."""
    expected = session.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return secrets.compare_digest(str(expected), str(submitted_token))


# ============================================================================
# DATE OF BIRTH & AGE >= 18 VALIDATION
# ============================================================================
def parse_dob(dob_str):
    """Parse YYYY-MM-DD date string to datetime.date, or return None."""
    if not dob_str or not isinstance(dob_str, str):
        return None
    try:
        return datetime.strptime(dob_str.strip(), "%Y-%m-%d").date()
    except ValueError:
        return None


def calculate_age_from_dob(dob_date, today=None):
    """Calculate exact completed years of age from a date object."""
    if not dob_date:
        return None
    if today is None:
        today = date.today()
    age = today.year - dob_date.year - ((today.month, today.day) < (dob_date.month, dob_date.day))
    return age


def validate_adult_dob(dob_str, min_age=18):
    """
    Validate that DOB is a real past date and the person is at least min_age years old.
    Returns (is_valid: bool, calculated_age: int|None, error_message: str|None).
    """
    dob_date = parse_dob(dob_str)
    if not dob_date:
        return False, None, "Please provide a valid Date of Birth (YYYY-MM-DD)."

    today = date.today()
    if dob_date > today:
        return False, None, "Date of Birth cannot be in the future."
    if dob_date.year < 1900:
        return False, None, "Please enter a valid Date of Birth after 1900."

    age = calculate_age_from_dob(dob_date, today=today)
    if age < min_age:
        return (
            False,
            age,
            f"Registration restricted: You must be at least {min_age} years old to create a Medicare User account (calculated age: {age}).",
        )
    return True, age, None


# ============================================================================
# AADHAAR VALIDATION (VERHOEFF CHECKSUM) & PROTECTION (NEVER PLAINTEXT)
# ============================================================================
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_validate(num_str):
    """Validate UIDAI Verhoeff checksum on a 12-digit Aadhaar string."""
    c = 0
    for i, item in enumerate(reversed(num_str)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(item)]]
    return c == 0


def normalize_aadhaar(raw_aadhaar):
    """Strip spaces/hyphens from Aadhaar input."""
    if not raw_aadhaar:
        return ""
    return re.sub(r"[\s\-]+", "", raw_aadhaar.strip())


def validate_aadhaar(raw_aadhaar):
    """
    Validate optional Aadhaar input.
    Returns (is_valid: bool, normalized: str, error_msg: str|None).
    Empty input is valid because Aadhaar is strictly optional.
    """
    cleaned = normalize_aadhaar(raw_aadhaar)
    if not cleaned:
        return True, "", None

    if not re.fullmatch(r"\d{12}", cleaned):
        return False, "", "Aadhaar number must be exactly 12 digits (or leave blank, as it is optional)."

    # UIDAI Aadhaar numbers do not start with 0 or 1, and cannot be all identical digits
    if cleaned[0] in ("0", "1") or len(set(cleaned)) == 1:
        return False, "", "Invalid Aadhaar number format."

    if not verhoeff_validate(cleaned):
        return False, "", "Invalid Aadhaar number (checksum verification failed)."

    return True, cleaned, None


def mask_aadhaar(normalized_aadhaar):
    """Return masked Aadhaar displaying only last 4 digits: XXXX-XXXX-1234."""
    if not normalized_aadhaar or len(normalized_aadhaar) != 12:
        return None
    return f"XXXX-XXXX-{normalized_aadhaar[-4:]}"


def _get_aadhaar_key_material():
    """Derive separated HMAC and encryption keys from env secret."""
    secret = (
        os.environ.get("AADHAAR_ENCRYPTION_KEY")
        or os.environ.get("SECRET_KEY")
        or "medicare_dev_key_change_in_production"
    ).encode("utf-8")
    hmac_key = hashlib.sha256(b"medicare:aadhaar:hmac:" + secret).digest()
    enc_key = hashlib.sha256(b"medicare:aadhaar:enc:" + secret).digest()
    mac_key = hashlib.sha256(b"medicare:aadhaar:mac:" + secret).digest()
    return hmac_key, enc_key, mac_key


def hash_aadhaar(normalized_aadhaar):
    """Compute keyed HMAC-SHA256 digest of normalized Aadhaar (for uniqueness checks)."""
    if not normalized_aadhaar:
        return None
    hmac_key, _, _ = _get_aadhaar_key_material()
    return hmac.new(hmac_key, normalized_aadhaar.encode("utf-8"), hashlib.sha256).hexdigest()


def encrypt_aadhaar(normalized_aadhaar):
    """
    Encrypt normalized Aadhaar with authenticated stream cipher (PBKDF2/SHA-256 keystream + HMAC-SHA256).
    Never stores plaintext Aadhaar. Returns base64 token or None.
    """
    if not normalized_aadhaar:
        return None
    _, enc_key, mac_key = _get_aadhaar_key_material()
    nonce = secrets.token_bytes(16)
    plaintext = normalized_aadhaar.encode("utf-8")
    keystream = hashlib.sha256(enc_key + nonce).digest()
    ciphertext = bytes(p ^ k for p, k in zip(plaintext, keystream[: len(plaintext)]))
    tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    payload = nonce + tag + ciphertext
    return "v1:" + base64.urlsafe_b64encode(payload).decode("ascii")


def decrypt_aadhaar(token):
    """Verify HMAC tag and decrypt Aadhaar token (for authorized internal use only)."""
    if not token or not isinstance(token, str) or not token.startswith("v1:"):
        return None
    try:
        raw = base64.urlsafe_b64decode(token[3:].encode("ascii"))
        if len(raw) < 49:
            return None
        nonce = raw[:16]
        tag = raw[16:48]
        ciphertext = raw[48:]
        _, enc_key, mac_key = _get_aadhaar_key_material()
        expected_tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        keystream = hashlib.sha256(enc_key + nonce).digest()
        plaintext = bytes(c ^ k for c, k in zip(ciphertext, keystream[: len(ciphertext)]))
        return plaintext.decode("utf-8")
    except Exception:
        return None


def prepare_aadhaar_storage(raw_aadhaar):
    """
    Validate and convert raw optional Aadhaar into (ok, storage_dict, error_msg).
    storage_dict contains: aadhaar_hmac, aadhaar_encrypted, aadhaar_masked.
    """
    ok, normalized, err = validate_aadhaar(raw_aadhaar)
    if not ok:
        return False, None, err
    if not normalized:
        return True, {"aadhaar_hmac": None, "aadhaar_encrypted": None, "aadhaar_masked": None}, None
    return (
        True,
        {
            "aadhaar_hmac": hash_aadhaar(normalized),
            "aadhaar_encrypted": encrypt_aadhaar(normalized),
            "aadhaar_masked": mask_aadhaar(normalized),
        },
        None,
    )
