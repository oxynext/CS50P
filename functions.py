import re
import os
import secrets
import string
import hashlib
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Some insecure and mostly repeated patterns which should not be accepted as a password
COMMON_PATTERNS = (
    r"1234",
    r"password",
    r"qwerty",
    r"admin",
    r"letmein",
    r"(.)\1{2,}",  # 3 or more repeated consecutive characters (e.g., 'aaa')
)

PBKDF2_ITERATIONS = 390_000

def password_strength(password):
    if not password:
        return {
            "score": 0,
            "label": "Weak",
            "feedback": ["Password cannot be empty."]
        }

    feedback = [] # List of advices to make password better
    pool_size = 0 # Size of the sum of entire char sets used in password. e.g., [A-Z] => pool_size += 26
    score = 0 # Out of 100 for password strength

    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))

    if has_lower:
        pool_size += 26
        score += 15
    else:
        feedback.append("Add lowercase letters.")

    if has_upper:
        pool_size += 26
        score += 15
    else:
        feedback.append("Add uppercase letters.")

    if has_digit:
        pool_size += 10
        score += 15
    else:
        feedback.append("Add numbers.")

    if has_symbol:
        pool_size += 32
        score += 15
    else:
        feedback.append("Add special symbols (e.g. !@#$%).")

    length = len(password)
    if length >= 16:
        score += 40
    elif length >= 12:
        score += 30
    elif length >= 8:
        score += 15
        feedback.append("Use at least 12 characters for stronger security.")
    else:
        score += 5
        feedback.append("Password is too short (minimum 8 characters recommended).")

    for pattern in COMMON_PATTERNS:
        if re.search(pattern, password, re.IGNORECASE):
            score -= 15
            feedback.append("Avoid common words, sequences, or repeated characters.")
            break

    score = max(0, min(100, score))

    if score >= 85:
        label = "Very Strong"
    elif score >= 65:
        label = "Strong"
    elif score >= 40:
        label = "Fair"
    else:
        label = "Weak"

    return {
        "score": score,
        "label": label,
        "feedback": feedback,
    }

def generate_salt(length = 16):
    return os.urandom(length)

def derive_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


def hash_master_password(master_password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        master_password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS
    )


def encrypt_password(plain_text, key):
    fernet = Fernet(key)
    return fernet.encrypt(plain_text.encode("utf-8")).decode("utf-8")


def decrypt_password(token, key):
    fernet = Fernet(key)
    if isinstance(token, str):
        token = token.encode("utf-8")
    return fernet.decrypt(token).decode("utf-8")


def generate_password(length=16, use_upper=True, use_digits=True, use_symbols=True):
    pools = [string.ascii_lowercase]
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(string.punctuation)

    if length < len(pools):
        raise ValueError(f"Password length must be at least {len(pools)}.")

    chars = [secrets.choice(pool) for pool in pools]
    alphabet = "".join(pools)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)
