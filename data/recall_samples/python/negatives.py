"""Synthetic sample with NO expected findings: random tokens, constant-time compare, BLAKE2. Used to check false positives.

(An earlier draft also had Fernet here. Fernet is AES-128, which the scanner rightly reports, so it was a mistake in the
ground truth and was removed; the detector was not changed.)
"""
import secrets
import hmac
import hashlib


def token():
    return secrets.token_hex(16)


def safe_compare(a, b):
    return hmac.compare_digest(a, b)


def fingerprint(data):
    return hashlib.blake2b(data).hexdigest()
