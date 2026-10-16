"""Demo file for the scanner: legacy key handling (weak on purpose)."""
import hashlib
import random

from Crypto.PublicKey import RSA as R

KEY_BITS = 1024


def new_server_key():
    # 1024-bit RSA, reached through an import alias
    return R.generate(KEY_BITS)


def fingerprint(data):
    return hashlib.md5(data).hexdigest()


def session_token():
    return random.randint(0, 10 ** 9)
