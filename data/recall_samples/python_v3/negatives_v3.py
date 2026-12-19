"""Must give no findings."""
import hashlib
import secrets


def token():
    return secrets.token_hex(16)


def block_cipher_names():
    return ["design", "describe", "prod_des", "arc4_docs"]


def rsa_path(base):
    return base + "/rsa_service/readme.txt"
