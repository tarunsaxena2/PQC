"""Held-out sample v2: RSA signatures and encryption through other libraries and spellings."""
import rsa
from Crypto.Cipher import PKCS1_v1_5
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15, pss


def sign_with_python_rsa(message, priv):
    return rsa.sign(message, priv, "SHA-256")  # EXPECT: RSA sign


def verify_with_python_rsa(message, sig, pub):
    return rsa.verify(message, sig, pub)  # EXPECT: RSA verify


def encrypt_with_python_rsa(message, pub):
    return rsa.encrypt(message, pub)  # EXPECT: RSA encrypt


def decrypt_with_python_rsa(blob, priv):
    return rsa.decrypt(blob, priv)  # EXPECT: RSA decrypt


def pycryptodome_sign(key_pem, data):
    key = RSA.import_key(key_pem)  # EXPECT: RSA key load
    digest = SHA256.new(data)
    return pkcs1_15.new(key).sign(digest)  # EXPECT: RSA sign


def pycryptodome_pss_verify(pub_pem, data, sig):
    verifier = pss.new(RSA.import_key(pub_pem))  # EXPECT: RSA verify
    return verifier.verify(SHA256.new(data), sig)


def old_v15_decrypt(key, blob):
    return PKCS1_v1_5.new(key).decrypt(blob, None)  # EXPECT: RSA decrypt
