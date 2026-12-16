"""Synthetic sample for the recall measurement: RSA in several libraries."""
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import rsa as pyrsa


def make_server_key():
    return RSA.generate(2048)  # EXPECT: RSA keygen


def make_client_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # EXPECT: RSA keygen


def encrypt_for(pub_pem, data):
    cipher = PKCS1_OAEP.new(RSA.import_key(pub_pem))  # EXPECT: RSA encrypt
    return cipher.encrypt(data)


def sign(priv, digest):
    return priv.sign(digest, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())  # EXPECT: RSA sign


def sign_old(key, message):
    h = SHA256.new(message)
    return pkcs1_15.new(key).sign(h)  # EXPECT: RSA sign


def small_keys():
    (pub, priv) = pyrsa.newkeys(1024)  # EXPECT: RSA keygen
    return pub, priv


def textbook_decrypt(c, d, n):
    return pow(c, d, n)  # EXPECT: RSA decrypt
