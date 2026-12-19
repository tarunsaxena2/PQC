"""Held-out sample v2: legacy symmetric ciphers (PyCryptodome and cryptography)."""
from Crypto.Cipher import ARC4, DES, DES3, Blowfish, AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def three_des(key, iv):
    return DES3.new(key, DES3.MODE_CBC, iv)  # EXPECT: 3DES


def blowfish(key):
    return Blowfish.new(key, Blowfish.MODE_CBC)  # EXPECT: Blowfish


def arcfour(key):
    return ARC4.new(key)  # EXPECT: RC4


def single_des(key):
    return DES.new(key, DES.MODE_CBC)  # EXPECT: DES


def crypto_triple(key, iv):
    return Cipher(algorithms.TripleDES(key), modes.CBC(iv))  # EXPECT: 3DES


def crypto_arc4(key):
    return Cipher(algorithms.ARC4(key), mode=None)  # EXPECT: RC4


def crypto_blowfish(key, iv):
    return Cipher(algorithms.Blowfish(key), modes.CBC(iv))  # EXPECT: Blowfish


def aes_cbc(key, iv):
    return Cipher(algorithms.AES(key), modes.CBC(iv))  # EXPECT: AES


def aes_pycryptodome(key, nonce):
    return AES.new(key, AES.MODE_GCM, nonce=nonce)  # EXPECT: AES
