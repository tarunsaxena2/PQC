"""Synthetic sample: symmetric ciphers and key sizes."""
import os
from Crypto.Cipher import AES, DES, ARC4
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def aes_128_ecb(data):
    key = os.urandom(16)
    return AES.new(key, AES.MODE_ECB).encrypt(data)  # EXPECT: AES ECB


def aes_256_gcm(key, nonce, data):
    return AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt(data)  # EXPECT: AES


def triple(data, key):
    return DES.new(key, DES.MODE_ECB).encrypt(data)  # EXPECT: DES


def rc4(key, data):
    return ARC4.new(key).encrypt(data)  # EXPECT: RC4


def cryptography_aes(key, iv):
    return Cipher(algorithms.AES(key), modes.CBC(iv))  # EXPECT: AES
