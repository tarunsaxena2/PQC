from Crypto.Cipher import AES
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def ecb(key):
    return AES.new(key, AES.MODE_ECB)


def aead(key):
    return AESGCM(key)


def fernet():
    return Fernet(Fernet.generate_key())
