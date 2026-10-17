from Crypto.Cipher import AES
from cryptography.fernet import Fernet

KEY = b"0123456789abcdef"


def literal_key_and_iv():
    return AES.new(b"0123456789abcdef", AES.MODE_CBC, iv=b"0000000000000000")


def constant_key(iv):
    return AES.new(KEY, AES.MODE_CBC, iv=iv)


def fernet_literal():
    return Fernet(b"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")


def fine(key, iv):
    return AES.new(key, AES.MODE_CBC, iv=iv)


def fine_local(iv):
    key = open("key.bin", "rb").read()
    return AES.new(key, AES.MODE_CBC, iv=iv)
