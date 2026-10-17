from Crypto.Cipher import AES
from Crypto.PublicKey import RSA


def encrypt_blob(key, data):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


def make_key():
    return RSA.generate(2048)


def rotate(key, data):
    return encrypt_blob(key, data)
