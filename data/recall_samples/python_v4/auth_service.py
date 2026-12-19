"""Final held-out sample v4 (written last, never tuned on): code shaped like a small web service."""
import hashlib
import hmac
import uuid

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from Crypto.Cipher import AES
from Crypto.Hash import SHA1
from Crypto.Protocol.KDF import PBKDF2

SECRET = b"not-a-real-secret"


def legacy_password_hash(password):
    return hashlib.sha1(password.encode()).hexdigest()  # EXPECT: SHA1


def fingerprint(data):
    digest = hashes.Hash(hashes.SHA1())  # EXPECT: SHA1
    digest.update(data)
    return digest.finalize()


def stretch_with_cryptography(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=salt, iterations=1000)  # EXPECT: SHA1
    return kdf.derive(password)


def stretch_with_pycryptodome(password, salt):
    return PBKDF2(password, salt, 32, count=1000, hmac_hash_module=SHA1)  # EXPECT: SHA1


def sign_message(msg):
    return hmac.new(SECRET, msg, "MD5").hexdigest()  # EXPECT: MD5


def deterministic_id(name):
    return uuid.uuid5(uuid.NAMESPACE_DNS, name)  # EXPECT: SHA1


def new_session_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # EXPECT: RSA keygen


def issue_token(claims, private_key):
    return jwt.encode(claims, private_key, algorithm="RS256")  # EXPECT: RSA sign


def encrypt_cookie(key, iv, data):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(data)  # EXPECT: AES


def old_padding(key, data):
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())  # EXPECT: RSA sign
