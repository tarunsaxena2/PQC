"""Held-out sample v2: JWT signing with PyJWT and python-jose, other algorithm names and quoting."""
import jwt
from jose import jws


def ps256(payload, key):
    return jwt.encode(payload, key, algorithm="PS256")  # EXPECT: RSA sign


def es384(payload, key):
    return jwt.encode(payload, key, algorithm='ES384')  # EXPECT: ECC sign


def rs_decode(token, pub):
    return jwt.decode(token, pub, algorithms=["RS512"])  # EXPECT: RSA verify


def eddsa(payload, key):
    return jwt.encode(payload, key, algorithm="EdDSA")  # EXPECT: ECC sign


def jose_sign(payload, key):
    return jws.sign(payload, key, algorithm="RS256")  # EXPECT: RSA sign
