"""Final held-out sample v3: JWT written in ways the first sets did not use."""
import jwt
from authlib.jose import jwt as authlib_jwt

ALG = "RS256"


def positional_algorithm(payload, key):
    return jwt.encode(payload, key, "RS256")  # EXPECT: RSA sign


def constant_algorithm(payload, key):
    return jwt.encode(payload, key, algorithm=ALG)  # EXPECT: RSA sign


def authlib_header(payload, key):
    return authlib_jwt.encode({"alg": "ES256"}, payload, key)  # EXPECT: ECC sign


def class_based(payload, key):
    return jwt.PyJWT().encode(payload, key, algorithm="ES512")  # EXPECT: ECC sign


def dict_options(token, key):
    return jwt.decode(token, key, algorithms=["RS256"], options={"verify_exp": True})  # EXPECT: RSA verify
