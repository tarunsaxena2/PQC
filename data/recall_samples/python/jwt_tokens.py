"""Synthetic sample: JWT signing with asymmetric algorithms."""
import jwt


def make_token(payload, private_pem):
    return jwt.encode(payload, private_pem, algorithm="RS256")  # EXPECT: RSA sign


def make_es_token(payload, private_pem):
    return jwt.encode(payload, private_pem, algorithm="ES256")  # EXPECT: ECC sign


def check(token, public_pem):
    return jwt.decode(token, public_pem, algorithms=["RS256", "ES256"])  # EXPECT: RSA verify
