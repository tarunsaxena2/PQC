"""Synthetic sample: classic Diffie-Hellman and DSA."""
from cryptography.hazmat.primitives.asymmetric import dh, dsa


def params():
    return dh.generate_parameters(generator=2, key_size=2048)  # EXPECT: DH keygen


def dsa_key():
    return dsa.generate_private_key(key_size=2048)  # EXPECT: DSA keygen


def shared(g, x, p):
    return pow(g, x, p)  # EXPECT: DH key agreement
