"""Synthetic sample: elliptic-curve keys, signatures and key exchange."""
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives import hashes
import ecdsa
import nacl.signing
import nacl.public


def p256_key():
    return ec.generate_private_key(ec.SECP256R1())  # EXPECT: ECC keygen


def sign_p384(key, data):
    return key.sign(data, ec.ECDSA(hashes.SHA384()))  # EXPECT: ECC sign


def ed_key():
    return ed25519.Ed25519PrivateKey.generate()  # EXPECT: ECC keygen


def dh_secret(priv, peer_pub):
    return priv.exchange(ec.ECDH(), peer_pub)  # EXPECT: ECC key agreement


def x_key():
    return x25519.X25519PrivateKey.generate()  # EXPECT: ECC keygen


def old_ecdsa():
    return ecdsa.SigningKey.generate(curve=ecdsa.NIST256p)  # EXPECT: ECC keygen


def nacl_sign():
    return nacl.signing.SigningKey.generate()  # EXPECT: ECC keygen


def nacl_box():
    return nacl.public.PrivateKey.generate()  # EXPECT: ECC keygen
