"""Held-out sample v2: elliptic-curve code through ecdsa, PyNaCl, cryptography and PyCryptodome."""
import ecdsa
import nacl.public
import nacl.signing
from Crypto.PublicKey import ECC
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519


def ecdsa_from_pem(pem):
    return ecdsa.SigningKey.from_pem(pem)  # EXPECT: ECC key load


def ecdsa_verify(pub, sig, msg):
    vk = ecdsa.VerifyingKey.from_string(pub, curve=ecdsa.SECP256k1)  # EXPECT: ECC verify
    return vk.verify(sig, msg)


def nacl_seeded(seed):
    return nacl.signing.SigningKey(seed)  # EXPECT: ECC sign key


def nacl_verify(vk_bytes, signed):
    return nacl.signing.VerifyKey(vk_bytes).verify(signed)  # EXPECT: ECC verify


def nacl_box(sk, pk):
    return nacl.public.Box(sk, pk)  # EXPECT: ECC key agreement


def pycryptodome_ecc_import(pem):
    return ECC.import_key(pem)  # EXPECT: ECC key load


def ed25519_generate():
    return ed25519.Ed25519PrivateKey.generate()  # EXPECT: ECC keygen


def x25519_exchange(priv, peer_bytes):
    return priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer_bytes))  # EXPECT: ECC key agreement


def p384_key():
    return ec.generate_private_key(ec.SECP384R1())  # EXPECT: ECC keygen
