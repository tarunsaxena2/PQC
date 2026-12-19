"""Final held-out sample v3: other libraries (pyOpenSSL, M2Crypto, paramiko) and call shapes."""
from OpenSSL import crypto
from M2Crypto import RSA as M2RSA
import paramiko


def new_pkey():
    key = crypto.PKey()
    key.generate_key(crypto.TYPE_RSA, 2048)  # EXPECT: RSA keygen
    return key


def sign_payload(pkey, data):
    return crypto.sign(pkey, data, "sha256")  # EXPECT: RSA sign


def m2_generate():
    return M2RSA.gen_key(2048, 65537)  # EXPECT: RSA keygen


def ssh_rsa_key():
    return paramiko.RSAKey.generate(4096)  # EXPECT: RSA keygen


def ssh_ecdsa_key():
    return paramiko.ECDSAKey.generate()  # EXPECT: ECC keygen


def ssh_ed25519_load(path):
    return paramiko.Ed25519Key.from_private_key_file(path)  # EXPECT: ECC key load
