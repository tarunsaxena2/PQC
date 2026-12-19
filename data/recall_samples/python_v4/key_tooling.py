"""Final held-out sample v4: key management scripts that call other programs and libraries."""
import subprocess

import gnupg
from Crypto.Hash import SHA256
from Crypto.PublicKey import DSA, ECC
from Crypto.Signature import DSS
from jwcrypto import jwk


def make_openssl_key(path):
    subprocess.run(["openssl", "genrsa", "-out", path, "2048"], check=True)  # EXPECT: RSA keygen


def make_ssh_key(path):
    subprocess.check_call(["ssh-keygen", "-t", "ed25519", "-f", path])  # EXPECT: ECC keygen


def make_gpg_key(gpg):
    spec = gpg.gen_key_input(key_type="RSA", key_length=4096)  # EXPECT: RSA keygen
    return gpg.gen_key(spec)


def make_jwk():
    return jwk.JWK.generate(kty="RSA", size=2048)  # EXPECT: RSA keygen


def dsa_key():
    return DSA.generate(2048)  # EXPECT: DSA keygen


def sign_with_dss(key, data):
    signer = DSS.new(key, "fips-186-3")  # EXPECT: ECC sign
    return signer.sign(SHA256.new(data))


def load_ec_key(pem):
    return ECC.import_key(pem)  # EXPECT: ECC key load


def rsa_by_hand(c, d, n):
    return pow(c, d, n)  # EXPECT: RSA decrypt
