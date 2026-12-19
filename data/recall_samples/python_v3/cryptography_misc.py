"""Final held-out sample v3: cryptography-package calls in other shapes."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography import x509


def load_private(pem):
    return serialization.load_pem_private_key(pem, password=None)  # EXPECT: key load


def rsa_numbers(n, e):
    return rsa.RSAPublicNumbers(e, n).public_key()  # EXPECT: RSA key load


def ec_numbers(x, y):
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()  # EXPECT: ECC key load


def dsa_params():
    return dsa.generate_parameters(key_size=2048)  # EXPECT: DSA keygen


def dh_params():
    return dh.generate_parameters(generator=2, key_size=2048)  # EXPECT: DH keygen


def cert_sign(builder, key):
    return builder.sign(key, hashes.SHA256())  # EXPECT: signature (certificate)


def aes_ctr(key, nonce):
    return Cipher(algorithms.AES(key), modes.CTR(nonce))  # EXPECT: AES


def cast5(key, iv):
    return Cipher(algorithms.CAST5(key), modes.CBC(iv))  # EXPECT: weak cipher


def camellia(key, iv):
    return Cipher(algorithms.Camellia(key), modes.CBC(iv))  # EXPECT: symmetric cipher
