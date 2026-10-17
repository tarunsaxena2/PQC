from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
import ecdsa


def make():
    return ec.generate_private_key(ec.SECP256R1())


def sign_it(key, data):
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def agree(key, peer_pub):
    return key.exchange(ec.ECDH(), peer_pub)


sk = ecdsa.SigningKey.generate()
vk = ecdsa.VerifyingKey.from_string(b"")
