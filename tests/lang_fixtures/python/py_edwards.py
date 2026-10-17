from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

signing_key = Ed25519PrivateKey.generate()
exchange_key = X25519PrivateKey.generate()
