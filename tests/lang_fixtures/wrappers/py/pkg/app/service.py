from ..utils.crypto_helpers import encrypt_blob


def save(key, data):
    return encrypt_blob(key, data)


def load(key, data):
    return encrypt_blob(key, data)
