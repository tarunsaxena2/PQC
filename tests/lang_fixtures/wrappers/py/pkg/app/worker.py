from pkg.utils.crypto_helpers import encrypt_blob as enc


def run(key, data):
    return enc(key, data)
