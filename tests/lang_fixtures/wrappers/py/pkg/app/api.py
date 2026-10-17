from pkg.utils import crypto_helpers


def new_session():
    return crypto_helpers.make_key()
