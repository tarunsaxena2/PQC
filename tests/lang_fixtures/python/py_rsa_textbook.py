from Crypto.Util import number


def make_keys(bits=512):
    p = number.getPrime(bits)
    q = number.getPrime(bits)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 3
    d = pow(e, -1, phi)
    return (n, e), (n, d)


def encrypt(m, e, n):
    return pow(m, e, n)


def decrypt(c, d, n):
    return pow(c, d, n)


def sign(digest, d, n):
    return pow(digest, d, n)


def check(sig, e, n):
    return pow(sig, e, n)
