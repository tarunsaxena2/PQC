from Crypto.PublicKey import RSA as R
import rsa


def server_key():
    return R.generate(2048)


def legacy_key():
    (pub, priv) = rsa.newkeys(1024)
    return pub, priv
