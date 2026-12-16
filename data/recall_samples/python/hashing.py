"""Synthetic sample: weak and broken hash functions."""
import hashlib
from Crypto.Hash import SHA1, MD5


def checksum_sha1(data):
    return hashlib.sha1(data).hexdigest()  # EXPECT: SHA1


def checksum_md5(data):
    return hashlib.md5(data).hexdigest()  # EXPECT: MD5


def by_name(data):
    return hashlib.new("sha1", data).hexdigest()  # EXPECT: SHA1


def old_pycrypto(data):
    return MD5.new(data).hexdigest()  # EXPECT: MD5


def old_pycrypto_sha(data):
    return SHA1.new(data).hexdigest()  # EXPECT: SHA1


def password_hash(password):
    return hashlib.sha256(password.encode()).hexdigest()  # EXPECT: SHA256
