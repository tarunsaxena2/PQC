"""Held-out sample v2: MD5 and SHA-1 through different spellings."""
import hashlib
import hashlib as hl
import hmac
from hashlib import md5
from Crypto.Hash import MD5


def single_quotes(data):
    return hashlib.new('md5', data).hexdigest()  # EXPECT: MD5


def capital_name(data):
    return hashlib.new("SHA1", data).hexdigest()  # EXPECT: SHA1


def alias_import(data):
    return hl.sha1(data).hexdigest()  # EXPECT: SHA1


def from_import(data):
    return md5(data).hexdigest()  # EXPECT: MD5


def hmac_function(key, data):
    return hmac.new(key, data, hashlib.sha1).digest()  # EXPECT: SHA1


def hmac_by_name(key, data):
    return hmac.new(key, data, digestmod="sha1").hexdigest()  # EXPECT: SHA1


def pycryptodome_md5(data):
    return MD5.new(data).hexdigest()  # EXPECT: MD5


def pbkdf_sha1(password, salt):
    return hashlib.pbkdf2_hmac("sha1", password, salt, 100000)  # EXPECT: SHA1
