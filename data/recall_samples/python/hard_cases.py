"""Synthetic sample: the cases a pattern scanner finds hard. They are in the ground truth on purpose."""
import hashlib
import importlib
from Crypto.PublicKey import RSA as R


def aliased_import():
    return R.generate(3072)  # EXPECT: RSA keygen (aliased import)


def dynamic_hash(data):
    name = "sha" + "1"
    return hashlib.new(name, data)  # EXPECT: SHA1 (name built at run time)


def by_getattr(data):
    return getattr(hashlib, "md5")(data)  # EXPECT: MD5 (getattr)


def lazy_module():
    mod = importlib.import_module("Crypto.PublicKey.RSA")
    return mod.generate(2048)  # EXPECT: RSA keygen (module loaded by name)
