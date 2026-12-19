"""Final held-out sample v3: weak hashes through other spellings and libraries."""
import hashlib
from passlib.hash import md5_crypt, sha1_crypt
from werkzeug.security import generate_password_hash


def security_flag(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()  # EXPECT: MD5


def passlib_md5(password):
    return md5_crypt.hash(password)  # EXPECT: MD5


def passlib_sha1(password):
    return sha1_crypt.hash(password)  # EXPECT: SHA1


def werkzeug_sha1(password):
    return generate_password_hash(password, method="pbkdf2:sha1")  # EXPECT: SHA1


def new_with_variable(data):
    algo = "md5"
    return hashlib.new(algo, data)  # EXPECT: MD5


def hashlib_algorithms():
    return hashlib.algorithms_available & {"md5", "sha1"}  # EXPECT: MD5
