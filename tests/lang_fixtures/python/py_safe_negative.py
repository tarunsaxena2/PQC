# Negative fixture: hashlib.md5, RSA.generate(1024) and AES.new are only mentioned.
"""Docstring: we never call hashlib.sha1 or ec.generate_private_key here."""

NOTE = "RSA.generate(1024) is unsafe, see hashlib.md5 for the weak hash"
rsa_count = 3


def keypairs_total(n):
    return n + rsa_count


class Lookalikes:
    padding = "NoPadding"
    mode = "MODE_ECB"
    weak = "md5"
    zeros = bytes(16)
