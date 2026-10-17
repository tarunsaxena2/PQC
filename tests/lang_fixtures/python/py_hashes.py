import hashlib
from Crypto.Hash import SHA256

a = hashlib.sha256(b"x").hexdigest()
b = hashlib.md5(b"x").hexdigest()
c = hashlib.sha1(b"x").hexdigest()
d = hashlib.sha3_256(b"x").hexdigest()
e = SHA256.new(b"x")
