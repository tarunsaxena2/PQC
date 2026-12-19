# Review of the new rules on real code (Week 5)

The Week 5 rules (`src/py_api_rules.py`) were run on five open-source Python projects with the website's scan options, once with `PQC_DISABLE_API_RULES=1` and once without. Only the findings the rules **added** are listed. Each was read in its source line by Claude (an AI) and judged: is this really a use of the named cryptography?

| Project (commit) | Findings before | Added by the new rules | Judged not real |
|---|---:|---:|---:|
| paramiko (`e93073265b`) | 35 | 15 | 0 |
| pyjwt (`0d231bfe08`) | 23 | 11 | 0 |
| pynacl (`8477ca10fa`) | 51 | 3 | 1 |
| python-ecdsa (`71e3fc7240`) | 91 | 1 | 0 |
| python-rsa (`42b0e14ffb`) | 17 | 4 | 0 |
| **Total** | | **34** | **1** |

**Result: 1 of 34 added findings judged not real (3%).** Read this with care:

- The review was done by the same AI that wrote the rules, in one pass, and has not been checked by a person. It is a sanity check, not a precision measurement. Read the short list below yourself before you quote it.
- Five projects that are themselves crypto libraries are the easy case: almost every call to these APIs there is real. A web application that only uses hashing or tokens may behave differently.
- The one not-real finding is `uuid.uuid3(...)` in a Visual Studio project-file script: it is an MD5 call, but not a security use. After this review the uuid3 and uuid5 rules were lowered to low confidence for that reason.
- `paramiko/kex_mlkem.py:111` is the X25519 half of a hybrid X25519 + ML-KEM exchange. It is correctly reported as classical key agreement, but that code is already hybrid.

## The added findings

| File | Line | Rule | Code | Judged |
|---|---:|---|---|---|
| paramiko/paramiko/config.py | 449 | HASH-WEAK | `"%C": sha1(tohash.encode()).hexdigest(),` | real |
| paramiko/paramiko/ed25519key.py | 58 | ECC-NACL-SIGNING | `self._verifying_key = nacl.signing.VerifyKey(msg.get_binary())` | real |
| paramiko/paramiko/ed25519key.py | 151 | ECC-NACL-SIGNING | `signing_key = nacl.signing.SigningKey(key_data[:32])` | real |
| paramiko/paramiko/hostkeys.py | 294 | HASH-WEAK | `salt = os.urandom(sha1().digest_size)` | real |
| paramiko/paramiko/hostkeys.py | 299 | HASH-WEAK | `assert len(salt) == sha1().digest_size` | real |
| paramiko/paramiko/hostkeys.py | 300 | HASH-WEAK | `hmac = HMAC(salt, b(hostname), sha1).digest()` | real |
| paramiko/paramiko/kex_curve25519.py | 71 | ECC-X25519-PUBLIC | `peer_key = X25519PublicKey.from_public_bytes(peer_key_bytes)` | real |
| paramiko/paramiko/kex_curve25519.py | 109 | ECC-X25519-PUBLIC | `peer_key = X25519PublicKey.from_public_bytes(peer_key_bytes)` | real |
| paramiko/paramiko/kex_mlkem.py | 111 | ECC-X25519-PUBLIC | `peer = X25519PublicKey.from_public_bytes(peer_pub_bytes)` | real |
| paramiko/paramiko/pkey.py | 414 | HASH-WEAK | `return md5(self.asbytes()).digest()` | real |
| paramiko/paramiko/rsakey.py | 79 | RSA-NUMBERS-CRYPTOGRAPHY | `self.key = rsa.RSAPublicNumbers(` | real |
| paramiko/paramiko/rsakey.py | 144 | RSA-PADDING-CRYPTOGRAPHY | `padding=padding.PKCS1v15(),` | real |
| paramiko/paramiko/rsakey.py | 172 | RSA-PADDING-CRYPTOGRAPHY | `sign, data, padding.PKCS1v15(), self.HASHES[sig_algorithm]()` | real |
| paramiko/paramiko/rsakey.py | 215 | RSA-NUMBERS-CRYPTOGRAPHY | `public_numbers = rsa.RSAPublicNumbers(e=e, n=n)` | real |
| paramiko/paramiko/rsakey.py | 216 | RSA-NUMBERS-CRYPTOGRAPHY | `key = rsa.RSAPrivateNumbers(` | real |
| pyjwt/jwt/algorithms.py | 641 | RSA-NUMBERS-CRYPTOGRAPHY | `public_numbers = RSAPublicNumbers(` | real |
| pyjwt/jwt/algorithms.py | 647 | RSA-NUMBERS-CRYPTOGRAPHY | `numbers = RSAPrivateNumbers(` | real |
| pyjwt/jwt/algorithms.py | 662 | RSA-NUMBERS-CRYPTOGRAPHY | `numbers = RSAPrivateNumbers(` | real |
| pyjwt/jwt/algorithms.py | 675 | RSA-NUMBERS-CRYPTOGRAPHY | `return RSAPublicNumbers(` | real |
| pyjwt/jwt/algorithms.py | 683 | RSA-PADDING-CRYPTOGRAPHY | `signature: bytes = key.sign(msg, padding.PKCS1v15(), self.hash_alg())` | real |
| pyjwt/jwt/algorithms.py | 688 | RSA-PADDING-CRYPTOGRAPHY | `key.verify(sig, msg, padding.PKCS1v15(), self.hash_alg())` | real |
| pyjwt/jwt/algorithms.py | 894 | ECC-NUMBERS-CRYPTOGRAPHY | `public_numbers = EllipticCurvePublicNumbers(` | real |
| pyjwt/jwt/algorithms.py | 909 | ECC-NUMBERS-CRYPTOGRAPHY | `return EllipticCurvePrivateNumbers(` | real |
| pyjwt/jwt/algorithms.py | 921 | RSA-PADDING-CRYPTOGRAPHY | `padding.PSS(` | real |
| pyjwt/jwt/algorithms.py | 934 | RSA-PADDING-CRYPTOGRAPHY | `padding.PSS(` | real |
| pyjwt/jwt/algorithms.py | 1109 | ECC-ED25519-PUBLIC | `return Ed25519PublicKey.from_public_bytes(x)` | real |
| pynacl/src/libsodium/regen-msvc/regen-msvc.py | 74 | HASH-WEAK | `uid = uuid.uuid3(uuid.UUID(bytes=b"LibSodiumMSVCUID"), dir)` | not real |
| pynacl/src/nacl/signing.py | 152 | ECC-NACL-PUBLIC | `return _Curve25519_PublicKey(raw_pk)` | real |
| pynacl/src/nacl/signing.py | 259 | ECC-NACL-PUBLIC | `return _Curve25519_PrivateKey(raw_private)` | real |
| python-ecdsa/src/ecdsa/ecdsa.py | 327 | HASH-WEAK | `return string_to_int(sha1(int_to_string(m)).digest())` | real |
| python-rsa/rsa/cli.py | 226 | RSA-ENCRYPT-PYTHON-RSA | `return rsa.encrypt(indata, pub_key)` | real |
| python-rsa/rsa/cli.py | 247 | RSA-DECRYPT-PYTHON-RSA | `return rsa.decrypt(indata, priv_key)` | real |
| python-rsa/rsa/cli.py | 280 | RSA-SIGN-PYTHON-RSA | `return rsa.sign(indata, priv_key, hash_method)` | real |
| python-rsa/rsa/cli.py | 311 | RSA-VERIFY-PYTHON-RSA | `rsa.verify(indata, signature, pub_key)` | real |
