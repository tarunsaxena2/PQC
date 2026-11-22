"""K-PKE, the public-key encryption scheme inside ML-KEM (FIPS 203, Section 5, Alg 13-15)."""
import hashlib

from .codec import byte_decode, byte_encode, compress, decompress
from .ntt import inv_ntt, multiply_ntts, ntt, poly_add, poly_sub
from .params import Q

ZERO = [0] * 256


def _prf(eta, s, b):
    """PRF_eta(s, b) = SHAKE256(s || b), 64*eta bytes."""
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def sample_ntt(seed34):
    """Alg 7: rejection-sample a polynomial (already in NTT form) from SHAKE128(rho || j || i)."""
    length = 840
    while True:
        stream = hashlib.shake_128(seed34).digest(length)
        out, i = [], 0
        while i + 3 <= len(stream) and len(out) < 256:
            b0, b1, b2 = stream[i], stream[i + 1], stream[i + 2]
            d1 = b0 + 256 * (b1 & 15)
            d2 = (b1 >> 4) + 16 * b2
            if d1 < Q:
                out.append(d1)
            if d2 < Q and len(out) < 256:
                out.append(d2)
            i += 3
        if len(out) == 256:
            return out
        length *= 2                      # very rare: not enough accepted values, squeeze more


def sample_poly_cbd(b, eta):
    """Alg 8: centered binomial distribution from 64*eta bytes."""
    val = int.from_bytes(b, "little")
    width = 2 * eta
    mask = (1 << eta) - 1
    f = []
    for i in range(256):
        chunk = (val >> (width * i)) & ((1 << width) - 1)
        x = bin(chunk & mask).count("1")
        y = bin(chunk >> eta).count("1")
        f.append((x - y) % Q)
    return f


def _matrix(rho, k):
    """A_hat[i][j] = SampleNTT(rho || j || i)."""
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


def keygen(p, d):
    """Alg 13. d: 32 random bytes. Returns (ek_pke, dk_pke)."""
    digest = hashlib.sha3_512(d + bytes([p.k])).digest()
    rho, sigma = digest[:32], digest[32:]
    A = _matrix(rho, p.k)
    n = 0
    s, e = [], []
    for _ in range(p.k):
        s.append(sample_poly_cbd(_prf(p.eta1, sigma, n), p.eta1))
        n += 1
    for _ in range(p.k):
        e.append(sample_poly_cbd(_prf(p.eta1, sigma, n), p.eta1))
        n += 1
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = []
    for i in range(p.k):
        acc = ZERO
        for j in range(p.k):
            acc = poly_add(acc, multiply_ntts(A[i][j], s_hat[j]))
        t_hat.append(poly_add(acc, e_hat[i]))
    ek = b"".join(byte_encode(t, 12) for t in t_hat) + rho
    dk = b"".join(byte_encode(x, 12) for x in s_hat)
    return ek, dk


def encrypt(p, ek, m, r):
    """Alg 14. m: 32-byte message, r: 32-byte randomness. Returns the ciphertext."""
    k = p.k
    t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
    rho = ek[384 * k:]
    A = _matrix(rho, k)
    n = 0
    y, e1 = [], []
    for _ in range(k):
        y.append(sample_poly_cbd(_prf(p.eta1, r, n), p.eta1))
        n += 1
    for _ in range(k):
        e1.append(sample_poly_cbd(_prf(p.eta2, r, n), p.eta2))
        n += 1
    e2 = sample_poly_cbd(_prf(p.eta2, r, n), p.eta2)
    y_hat = [ntt(x) for x in y]
    u = []
    for i in range(k):
        acc = ZERO
        for j in range(k):
            acc = poly_add(acc, multiply_ntts(A[j][i], y_hat[j]))     # A transposed
        u.append(poly_add(inv_ntt(acc), e1[i]))
    mu = decompress(byte_decode(m, 1), 1)
    acc = ZERO
    for j in range(k):
        acc = poly_add(acc, multiply_ntts(t_hat[j], y_hat[j]))
    v = poly_add(poly_add(inv_ntt(acc), e2), mu)
    c1 = b"".join(byte_encode(compress(x, p.du), p.du) for x in u)
    c2 = byte_encode(compress(v, p.dv), p.dv)
    return c1 + c2


def decrypt(p, dk, c):
    """Alg 15. Returns the 32-byte message."""
    k = p.k
    split = 32 * p.du * k
    c1, c2 = c[:split], c[split:]
    u = [decompress(byte_decode(c1[32 * p.du * i:32 * p.du * (i + 1)], p.du), p.du) for i in range(k)]
    v = decompress(byte_decode(c2, p.dv), p.dv)
    s_hat = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(k)]
    acc = ZERO
    for j in range(k):
        acc = poly_add(acc, multiply_ntts(s_hat[j], ntt(u[j])))
    w = poly_sub(v, inv_ntt(acc))
    return byte_encode(compress(w, 1), 1)
