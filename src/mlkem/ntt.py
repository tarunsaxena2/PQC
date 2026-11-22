"""Number-theoretic transform and polynomial arithmetic in R_q = Z_q[X]/(X^256 + 1) (FIPS 203, Alg 9-12).

A polynomial is a list of 256 ints in 0..q-1. Everything here is plain Python: readable, not constant-time.
"""
from .params import Q

ZETA = 17                       # primitive 256th root of unity mod q


def _bitrev7(i):
    return int("{:07b}".format(i)[::-1], 2)


ZETAS = [pow(ZETA, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(ZETA, 2 * _bitrev7(i) + 1, Q) for i in range(128)]
INV_128 = 3303                  # 128^-1 mod q


def poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def ntt(f):
    """Alg 9. Returns a new list."""
    f = list(f)
    i, length = 1, 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def inv_ntt(f):
    """Alg 10. Returns a new list."""
    f = list(f)
    i, length = 127, 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * INV_128 % Q for x in f]


def multiply_ntts(f, g):
    """Alg 11-12: product of two polynomials that are already in NTT form."""
    h = [0] * 256
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 % Q * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h
