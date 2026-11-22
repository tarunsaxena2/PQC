"""Byte encoding and (de)compression (FIPS 203, Alg 5-6 and Section 4.2.1)."""
from .params import Q


def byte_encode(f, d):
    """256 d-bit integers -> 32*d bytes, little-endian bit order (Alg 5)."""
    val = 0
    for i, a in enumerate(f):
        val |= a << (i * d)
    return val.to_bytes(32 * d, "little")


def byte_decode(b, d):
    """32*d bytes -> 256 integers. For d = 12 each value is reduced mod q (Alg 6)."""
    if len(b) != 32 * d:
        raise ValueError("byte_decode: expected %d bytes, got %d" % (32 * d, len(b)))
    val = int.from_bytes(b, "little")
    mask = (1 << d) - 1
    m = Q if d == 12 else (1 << d)
    return [((val >> (i * d)) & mask) % m for i in range(256)]


def compress(f, d):
    """x -> round(2^d / q * x) mod 2^d, in integer arithmetic."""
    return [(((x << d) * 2 + Q) // (2 * Q)) % (1 << d) for x in f]


def decompress(f, d):
    """y -> round(q / 2^d * y), in integer arithmetic."""
    return [(y * Q + (1 << (d - 1))) >> d for y in f]
