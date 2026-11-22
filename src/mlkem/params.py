"""ML-KEM parameter sets (FIPS 203, Table 2) and the sizes derived from them (Table 3)."""
from dataclasses import dataclass

Q = 3329          # the prime modulus
N = 256           # polynomial length


@dataclass(frozen=True)
class Params:
    name: str
    k: int        # module rank
    eta1: int     # noise for secret and error in KeyGen and for y in Encrypt
    eta2: int     # noise for e1, e2 in Encrypt
    du: int       # compression bits for u
    dv: int       # compression bits for v

    @property
    def ek_size(self):      # t_hat (384*k bytes) + rho (32)
        return 384 * self.k + 32

    @property
    def dk_size(self):      # dk_pke + ek + H(ek) + z
        return 768 * self.k + 96

    @property
    def ct_size(self):
        return 32 * (self.du * self.k + self.dv)

    @property
    def ss_size(self):
        return 32


ML_KEM_512 = Params("ML-KEM-512", k=2, eta1=3, eta2=2, du=10, dv=4)
ML_KEM_768 = Params("ML-KEM-768", k=3, eta1=2, eta2=2, du=10, dv=4)
ML_KEM_1024 = Params("ML-KEM-1024", k=4, eta1=2, eta2=2, du=11, dv=5)

PARAMS = {p.name: p for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}
