"""About / Limits page: what the tool does and where it can be wrong."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402

common.header("About & Limits", "What this tool covers, and what it does not.")

st.markdown("""
**PQC Migration Advisor** scans source code for cryptography that a quantum computer would break or weaken,
maps each use to the quantum threat, and recommends a post-quantum replacement.

### What it detects
| Language | Detection | Key sizes |
|---|---|---|
| Python | regex + AST (import aliases, call arguments) | literals, constants, defaults, simple arithmetic |
| Java | JCA calls (`KeyPairGenerator`, `Cipher`, `Signature`, `KeyAgreement`, `MessageDigest`, ...) | `initialize(n)`, named curves, `static final` constants (also across files) |
| JavaScript / TypeScript | Node `crypto`, WebCrypto, jsonwebtoken, node-forge | `modulusLength`, named curves, `const` values |

### Limits
- Detection is **pattern and syntax based**. Obfuscated, generated or dynamically loaded cryptography can be missed,
  and an algorithm chosen at run time (a variable passed to `getInstance`) is not guessed.
- A key size that cannot be resolved from the code is shown as **unknown**, never guessed.
- Python purpose tagging (encrypt / sign / ...) is not complete yet; when the purpose is unknown, public-key findings
  are treated as confidentiality (the conservative choice for harvest-now-decrypt-later).
- `Math.random()` and `java.util.Random` are flagged with lower confidence because they are often used for non-security purposes.
- **Shor's demo runs on a simulator at toy sizes** (N = 15, 21). It does not break real keys.
- Qubit numbers are **logical** qubits (2n + 3). Physical qubits after error correction are much higher.
- The roadmap phases are rule-based. The composite 0-100 risk score and automatic code patches are not built yet.
- Uploaded code is only read as text and never executed. Zips are checked for zip-slip, symlinks, size and zip bombs.

### Standards
ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures.
In production use a vetted library (liboqs, OpenSSL 3.5+, BouncyCastle), not an educational implementation.
""")
st.caption("HCST Mathura, AKTU. Final-year project.")
