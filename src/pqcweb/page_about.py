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
- The roadmap phases are rule-based. The composite 0-100 risk score ranks findings inside each phase; it rests on
  assumptions you can change (data sensitivity, shelf life, exposure, years until a quantum computer), and the
  last one is a guess, not a forecast.
- Uploaded code is only read as text and never executed. Zips are checked for zip-slip, symlinks, size and zip bombs.
  GitHub repositories are fetched only from public github.com URLs, up to 50 MB.

### Optional AI second opinion
- Off by default. For findings with medium or low confidence a Claude model can be asked whether the line is really
  cryptography. This sends the flagged line and the lines around it to the Claude API (Anthropic), after cutting out
  private keys, tokens and values assigned to names like password or secret. Use it only for code you may share.
- The answer is advisory. It never changes a finding, a score, a recommendation or a patch; the page can hide the
  findings the model judged not to be cryptography, and shows what it said and why. The model can be wrong.
- Whether it helps is measured on findings labelled by people (precision before and after, and how many real findings it
  would have hidden). If it does not improve the result, that is reported as it is.

### Code patches
- A patch is made only where the code has a shape a template understands (for example `RSA.generate`, a `Cipher` used
  in the same method, `createSign(...).update(d).sign(k)`). Everything else gets the recommendation and the reason why
  no patch was made. Keys created in one place and used in another, `createECDH`, JWT algorithms, WebCrypto and
  TypeScript files are not patched automatically.
- **Executed** means the template's own round trip ran and passed: encrypt then decrypt returns the same data, a
  signature verifies and a changed message does not. **Syntax-verified** means the patched code and its helper only
  parse (Java needs a JDK, JavaScript needs Node). Neither proves that your application still works: run your tests.
- Python patches are executed-verified; Java and JavaScript patches are executed only when a JDK with BouncyCastle, or
  Node with `@noble/post-quantum`, is installed on the machine running this site, and syntax-verified otherwise.
- Patches are never applied to your repository. Data and keys made with the old algorithm cannot be read with the new one,
  and signatures grow from 64-256 bytes to 3,309 bytes (ML-DSA-65), so check every field that stores one.
- The post-quantum libraries used by the generated helpers are educational or not FIPS-validated. In production use a
  validated provider.

### Standards
ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures.
In production use a vetted library (liboqs, OpenSSL 3.5+, BouncyCastle), not an educational implementation.
""")
st.caption("HCST Mathura, AKTU. Final-year project.")
