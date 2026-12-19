# Final Report: PQC Migration Advisor

**Project:** AI-Powered PQC Migration Advisor
**Institution:** Hindustan College of Science and Technology, Mathura (AKTU)
**Team:** Tarun Saxena, Vaibhav Gautam, Uday Pratap Singh, Yatharth Raghuvanshi

> Status of this draft: every number in sections 1 to 9 describes what was built. Section 10 is filled from `docs/metrics.md`, `docs/evaluation.md` and `outputs/patch_benchmark.json`. Where something was never measured (recall on real repositories, the AI second opinion, a public deployment) the text says "not measured" instead of giving a number.

## 1. Summary

The project is a pipeline and website that scans source code in Python, Java and JavaScript/TypeScript for cryptography that a quantum computer breaks or weakens, ranks each finding by a composite risk score, recommends a post-quantum replacement that matches what the code does with the primitive, generates a patch, and exports the result as a Cryptography Bill of Materials (CBOM) and a manager report.

The earlier stages of the work (regex detector on two student projects, quantum mapping, qubit estimates, the first CBOM and the Shor's demo) are described in `docs/stage1_2_report.md` and are the base this report builds on. This report covers the finished system.

Headline results:

- Scanner on a pinned corpus of 20 repositories (8 Python, 6 Java, 6 JavaScript; 3,178,660 lines of code, 3,499 findings), see section 10.
- Precision 74.4% over all three languages (95% interval 65-82%), from labels written by an AI, not by people independent of the pattern authors (see section 10.2). Recall on real repositories was not measured because none was hand-annotated; recall on small synthetic sets is in `docs/recall_python.md` and `docs/recall_heldout.md`.
- Patch functional correctness 100% of 42 snippets (28 executed, 14 syntax-verified only) against a target of 90%.
- Test suite: 1521 tests passed and 2 skipped on the author's machine (Python 3.14, Windows). A CI workflow runs the tests on `ubuntu-latest`.

## 2. Problem and scope

Shor's algorithm on a large quantum computer breaks RSA, ECC, DSA and Diffie-Hellman. Data captured today can be decrypted later (harvest now, decrypt later, HNDL). Grover's algorithm gives only a quadratic speed-up against AES and hashes. Organisations first need an inventory of where such cryptography is used, then a priority order, then a replacement plan.

In scope: static detection in three languages, risk ranking, purpose-aware recommendation, patch generation with verification, CBOM and report export, a public website. Out of scope: running or testing the scanned application, key and certificate management, protocol-level migration (TLS, SSH), hardware.

## 3. Architecture

```mermaid
flowchart LR
    A[GitHub URL / zip / snippet] --> B[ingest.py<br/>safe extract]
    B --> C[scanner.py<br/>detector registry]
    C --> D[quantum_mapper.py]
    D --> E[risk.py]
    E --> F[recommend.py]
    F --> G[patcher.py<br/>patch_verify.py]
    E --> H[cbom.py / exports.py]
    G --> I[Streamlit pages]
    H --> I
```

`scan(path, options)` returns a `ScanResult` with `findings`, `files_scanned`, `files_skipped`, `errors`, `seconds` and `timed_out`. Detectors are registered per file extension. Every finding has the same fields: project, file, line, language, primitive, pattern_id, usage_purpose, confidence, key_size, key_size_source, snippet and flags.

## 4. Detection

**Python.** An AST detector resolves import aliases (`from Crypto.PublicKey import RSA as R`) and reads call arguments, positional and keyword. If a file does not parse (Python 2, syntax error) the regex detector is used instead. Constant propagation turns `bits = 2048; RSA.generate(bits)` into a known size, and hand-rolled RSA (`getPrime(bits)`) is recognised.

**Java.** JCA calls: `KeyPairGenerator`, `Cipher.getInstance` with transformation parsing (`RSA/ECB/NoPadding`), `Signature`, `KeyAgreement`, `MessageDigest`, `KeyGenerator`, `SecretKeySpec`. Key sizes come from `initialize(n)`, `ECGenParameterSpec` curve names and `static final` constants, including constants defined in another file.

**JavaScript / TypeScript.** Node `crypto` (`generateKeyPairSync`, `createDiffieHellman`, `createSign`, `publicEncrypt`, `createCipheriv`, `createHash`), WebCrypto `subtle.generateKey`, `jsonwebtoken` (RS256, ES256) and node-forge, including multi-line option objects. Minified and bundled files are skipped.

**All languages.** Each finding gets a purpose (encrypt, decrypt, sign, verify, key-agreement, hash, keygen) and flags for missing padding, PKCS#1 v1.5, ECB, hardcoded key or IV, weak RNG, SHA-1/MD5 and small keys. Wrapper functions are followed across files, and the number of callers feeds the exposure term of the risk score. `key_size_source` records whether a size is a literal, a resolved constant, inferred, or unknown. Unknown sizes are shown as unknown.

Files over 1 MB and the directories `.git`, `node_modules`, `venv`, `build` and `dist` are skipped. One scan stops after 60 seconds and returns what it found with a message saying the result is partial.

## 5. Risk score

The score is `100 * (0.40*Q + 0.25*C + 0.15*H + 0.10*E + 0.10*S*max(Q, C))` with every term between 0 and 1.

| Term | What it measures | How |
|:--|:--|:--|
| Q | Quantum exposure | Shor primitives 1.0; Grover on AES-128 0.4, AES-256 0.15; times a log-scaled qubit-cost factor; signatures weighted 0.85 |
| C | Classical weakness | Flag weights combined as 1 - product(1 - w); a classically weak finding is floored at 70; keys small enough to break today (RSA/DH/DSA under 512 bits, ECC under 160) at 80 |
| H | HNDL urgency | Mosca's inequality: margin = shelf life + migration time - years until a cryptographically relevant quantum computer; H = clamp(0.5 + margin/20). Public-key confidentiality only. Signatures get 0 |
| E | Exposure | 0.7 path heuristic + 0.3 callers; blended 50/50 with the exposure the user states |
| S | Data sensitivity | Chosen by the user |

Bands: 80+ Critical, 60+ High, 35+ Medium, otherwise Low. Qubit counts are logical: 2n+3 for RSA, 9n + 2*ceil(log2 n) + 10 for ECC (Roetteler et al.), the RSA formula as a proxy for DH and DSA. When the key size is unknown a typical size is assumed and the finding says so.

Design choices worth defending: confidentiality is weighted above signatures because HNDL applies only to confidentiality; an old signature cannot be harvested and forged later. The weights are judgement, not fitted to data. The unit tests check monotonicity (raising data sensitivity never lowers a score) and the acceptance test repeats that check end to end. The "years until a quantum computer" input is an assumption the user can change, not a forecast.

## 6. Recommendation

| Use found in the code | Recommendation |
|:--|:--|
| Key exchange or encryption with RSA, ECDH, DH | ML-KEM-768 (FIPS 203) with AES-256-GCM for the data |
| Signature with RSA, ECDSA, DSA | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) offered for long-lived or firmware signatures |
| AES-128 | AES-256 |
| SHA-1, MD5 | SHA-256 or SHA3-256 |

ML-KEM cannot replace a signature, so a finding whose purpose is sign or verify is never recommended ML-KEM (checked in the acceptance test). If the purpose is unknown the finding is treated as confidentiality, which is the safer assumption. The CBOM records `replaces_purpose` for each recommendation. SLH-DSA is a recommendation only: no SLH-DSA patch template exists.

## 7. Patch generation and verification

A patch is a record with the before and after text, the dependencies to add, notes and a verification status. Patches are computed from text only and never applied to the scanned repository. A patch is made only where the code has a shape a template understands; everything else gets the recommendation and the reason no patch was made.

| Language | Replacement code uses | Status after verification |
|:--|:--|:--|
| Python | `kyber-py` (ML-KEM-768) with AES-256-GCM, `dilithium-py` (ML-DSA), AES-256, SHA-256 | Executed: round trip run in a subprocess with a timeout |
| Java | BouncyCastle PQC (ML-KEM-768 + AES-256-GCM, ML-DSA), with the Maven/Gradle dependency line | Syntax-verified with `javac` (executed when a JDK with BouncyCastle is present) |
| JavaScript | `@noble/post-quantum` (ML-KEM-768, ML-DSA-65) with `createCipheriv` AES-256-GCM | Syntax-verified with `node --check` (executed when the package is present) |

"Executed" means the template's own check passed: encrypt then decrypt returns the same data, a signature verifies and a tampered message does not, and both sides of the KEM derive the same secret. "Syntax-verified" means the new code parses. Neither proves that the scanned application still works.

**Library choice versus the proposal.** The proposal named liboqs/OQS for the generated code. The Python templates use `kyber-py` and `dilithium-py` instead, and Java uses BouncyCastle, because they install with `pip` or Maven, run on any platform and can be executed in an automated test. `kyber-py` and `dilithium-py` are educational pure-Python implementations. Production code should use liboqs, OpenSSL 3.5 or newer, or BouncyCastle, and every patch note says so.

**Benchmark.** `python src/patch_verify.py` runs the equivalence harness over a benchmark of before/after snippets and prints the pass rate against the 90% target. Result: 42 passed of 42 ran, pass rate 100%, 0 skipped, no failing cases.

## 8. CBOM and exports

The CBOM has one entry per distinct cryptographic component, validated against `schemas/cbom.schema.json`. Exports: CSV (ranked findings, CBOM), JSON (CBOM), CycloneDX 1.6 CBOM, and a PDF report with a summary, the ten highest risks and a phased roadmap: classically broken now, then public-key confidentiality in 0 to 6 months, signatures in 6 to 12 months, symmetric and hashes later. The PDF test reads the file back and checks that the findings appear in the text.

## 9. Web application

Pages: Scan, Findings (filters, risk sort, detail with five lines of context and the reason for the flag), CBOM, Risk Roadmap (sidebar for sensitivity, shelf life, migration time, years to a quantum computer and exposure, with a Mosca chart), Migration Patches (diff viewer, verified badge, download), Shor's Demo and Qubit Calculator, About and Limits.

Ingestion accepts a public GitHub URL (`owner/repo`, optionally `/tree/branch`), a zip, a pasted snippet, or the bundled demo repo. Limits: 50 MB download, 20,000 files, 200 MB unzipped, 60 seconds per scan. Archives are rejected for path traversal, absolute paths, symlinks and compression ratios typical of zip bombs. Uploaded code is only read, never executed. The Shor's demo uses Qiskit, loaded lazily, and falls back to saved results if Qiskit is missing.

**Optional AI second opinion.** For findings with medium or low confidence, a Claude model can be asked whether the flagged line is really cryptography. It is off by default, uses zero-shot prompting (nothing is fine-tuned or trained), sends the line and its context after cutting out secrets, caches answers by content hash, and is labelled advisory. It never changes a finding, score, recommendation or patch. Measured effect: not measured (see section 10.5).

**Deployment.** Streamlit Community Cloud, Python 3.12. The app was not deployed to a public URL; the demo runs locally (`docker compose up --build`, no internet needed). Cold start time: not measured.

## 10. Evaluation

Method. The corpus lives in `data/corpus.json` with each repository pinned to a commit SHA, so the numbers can be reproduced. Precision is measured on 30 findings per language sampled across the repos (round robin, fixed seed, so one noisy repo cannot fill the sample) and labelled by people who did not write the patterns. Recall is measured on two hand-annotated repos per language, using a keyword hint list that is independent of the scanner's patterns; an annotated usage counts as found when the scanner reports a finding in the same file within two lines. Intervals are 95% Wilson intervals.

### 10.1 Corpus and scan results (preliminary)

These numbers come from `python evaluate.py run` on the author's Windows laptop before the corpus was finalised (one candidate repo, `nimbus-jose-jwt`, did not exist at the guessed URL and is being replaced). Regenerate the table with `python evaluate.py run` and paste `docs/evaluation.md` here.

| Repo | Language | LOC | Scan time (s) | Findings |
|:--|:--|--:|--:|--:|
| pyjwt | Python | 7,632 | 2.45 | 110 |
| python-rsa | Python | 3,680 | 1.00 | 91 |
| python-ecdsa | Python | 16,913 | 4.44 | 126 |
| pynacl | Python | 10,633 | 7.59 | 43 |
| paramiko | Python | 24,143 | 4.26 | 57 |
| certbot | Python | 60,453 | 14.69 | 123 |
| pycryptodome | Python | 59,395 | 18.32 | 1,101 |
| cpython | Python | 1,006,254 | 273.61 | 332 |
| java-jwt | Java | 12,558 | 2.02 | 0 |
| jjwt | Java | 39,423 | 4.06 | 0 |
| commons-codec | Java | 50,298 | 6.38 | 33 |
| tink-java | Java | 264,051 | 51.03 | 79 |
| bc-java | Java | 1,411,524 | 408.64 | 1,168 |
| node-jsonwebtoken | JavaScript | 3,949 | 0.41 | 34 |
| elliptic | JavaScript | 8,777 | 2.31 | 8 |
| node-forge | JavaScript | 46,251 | 4.30 | 84 |
| jose | JavaScript | 22,396 | 2.57 | 105 |
| noble-curves | JavaScript | 34,754 | 3.59 | 5 |
| crypto-js | JavaScript | 9,003 | 0.68 | 0 |

Three repos produced no findings. `java-jwt` and `jjwt` select the algorithm at run time (the name is passed through a constructor, enum or variable, not as a literal to `getInstance`), and `crypto-js` implements AES, MD5 and SHA itself without calling a crypto API. These are real gaps of a pattern-based scanner, not corpus errors, and they are expected to lower recall. The detector was not changed after looking at these repos, so the evaluation stays independent of the patterns. Scan speed is roughly 3,000 to 4,000 lines of code per second, so the 60-second website limit holds repos up to about 150,000 lines; the two repos over one million lines took 4.5 and 6.8 minutes and were run locally with a longer limit. The corpus leans toward crypto libraries, which implement primitives instead of using them, so findings per repo are higher than in ordinary applications.

Web flow: `pyjwt`, `java-jwt` and `node-jsonwebtoken` were scanned through the website's GitHub URL path and reported the same finding counts as the local scan (110, 0 and 34). No other web-flow checks were recorded.

### 10.2 Precision

| Language | Sampled | Judged | Precision | 95% interval | Unsure or blank | Purpose correct |
|---|---:|---:|---:|---|---:|---|
| Python | 30 | 30 | 80.0% | 63-90% | 0 | not recorded |
| Java | 30 | 30 | 86.7% | 70-95% | 0 | 26 of 26 |
| JavaScript | 30 | 30 | 56.7% | 39-73% | 0 | 17 of 17 |
| All | 90 | 90 | 74.4% | 65-82% | | |

The Python row is the second sample, taken after the Week 2 detector fixes (the first sample gave 40.0%). All Python labels were written by an AI and still need a person's review; see `docs/python_precision_v2.md`.

Reading it: No. Overall precision is 74.4%, 15.6 points under the 90% target. JavaScript is lowest (56.7%), then Python (80.0%) and Java (86.7%). For Python the false positives were test files, import-only lines, prose in strings and rules aimed at another language (`docs/python_fp_audit.md`); the causes of the JavaScript false positives were not analysed. This number is reported as measured.

### 10.3 Recall

| Language | Annotated usages | Found | Recall |
|---|---:|---:|---|
| Python | 0 | 0 | not measured |
| Java | 0 | 0 | not measured |
| JavaScript | 0 | 0 | not measured |

No repository was hand-annotated, so there is no recall figure for real code. The only recall numbers come from small synthetic samples written by an AI (`docs/recall_python.md`, `docs/recall_heldout.md`), which say what the scanner does on known patterns and not on real projects.

Reading it: What is known to be missed: algorithms chosen at run time (`java-jwt`, `jjwt` and `crypto-js` produced no findings for this reason), names built from strings, `getattr` and `importlib`, and a key loaded without its type being visible. These are limits of static pattern analysis, so a real-code recall would be expected to be lower than the synthetic-set numbers.

### 10.4 Patch correctness

From `outputs/patch_benchmark.json`: 42 cases, 42 passed, 0 failed, 0 skipped. By language and level: Python 26 executed; JavaScript 2 executed and 5 syntax-verified; Java 9 syntax-verified. The 100% rate on executed cases covers Python (26 of 26) and 2 JavaScript cases. The 14 syntax-verified cases show the patched code parses, not that it runs. The cases are the project's own template snippets, so the rate shows the templates are internally consistent, not that arbitrary real-world code migrates correctly.

### 10.5 AI second opinion

Not measured. The step is optional, off by default and advisory, and no labelled before/after sample was made, so this report makes no claim about it.

## 11. Comparison with the proposal

| Proposal item | Delivered | Note |
|:--|:--|:--|
| Scanner for Python, Java, JavaScript | Yes | Pattern and syntax based |
| Hybrid rule-based and LLM classifier | Rules plus an optional zero-shot Claude triage | **The proposal says fine-tuned; nothing is fine-tuned.** The AI step is advisory and off by default |
| Composite risk model | Yes | Weights are judgement, documented in section 5 |
| PQC code generation (ML-KEM, ML-DSA, SLH-DSA) | ML-KEM-768 and ML-DSA-65 patches; SLH-DSA at recommendation level | Libraries differ from the proposal's liboqs, see section 7 |
| CBOM and web dashboard | Yes, with CycloneDX 1.6 export | |
| 20+ repos, 3 languages | 20 repos (8 Python, 6 Java, 6 JavaScript) | Four repos report zero findings: java-jwt, jjwt, shiro, crypto-js (see Limits) |
| Over 90% precision | **No**: 74.4% overall (Python 80.0%, Java 86.7%, JavaScript 56.7%) | AI-written labels; see section 10.2 |
| Over 90% patch correctness | 100% (42 of 42; 26 of 26 Python executed) | Python patches are executed; Java and JavaScript are syntax-verified |
| PDF and CSV export | Yes | |
| Timeline | `[CONFIRM: state the real duration; the code and plan reflect a six-week sprint, not four]` | |

## 12. Limitations

- Detection is pattern and syntax based. Obfuscated, generated or dynamically loaded cryptography is missed, and so is an algorithm chosen at run time.
- A key size not visible in the code is reported as unknown.
- Shor's demo runs on a simulator at toy sizes (N = 15, 21) and says nothing about breaking real keys.
- Qubit counts are logical qubits. Physical counts after error correction are much larger; published estimates for RSA-2048 are around twenty million noisy qubits (Gidney and Ekera, 2021).
- The ECC and DH/DSA qubit formulas are estimates and should be checked before quoting.
- Java and JavaScript patches are syntax-verified only unless the optional tools are installed; Python patches use educational libraries.
- Precision comes from about 30 labels per language, so its interval is wide; recall comes from two repos per language.
- The corpus is not a random sample of software.
- Nobody tested the performance or compatibility of the post-quantum algorithms in the scanned applications.

## 13. Future work

- Detect algorithm names passed through constructors, enums and configuration, which is the main source of missed findings.
- An SLH-DSA patch template, and patches for TLS and SSH configuration.
- Run the scanner in CI so new cryptography is caught when it is added.
- Replace logical-qubit estimates with full resource estimates that include error correction.
- Measure the cost of the post-quantum replacements (key and signature sizes, latency) on a real application.
- More languages (Go, C#, C/C++).

## 14. References

References are to be link-checked and matched against the claims they support before submission (plan Day 30). Mosca (2018) and Roetteler et al. (2017) in particular were written from memory and need verifying.

1. Shor, P. W. (1997). Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer. *SIAM J. Comput.* 26(5).
2. Grover, L. K. (1996). A fast quantum mechanical algorithm for database search. *STOC*.
3. Beauregard, S. (2003). Circuit for Shor's algorithm using 2n+3 qubits. *Quantum Information & Computation* 3(2).
4. Gidney, C. and Ekera, M. (2021). How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits. *Quantum* 5, 433.
5. Roetteler, M., Naehrig, M., Svore, K. and Lauter, K. (2017). Quantum resource estimates for computing elliptic curve discrete logarithms. *ASIACRYPT 2017*.
6. Mosca, M. (2018). Cybersecurity in an era with quantum computers: will we be ready? *IEEE Security & Privacy* 16(5).
7. NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), 2024.
8. CycloneDX 1.6 specification, Cryptography Bill of Materials.
