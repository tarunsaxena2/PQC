# Conclusion

### Impact

The project turns a source-code scan into a prioritised, reviewable migration plan. It finds classical cryptography in Python, Java and JavaScript/TypeScript code, records what each use is for and how large its key is, maps it to the quantum algorithm that threatens it, ranks it with a composite 0 to 100 risk score, recommends a post-quantum replacement that matches the purpose, generates a patch, and exports the result as a CBOM (CycloneDX 1.6, JSON, CSV) and a PDF report. A public website runs the whole chain on a GitHub URL, a zip or a pasted snippet.

Four results matter most:

- **Public-key cryptography (RSA, ECC, DSA, DH) is the quantum-exposed part.** Shor's algorithm breaks it outright. Key exchange and encryption get ML-KEM-768, signatures get ML-DSA-65 (SLH-DSA for long-lived signatures), and a signature is never given a key-encapsulation recommendation.
- **Symmetric cryptography (AES, SHA) is only weakened.** Grover's algorithm is a quadratic speed-up, not a break, so AES-256 and SHA-256 keep about 128-bit security.
- **Urgency depends on how long the data must stay secret.** The risk score uses Mosca's inequality, so confidentiality findings rise when data has a long shelf life, while signatures do not.
- **Some of the most urgent problems are not quantum at all.** Textbook RSA with no padding is deterministic, and very small keys can be broken on ordinary hardware. These are reported and scored separately from the quantum score.

Measured results on the pinned corpus: 20 repos scanned (8 Python, 6 Java, 6 JavaScript); precision 74.4% overall (95% interval 65-82%), below the 90% target, from AI-written labels; recall not measured on real repositories (none was hand-annotated); patch correctness 42 of 42 benchmark cases (26 of 26 Python cases executed, 14 only syntax-checked). Details: `docs/final_report.md` section 10.

### Limitations

- Detection is pattern and syntax based. It misses obfuscated, generated or dynamically loaded cryptography, and an algorithm chosen at run time. Libraries that pass the algorithm name through a constructor or enum, or that implement a cipher themselves, produced few or no findings in the evaluation.
- A key size that is not visible in the code is reported as unknown.
- All quantum work runs on a simulator at toy sizes (N = 15, 21). It shows that the algorithm works; it is not evidence that RSA-1024 or RSA-2048 can be broken today.
- Qubit figures are logical-qubit estimates. They exclude error-correction overhead, and physical qubit counts are far larger. The ECC and DH/DSA formulas are estimates to be checked before quoting.
- Python patches are executed against a round-trip check; Java and JavaScript patches are only syntax-verified unless the optional tools are installed. The Python patches use educational libraries; production code should use liboqs, OpenSSL 3.5+ or BouncyCastle.
- The AI second opinion is zero-shot, advisory and off by default. It is not a fine-tuned model.
- Precision rests on about 30 labelled findings per language and recall on two annotated repos per language, so the intervals are wide. The corpus is not a random sample of software.
- Nobody tested the performance or compatibility of the post-quantum algorithms in the scanned applications.

### Future work

- Detect algorithm names passed through constructors, enums and configuration, the main source of missed findings.
- Add an SLH-DSA patch template, and patches for TLS and SSH configuration.
- Run the scanner in CI so new cryptography is caught as it is added.
- Replace logical-qubit estimates with full resource estimates that include error correction.
- Measure the cost of the replacements (key and signature sizes, latency) on a real application.
- Support more languages (Go, C#, C/C++).
