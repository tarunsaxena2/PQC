# The analyzer's quantum stage and estimate branch (Week 4)

Code: `stego_analyzer/quantum_stage.py` (Shor at toy size), `stego_analyzer/estimate.py` (labelled estimates). Tests: `tests/test_analyzer_quantum_stage.py`, `tests/test_analyzer_estimate.py`, `tests/test_analyzer_aer.py`.

## How the pipeline calls them

```python
from stego_analyzer.quantum_stage import attack_toy_rsa, is_toy
from stego_analyzer.estimate import estimate_for_modulus, estimate_grover

if is_toy(n):
    result = attack_toy_rsa(n, e, ciphertext, save_to=RUNS_PATH)      # the ciphertext as an integer
else:
    result = estimate_for_modulus(n)                                  # labelled estimate, nothing is attacked
```

The stage needs `(n, e, ciphertext)` as integers. Reading them from the image is the extractor's and the cipher identifier's job (Vaibhav, Uday in plan v3). The stage does not read images.

## What comes back

`attack_toy_rsa` returns a dict. `state` is one of:

| state | meaning |
|---|---|
| `broken_toy` | a real Shor circuit measured a period; `factors`, `private_exponent` and `plaintext` follow from the measurement; evidence records are saved |
| `toy_no_factors` | Shor ran on the allowed bases and none gave factors; nothing is guessed |
| `factored_only` | factors were measured, but the key or plaintext could not be made (for example e is not invertible mod (p-1)(q-1)) |
| `not_toy` | n is above 35; nothing was run; use `estimate_for_modulus` |
| `invalid_input` | the inputs are not a toy RSA instance |

Every result carries the label `Aer simulator, toy size`, the list of `attempts` (base, success rate, factors measured) and the ids of the evidence records.

`estimate_for_modulus(n)` returns `toy_use_shor_stage` for a toy modulus and otherwise `vulnerable_estimate`, with the logical-qubit counts from the formulas (2n + 3 and 3n + 0.002 n lg n), the engine's F1 and F2, the Q4 numbers measured at toy size, and two published figures for RSA-2048 shown for scale. It never gives a time to break a key. The published figures were read on 31 October 2026 and are flagged `verify_before_quoting`.

## Rules the stage keeps (plan v3 rules 3, 6 and 8)

- It never factors n classically. The static guard scans `stego_analyzer/quantum_stage.py`: no gcd, no factoring or order-finding helper, no import of the classical post-processing module. A test shows that when Shor measures nothing, the stage returns nothing, even for N = 15.
- A base is chosen by trying small numbers; the circuit builder rejects the ones that are not invertible mod n. That is not factoring.
- A measured pair that does not multiply to n is not used, and a recovered message that does not re-encrypt to the ciphertext is not reported as broken.
- Change the question: two instances with different N give different factors and plaintexts with no code change. Every message is recovered for several public exponents at N = 15, 21, 35.

## Not done yet

- Reading n, e and the ciphertext from an image (extractor and cipher identifier).
- The end-to-end test with two uploaded images carrying different N (needs the extractor).
- The report builder and the equality test between the analyzer's score and the engine's score.
- Large keys with a classical attack (the small-key attacks of Vaibhav's attack stage).
