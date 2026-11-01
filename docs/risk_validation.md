# Risk score validation (31 October 2026)

What was checked about the Phase 2 risk score, what the checks show, and what they do not show. Weights **v1.0**, provisional assumptions X = 5, Y = 2, Z = 10 (plan v3 proposals, not yet agreed with sir). Every number below is checked against the code by `tests/test_risk_validation_doc.py`.

The score is a heuristic ranking tool. These checks show that it is internally consistent and stable under reasonable changes of its weights. They do **not** show that it is calibrated, because there is no ground truth for a probability.

## 1. Reference cases

The four cases of plan v3 section 4, computed by `src/risk_score.py` (test `test_worked_reference_values`):

| Case | Quantum % | Classical % | Overall % |
|---|---|---|---|
| RSA-512 without padding | 84.1 | 100.0 | 90.4 |
| RSA-1024 without padding | 81.6 | 80.0 | 80.9 |
| RSA-2048 with OAEP | 79.1 | 8.5 | 50.8 |
| ML-KEM-768 + AES-256-GCM | 4.5 | 5.0 | 4.7 |

The code reproduces the plan's values to the decimal.

## 2. Reference order

The expected order is RSA-512 without padding, then RSA-1024 without padding, then RSA-2048 with OAEP, then ML-KEM-768 + AES-256-GCM. The scores are 90.4 > 80.9 > 50.8 > 4.7 (test `test_reference_order`). RSA-2048 with OAEP is still High because Shor's algorithm breaks it: padding fixes classical weaknesses only.

## 3. Monotonic behaviour

A bigger key or added protection must never raise a score. These tests guard it:

- `test_a_bigger_key_never_raises_the_score` and `test_f2_never_rises_with_key_size`: the score does not rise with the key size.
- `test_adding_padding_never_raises_the_score`: more padding or a sounder construction never raises the score.
- `test_exposure_alone_cannot_push_a_strong_layer_up`: exposure cannot lift a strong layer.
- `test_smaller_z_never_lowers_the_score`: a nearer quantum computer never lowers the score.
- `test_a_bigger_confirmed_size_never_raises_the_layer_score` and `test_video_size_scenarios_never_rise_with_the_size`: the same, on the real findings of the two projects.

## 4. Gating

F5 (data lifetime) only matters for algorithms a quantum computer breaks, and F6 (exposure) only matters in proportion to the layer's weakness. Tests: `test_f5_is_gated_by_f1`, `test_f6_eff_uses_the_layer_weakness`. This is why the ML-KEM layer scores 4.7 and not more.

## 5. Sensitivity to the weights

`python -m src.risk_sensitivity`: each weight changed by 20 percent one at a time (16 sets) plus 1000 random draws, 1017 weight sets in all, each scored at Z = 5, 10 and 20. Overall % of the encryption layer, lowest to highest:

| Case | Z = 5 | Z = 10 | Z = 20 |
|---|---|---|---|
| Image, before | 100.0 to 100.0 | 93.6 to 96.9 | 86.1 to 93.4 |
| Image, after | 5.0 to 5.0 | 4.6 to 4.8 | 4.1 to 4.6 |
| Video, before | 71.0 to 81.1 | 67.1 to 77.1 | 61.6 to 72.4 |
| Video, after | 4.9 to 4.9 | 4.5 to 4.7 | 4.0 to 4.4 |

- **The rankings are stable.** Image before > video before, image before > image after and video before > video after each hold in all 3051 of 3051 combinations of weight set and Z (test `test_the_three_rankings_are_stable`).
- **The band of the video layer is not stable.** At the base weights it is High, but at Z = 5 and Z = 10 some weight sets push it into Critical. Say "High, close to the Critical limit" in a report, not just "High".
- Both migrated cases stay Low in every weight set.
- Only the weights change. Thresholds, factor definitions and X, Y are not varied, and only the encryption layer is in the study.

## 6. Consistency with the attacks

This is an ordering check at the level "broken" against "not broken". It is not a calibration.

- Plan v3 section 2 reports a break of the image project's key on a local 31-bit copy and of the video project's key on a local 95-bit copy. These were reported by Tarun and are **not re-measured here**.
- The Q1 and Q2 runs factor N = 15 and N = 21 on the simulator with measured evidence (records in `data/quantum_runs.json`, checked by the evidence gate).
- The layers that use textbook RSA score highest: 95.5 for the image project and 71.8 for the video encryption layer. The ML-KEM + AES-GCM replacement, which none of these attacks breaks, scores 4.7 and 4.6.
- **Still to do:** compare with `docs/attack_evidence.md` (attacks on the pinned code and on the PQC variants) when it exists, and check that every layer that was really broken scores above every layer that was not.

## 7. Analyzer consistency

The analyzer's score for an uploaded image must equal the engine's score for the same configuration: same engine, no second formula. The analyzer's quantum stage and estimate branch use `src/risk_score.py` directly (F1, F2 and the logical-qubit count). The report builder is not finished, so the end-to-end equality test is still to do.

## 8. Limits of the weights and of this validation

- The weights are our choice. They are not fitted to data. Plan v3 proposed them and the sensitivity study shows how far the answer moves.
- X, Y, Z and exposure are assumptions until sir agrees them. Z is shown as 5, 10 and 20.
- Several readings were ours: the F3 band edges, F4 = 5 for AES-GCM, OAEP and any sound keyed construction, the worst-case rule when a layer has several key sizes, and applying the weakest-link rule to the quantum % and the classical % (docs/risk_model.md, section 7).
- The inputs of the video frame key and CRC32 layers are our proposals. Plan v3 gives no F4 or F6 for them, and they are not in the sensitivity study.
- The migrated configuration is scored, not measured on running prototypes. Its floor (4.7 to 7.0) comes from F1 being 5 to 10, not from a measured weakness.
- Every quantum result is Aer simulator, toy size. Nothing here is evidence that RSA-1024 or RSA-2048 can be broken today.

## 9. Re-running the checks

```
python -m pytest -q tests/test_risk_score.py tests/test_risk_pipeline.py tests/test_weights_frozen.py tests/test_risk_validation_doc.py
python -m src.risk_pipeline --project both
python -m src.risk_sensitivity
python -m src.risk_before_after
```
