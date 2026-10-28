"""risk_score.py - the Phase 2 risk score (Team Task Plan v3, section 4).

Six factors, each 0 to 100, higher = riskier. All weights and thresholds are read from
data/risk_weights.json; nothing is hard-coded here.

    F1 quantum exposure     F2 qubit cost            F3 classical key weakness
    F4 construction         F5 data lifetime (Mosca) F6 exposure

    Quantum %   = 0.50 F1 + 0.25 F2 + 0.25 F5_eff             F5_eff = F5 x F1 / 100
    Classical % = 0.40 F3 + 0.30 F4 + 0.30 F6_eff             F6_eff = F6 x max(F3, F4) / 100
    Overall %   = 0.60 Quantum + 0.40 Classical
    Project     = 0.70 x worst layer + 0.30 x average of layers

A factor that does not apply to a layer is left out and the other weights of its group are re-scaled
(F2 and F3 apply only to Shor-broken public-key layers; if F3 does not apply, F6_eff uses F4 alone).

Layer input (a dict):
    f1_kind        "shor" | "grover" | "nist_pqc" | "non_crypto" (a checksum such as CRC32: no quantum attack applies)
    modulus_bits   key or modulus size n, required for "shor" layers, ignored otherwise
    effective_bits security left after Grover (key bits // 2 for AES, preimage bits // 2 for a hash);
                   required for "grover"
    f4_level       a key of "f4" in the weights file
    f6_kind        a key of "f6" in the weights file

Bands use the score rounded to one decimal, so the number shown and the band always agree.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

WEIGHTS_PATH = Path(__file__).resolve().parents[1] / "data" / "risk_weights.json"
F1_KINDS = ("shor", "grover", "nist_pqc", "non_crypto")
_GROUPS = ("quantum", "classical", "overall", "project")
_cache: dict = {}


# ----------------------------------------------------------------------------- weights file
def validate_weights(w: dict) -> None:
    """Raise ValueError if the weights file is inconsistent."""
    for group in _GROUPS:
        values = w[group].values()
        if any(v < 0 for v in values) or abs(sum(values) - 1.0) > 1e-9:
            raise ValueError(f"weights in '{group}' must be >= 0 and add up to 1")
    thresholds = [t for t, _ in w["bands"]]
    if thresholds != sorted(thresholds, reverse=True) or thresholds[-1] != 0:
        raise ValueError("bands must go from the highest limit down and end at 0")
    scores = list(w["f4"].values()) + list(w["f6"].values()) + [w["f1"]["shor_broken"], w["f1"]["nist_pqc"],
             w["f1"]["grover_below"], w["f1"]["non_crypto"], w["f3"]["otherwise"]] + [s for _, s in w["f1"]["grover_effective_bits"]] \
             + [s for _, s in w["f3"]["upper_exclusive"]]
    if any(not 0 <= s <= 100 for s in scores):
        raise ValueError("every factor score in the weights file must be between 0 and 100")


def load_weights(path: Path | str | None = None) -> dict:
    """Read and validate the weights file (the default file is cached)."""
    if path is None and "default" in _cache:
        return _cache["default"]
    weights = json.loads(Path(path or WEIGHTS_PATH).read_text(encoding="utf-8"))
    validate_weights(weights)
    if path is None:
        _cache["default"] = weights
    return weights


def _w(w):
    return w if w is not None else load_weights()


# ----------------------------------------------------------------------------- the six factors
def grover_effective_bits(bits: int) -> int:
    """Security left after Grover's quadratic speed-up: half the key (or preimage) bits."""
    return bits // 2


def f1(kind: str, effective_bits: int | None = None, w: dict | None = None) -> float:
    """F1 quantum exposure."""
    w = _w(w)
    if kind == "shor":
        return float(w["f1"]["shor_broken"])
    if kind == "nist_pqc":
        return float(w["f1"]["nist_pqc"])
    if kind == "non_crypto":
        return float(w["f1"]["non_crypto"])
    if kind == "grover":
        if effective_bits is None:
            raise ValueError("a grover layer needs effective_bits")
        for minimum, score in w["f1"]["grover_effective_bits"]:
            if effective_bits >= minimum:
                return float(score)
        return float(w["f1"]["grover_below"])
    raise ValueError(f"f1_kind must be one of {F1_KINDS}, not {kind!r}")


def logical_qubits(modulus_bits: int) -> int:
    """2n + 3 logical qubits for Shor on an n-bit modulus (Beauregard)."""
    return 2 * modulus_bits + 3


def f2(modulus_bits: int, w: dict | None = None) -> float:
    """F2 qubit cost: cheap attacks score high, expensive ones low, limited to the min..max range."""
    if modulus_bits < 1:
        raise ValueError("modulus_bits must be at least 1")
    p = _w(w)["f2"]
    raw = 100 * (1 - (math.log10(logical_qubits(modulus_bits)) - p["offset"]) / p["span"])
    return min(p["max"], max(p["min"], raw))


def f3(modulus_bits: int, w: dict | None = None) -> float:
    """F3 classical key weakness from the size in use."""
    if modulus_bits < 1:
        raise ValueError("modulus_bits must be at least 1")
    p = _w(w)["f3"]
    for upper, score in p["upper_exclusive"]:
        if modulus_bits < upper:
            return float(score)
    return float(p["otherwise"])


def f4(level: str, w: dict | None = None) -> float:
    """F4 construction weakness, from a named level."""
    levels = _w(w)["f4"]
    if level not in levels:
        raise ValueError(f"f4_level must be one of {sorted(levels)}, not {level!r}")
    return float(levels[level])


def f5(x: float, y: float, z: float) -> float:
    """F5 data lifetime (Mosca): 100 (X + Y) / Z, limited to 100."""
    if z <= 0:
        raise ValueError("Z must be greater than 0")
    if x < 0 or y < 0:
        raise ValueError("X and Y must not be negative")
    return min(100.0, 100.0 * (x + y) / z)


def f5_eff(f5_value: float, f1_value: float) -> float:
    """F5 gated by F1: the Mosca test only matters for quantum-vulnerable algorithms."""
    return f5_value * f1_value / 100.0


def f6(kind: str, w: dict | None = None) -> float:
    """F6 exposure of the ciphertext, from a named kind."""
    kinds = _w(w)["f6"]
    if kind not in kinds:
        raise ValueError(f"f6_kind must be one of {sorted(kinds)}, not {kind!r}")
    return float(kinds[kind])


def f6_eff(f6_value: float, f3_value: float | None, f4_value: float) -> float:
    """F6 gated by the layer's weakness; if F3 does not apply, F4 alone."""
    weakness = f4_value if f3_value is None else max(f3_value, f4_value)
    return f6_value * weakness / 100.0


# ----------------------------------------------------------------------------- formulas
def band(score: float, w: dict | None = None) -> str:
    """Band of a score (Low, Moderate, High, Critical), using the score rounded to one decimal."""
    rounded = round(score, 1)
    for limit, name in _w(w)["bands"]:
        if rounded >= limit:
            return name
    raise ValueError("score below 0")


def _weighted(parts: dict) -> float:
    """Weighted mean over the parts that apply: parts = {name: (weight, value or None)}."""
    used = [(wt, v) for wt, v in parts.values() if v is not None]
    return sum(wt * v for wt, v in used) / sum(wt for wt, _ in used)


def score_layer(layer: dict, assumptions: dict | None = None, w: dict | None = None) -> dict:
    """Score one layer. assumptions = {"X", "Y", "Z"} (default: the provisional values in the weights file)."""
    w = _w(w)
    a = assumptions or w["assumptions"]
    kind = layer["f1_kind"]
    is_shor = kind == "shor"
    if is_shor and layer.get("modulus_bits") is None:
        raise ValueError("a shor layer needs modulus_bits")

    v1 = f1(kind, layer.get("effective_bits"), w)
    v2 = f2(layer["modulus_bits"], w) if is_shor else None
    v3 = f3(layer["modulus_bits"], w) if is_shor else None
    v4 = f4(layer["f4_level"], w)
    v5 = f5(a["X"], a["Y"], a["Z"])
    v5e = f5_eff(v5, v1)
    v6 = f6(layer["f6_kind"], w)
    v6e = f6_eff(v6, v3, v4)

    quantum = _weighted({"F1": (w["quantum"]["F1"], v1), "F2": (w["quantum"]["F2"], v2),
                         "F5": (w["quantum"]["F5"], v5e)})
    classical = _weighted({"F3": (w["classical"]["F3"], v3), "F4": (w["classical"]["F4"], v4),
                           "F6": (w["classical"]["F6"], v6e)})
    overall = w["overall"]["quantum"] * quantum + w["overall"]["classical"] * classical
    return {"factors": {"F1": v1, "F2": v2, "F3": v3, "F4": v4, "F5": v5, "F5_eff": v5e, "F6": v6, "F6_eff": v6e},
            "quantum": quantum, "classical": classical, "overall": overall, "band": band(overall, w)}


def _weakest_link(values: list, w: dict) -> float:
    return w["project"]["worst_layer"] * max(values) + w["project"]["average_layers"] * (sum(values) / len(values))


def score_project(layer_scores: list, w: dict | None = None) -> dict:
    """Project score from the layer results of score_layer(): 0.7 x worst + 0.3 x average.

    The rule is given for the project score. Applying the same rule to the quantum % and the classical %
    is an extension (see docs/risk_model.md).
    """
    w = _w(w)
    if not layer_scores:
        raise ValueError("a project needs at least one layer")
    out = {key: _weakest_link([s[key] for s in layer_scores], w) for key in ("quantum", "classical", "overall")}
    out["band"] = band(out["overall"], w)
    return out


def score_over_z(layer: dict, scenarios: list | None = None, assumptions: dict | None = None,
                 w: dict | None = None) -> list:
    """Score a layer for each Z scenario (default 5, 10, 20), other assumptions unchanged."""
    w = _w(w)
    base = dict(assumptions or w["assumptions"])
    return [{"Z": z, **score_layer(layer, {**base, "Z": z}, w)} for z in (scenarios or base.get("Z_scenarios", [5, 10, 20]))]
