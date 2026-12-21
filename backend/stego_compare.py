"""
stego_compare.py - the "compare three audios" calculations, without any web or UI code.

Ported from the teacher's Streamlit page (dashboard/compare_ui.py in PQC-Final) with Streamlit and Plotly removed: the page's
numbers and tables come from audio_stego/dashboard/compare.py unchanged; what lives here is what the page did around them
(chart data cut down to a size a browser can draw, the demo secret audio, the CSV and the PDF).
"""
import csv
import io
import wave
from datetime import datetime

import numpy as np

CHART_POINTS = 1500
NAMES = ("1 original cover", "2 stego", "3 recovered hidden audio")


def fmt(v):
    """The teacher's number format, so the CSV and the PDF read the same as the original dashboard."""
    if isinstance(v, str):
        return v
    if isinstance(v, (int, np.integer)):
        return "{:,}".format(int(v))
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return "not available"
    if np.isinf(v):
        return "infinite" if v > 0 else "-infinite"
    return "%.6g" % v if abs(v) < 0.01 and v != 0 else "%.4f" % v if abs(v) < 10 else "%.2f" % v


def demo_wav(seconds=2.0, rate=8000):
    """A short 16-bit mono WAV (two tones) to use as the secret audio when the person has none."""
    t = np.arange(int(seconds * rate)) / rate
    x = (9000 * np.sin(2 * np.pi * 440 * t) * np.minimum(1, 4 * t) + 5000 * np.sin(2 * np.pi * 660 * t)).astype(np.int16)
    b = io.BytesIO()
    with wave.open(b, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(x.tobytes())
    return b.getvalue()


def _thin(a, n=CHART_POINTS):
    """At most n evenly spaced points of a 1-D array."""
    a = np.asarray(a)
    if len(a) <= n:
        return a
    return a[:: int(np.ceil(len(a) / n))]


def _clean(a):
    """JSON-safe list: NaN and infinity become None."""
    return [None if (isinstance(v, float) and not np.isfinite(v)) else v for v in np.asarray(a, dtype=float).tolist()]


def window(x, y, rate, start_s, ms, points=3000):
    """Cover and stego waveform of one window (the first of the five charts)."""
    i0 = max(0, int(start_s * rate))
    i1 = min(len(x), i0 + max(1, int(ms / 1000 * rate)))
    idx = np.arange(i0, i1)
    step = max(1, int(np.ceil(len(idx) / points)))
    idx = idx[::step]
    return {"start_s": i0 / rate, "ms": (i1 - i0) / rate * 1000, "t": _clean(idx / rate),
            "cover": x[idx].astype(int).tolist(), "stego": y[idx].astype(int).tolist(), "duration_s": len(x) / rate}


def chart_data(C, x, y, z, rx, rz):
    """The other charts, thinned. C is the teacher's compare module (passed in so this file imports nothing from audio_stego)."""
    d = np.abs(y.astype(np.int32) - x.astype(np.int32))
    block = max(1, len(d) // CHART_POINTS)
    m = len(d) // block
    t = np.arange(len(x)) / rx
    per_block = {"t": _clean(t[: m * block : block]), "max_change": np.max(d[: m * block].reshape(m, block), axis=1).astype(int).tolist()} if m else {"t": [], "max_change": []}
    vals, counts = C.difference_histogram(x, y)
    keep = np.abs(vals) <= 20
    snr = C.frame_snr(x, y)
    snr_t = np.arange(len(snr)) * 1024 / rx
    step = max(1, int(np.ceil(len(snr) / CHART_POINTS)))
    spectra = []
    for c, r, name in ((x, rx, NAMES[0]), (y, rx, NAMES[1]), (z, rz, NAMES[2])):
        if c is None:
            continue
        seg = min(len(c), 1 << 15)
        sp = 20 * np.log10(np.abs(np.fft.rfft(c[:seg].astype(np.float64) * np.hanning(seg))) + 1e-9)
        freq = np.fft.rfftfreq(seg, 1 / r)
        k = max(1, int(np.ceil(len(sp) / 1000)))
        spectra.append({"name": name, "freq": _clean(freq[::k]), "level_db": _clean(sp[::k])})
    recovered = None
    if z is not None:
        k = max(1, len(z) // 4000)
        recovered = {"t": _clean((np.arange(len(z)) / rz)[::k]), "value": z[::k].astype(int).tolist()}
    return {"change_per_block": per_block,
            "difference_histogram": {"value": vals[keep].astype(int).tolist(), "count": counts[keep].astype(int).tolist()},
            "frame_snr": {"t": _clean(snr_t[::step]), "snr_db": _clean(snr[::step]), "guideline_db": 20},
            "spectra": spectra, "recovered_waveform": recovered}


def csv_bytes(sections):
    out = io.StringIO()
    w = csv.writer(out)
    for title, rows in sections:
        w.writerow([title])
        for r in rows:
            w.writerow([fmt(c) if not isinstance(c, str) else c for c in r])
        w.writerow([])
    return out.getvalue().encode("utf-8")


def csv_sections(rows_a, rows_b, props):
    head = [("group", "parameter", "value", "unit", "threshold", "result")]
    sections = [("A. cover vs stego", head + [(r[0], r[1], r[2], r[3], r[5] or "", r[6]) for r in rows_a]),
                ("C. properties", [("property", "unit") + tuple(n for n, _ in props)]
                 + [(n, u) + tuple(p[1][i][1] for _, p in [(0, q) for q in props]) for i, (n, _, u) in enumerate(props[0][1])])]
    if rows_b:
        sections.insert(1, ("B. secret vs recovered", head + [(r[0], r[1], r[2], r[3], r[5] or "", r[6]) for r in rows_b]))
    return sections


def build_pdf(PDF, facts, rows_a, rows_b, props, x, y, rate):
    """PDF of this comparison: only values passed in are printed. The audio itself is not embedded."""
    from matplotlib.backends.backend_pdf import PdfPages
    buf = io.BytesIO()
    with PdfPages(buf) as pdf:
        doc = PDF._Doc(pdf)
        doc.banner("Cover, stego and recovered hidden audio", datetime.now().strftime("%Y-%m-%d %H:%M"))
        doc.heading("Extraction")
        doc.table(["Item", "Value"], [[k, v] for k, v in facts], [1.5, 3])
        doc.heading("A. Original cover against stego (computed)")
        doc.table(["Parameter", "Unit", "Value", "Threshold", "Result"],
                  [(n, u, fmt(v), t or "", ok) for g, n, v, u, m, t, ok in rows_a], [2.0, 0.8, 1.2, 0.9, 0.7], size=7.5)
        if rows_b:
            doc.heading("B. Original secret audio against recovered audio (computed)")
            doc.table(["Parameter", "Unit", "Value"], [(n, u, fmt(v)) for g, n, v, u, m, t, ok in rows_b], [2.2, 0.8, 1.4], size=7.5)
        if props:
            doc.heading("C. Properties of the audios")
            names = [p[0] for p in props]
            doc.table(["Property"] + names, [[props[0][1][i][0]] + [fmt(p[1][i][1]) + " " + props[0][1][i][2] for p in props]
                                             for i in range(len(props[0][1]))], [1.6] + [1.4] * len(names), size=7.5)
        t = np.arange(len(x)) / rate
        i1 = min(len(x), int(rate * 0.05))

        def wave_chart(ax):
            ax.plot(t[:i1], x[:i1], color=PDF.BLUE, lw=0.8, label=NAMES[0])
            ax.plot(t[:i1], y[:i1], color=PDF.ORANGE, lw=0.8, label=NAMES[1])
            ax.set_xlabel("time (s)", fontsize=7)
            ax.legend(fontsize=7)
        doc.heading("First 50 ms: cover and stego")
        doc.chart(0.2, wave_chart)
        doc.note("Objective measures only: no listening test, no PESQ. Cover and recovered audio have different content, so distortion "
                 "measures between them are not meaningful and are not reported. Message, passphrase and keys are not in this report.")
        doc.close()
    return buf.getvalue()
