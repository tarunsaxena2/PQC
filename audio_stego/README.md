# audio_stego: the audio steganography engine

This folder is the engine of the second project, **PQC (ML-KEM) Hybrid Audio Steganography**
(https://github.com/tarunsaxena2/PQC-Final), brought into the PQC Migration Advisor dashboard. The web app shows it as the **Stego Lab**
(sidebar: Overview, Hide in audio, Decrypt and measure, Compare 3 audios).

## What is here, and what is not

| Folder | What | Used for |
|---|---|---|
| `code/` | the engine: key layer (ML-KEM-512/768/1024, hybrids, scrypt key files), container, DCT + QIM audio layer, facades | hide and extract |
| `dashboard/` | **five** modules of the original dashboard: `pipeline`, `metrics`, `compare`, `extras`, `pdf_report` | the measurements and the PDF |
| `scripts/` | `e5_imperceptibility`, `e7_robustness`, `e9_steganalysis` | imported by the modules above |
| `audio/carriers/` | two sample clips (`music1.wav`, `speech1.wav`) and the clip lists | the "sample clip" choice on the Hide page |
| `tests/` | nine of the engine's own test files | `python -m pytest audio_stego/tests -q` |
| `SOURCE.json` | the source commit and the SHA-256 of every file | proves nothing was edited |

**Not brought over, on purpose:** the original Streamlit user interface (`stego_app.py`, `*_ui.py`, `app.py`, `style.py`), because the
web app has its own pages; and about 220 MB of recordings, results, report, slides and references. The engine files are byte for byte
the original: they are checked against `SOURCE.json` by `tests/test_audio_stego_source.py`.

## How the web app uses it

`backend/stego_service.py` imports the modules and does what the Streamlit app did around them: keep the files of a run for a few minutes,
shape the results for a browser, delete everything afterwards. `backend/stego_compare.py` is the compare page's calculations without
Streamlit or Plotly. The API is in `backend/routers/stego.py` (`/stego/...`).

## Things to know

- **ML-KEM back-end.** The engine uses liboqs when it is installed, then OpenSSL, then a pure-Python implementation. Without liboqs the pages say so and the timings are **not** the project's headline results. Signatures (ML-DSA-65) need liboqs and are shown as unavailable without it.
- **Python.** The original project is pinned to Python 3.14; this app runs on 3.12 and the engine's tests pass there.
- **The sample clips' licences.** The original `audio/carriers/sources.csv` has empty source and licence columns. Before the clips are published anywhere, fill them in (or replace the clips with your own recordings).
- `code/pqc_stego_benchmark.py` is the original command-line benchmark tool. Its `--dashboard` option would start the original Streamlit viewer if Streamlit were installed; nothing here uses that option and nothing in the web app needs Streamlit.
- The original `README.md`, notes and report stay in the source repository.
