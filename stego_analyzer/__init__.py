"""stego_analyzer - read a stego image made by OUR two projects, work out what it hides, and score the risk.

Pipeline (stego_analyzer/pipeline.py):
    extract.py         read the image and the hidden container (two embedding mechanisms)
    detect_method.py   which mechanism: LSB (image project), XOR-LSB (video project's embedder), or none recognised
    cipher_identify.py what the hidden payload is: RSA blocks, ML-KEM hybrid blob, plain text, or unrecognised
    toy_attack.py      toy-size RSA only: adapts quantum_stage.py (the one Shor route, gate-level Q2, Aer simulator, never classical)
                       to the analyzer's blocks
    quantum_stage.py   the Shor circuit stage; estimate.py: the labelled estimate for bigger moduli
    keyless.py         no public key: read tiny textbook-RSA payloads by a classical search (labelled), Shor confirms toy keys
    report.py          techniques, risk % from the same engine as the risk page, recommendation, CSV and PDF

The analyzer only knows the formats of this project. It says "unrecognised" for anything else and cannot prove
that an image is clean.
"""
