"""
nist_timeline.py - the NIST post-quantum milestones shown on the Roadmap page.

IMPORTANT: every entry has verified=False until YOU check it against the official NIST page named in `source`
(roadmap rule: "NIST dates: verify from the official source before you write them in the report"). The page shows
a visible "check before quoting" note while any entry is unverified. After checking an entry, set verified=True
and write the date you checked in `checked_on`.
"""
TIMELINE = [
    {"id": "fips-203-204-205", "date": "2024-08-13", "status": "final",
     "title": "FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) published",
     "detail": "The first three post-quantum standards: a key-encapsulation mechanism and two signature schemes.",
     "source": "https://csrc.nist.gov/projects/post-quantum-cryptography", "verified": False, "checked_on": None},
    {"id": "ir-8547-draft", "date": "2024-11-12", "status": "draft",
     "title": "NIST IR 8547 (initial public draft): transition to post-quantum cryptography",
     "detail": "Proposes deprecating quantum-vulnerable public-key algorithms (112-bit security) after 2030 and "
               "disallowing them after 2035. It is a draft: confirm its current state.",
     "source": "https://csrc.nist.gov/pubs/ir/8547/ipd", "verified": False, "checked_on": None},
    {"id": "hqc-selected", "date": "2025-03-11", "status": "selected",
     "title": "HQC selected as a backup key-encapsulation mechanism",
     "detail": "A code-based alternative to ML-KEM. A draft standard follows; confirm its state.",
     "source": "https://csrc.nist.gov/projects/post-quantum-cryptography", "verified": False, "checked_on": None},
    {"id": "fn-dsa", "date": None, "status": "pending",
     "title": "FN-DSA (Falcon): FIPS 206",
     "detail": "A third signature standard was in preparation. Check on the NIST page whether it is published.",
     "source": "https://csrc.nist.gov/projects/post-quantum-cryptography", "verified": False, "checked_on": None},
]


def timeline():
    return [dict(e) for e in TIMELINE]


def all_verified():
    return all(e["verified"] for e in TIMELINE)
