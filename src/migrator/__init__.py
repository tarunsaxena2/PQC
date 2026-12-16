"""
migrator - Week 3: turn findings into reviewable patches, apply the chosen ones to a COPY, and check the result.

    plan.build_plan(root, findings)         -> [Item]  one per (file, level); nothing on disk changes
    apply.apply_selected(...)               -> copy the tree and apply the chosen items
    test_runner.run_project_tests(root)     -> run the project's own tests in a subprocess with a timeout
    flow.migrate(...)                       -> plan + apply + verify + tests + rollback + ZIP, in one call

Patch levels (the label the website shows):

    A  safe auto-patch      SHA-1/MD5 -> SHA-256 in a security context; a freshly generated 16-byte AES key -> 32 bytes
    B  protocol change      RSA / ECDH / DH key exchange -> HybridKEM (X25519 + ML-KEM-768). Needs the peer to change too.
    C  suggestion only      signatures (ML-DSA is not a drop-in), ECB, hard-coded keys, unclear hashes, non-Python files.
                            Never applied.

Everything here only READS the uploaded code (libcst parses it, nothing is imported or executed) except
test_runner, which runs the project's own tests on purpose and says so.
"""
LEVELS = {
    "A": "Safe auto-patch",
    "B": "Protocol change (hybrid KEM)",
    "C": "Suggestion only",
}
