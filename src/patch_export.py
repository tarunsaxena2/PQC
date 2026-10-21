"""
patch_export.py - what the website does with the patches of a scan (Solo plan, Day 25). No Streamlit here.

    restore(patch, sources)        rebuild patch.new_source (scan_service drops it to keep the session small)
    verify_one(patch, sources)     restore, run patch_verify.verify_patch, drop new_source again
    verify_all(patches, sources, progress)
    badge(patch)                   "Executed" / "Syntax-verified" / "Not verified" / "Failed: ..." / "No patch"
    merged_texts(patches, sources) ({file: text with every patch of the file applied}, [(finding id, why skipped)])
    combined_diff(patches, sources) one unified diff for the whole scan: `git apply migration.patch`
    patch_zip(patch)               one patch: diff + new files + notes
    bundle_zip(patches, sources)   everything: migration.patch, patched files, new files, dependencies, notes

Patches are computed on the ORIGINAL file, so several patches of one file are merged with apply_edits; a
patch that overlaps an earlier one is left out of the merge (and listed) instead of silently losing a change.
Nothing here writes to disk or runs uploaded code; verification runs patch_verify (our own round-trip tests and
a syntax check of the patched text).
"""
import io
import posixpath
import re
import zipfile

import patch_core as core

VERIFIED_LABELS = ("Executed", "Syntax-verified")


def _edits(patch):
    return [tuple(e) for e in patch.edits] or [(patch.edit_line or patch.line, patch.after)]


def restore(patch, sources):
    """Fill patch.new_source from the kept original text. Returns the patch."""
    if patch.status == "generated" and not patch.new_source:
        source = (sources or {}).get(patch.file)
        if source is not None:
            patch.new_source = core.apply_edits(source, _edits(patch), patch.imports)
    return patch


def verify_one(patch, sources, timeout=60):
    """Verify one patch (needs its original file in `sources`). Returns the patch."""
    import patch_verify
    if patch.status != "generated":
        return patch
    restore(patch, sources)
    if not patch.new_source:
        patch.verified = False
        patch.verification = {"method": "none", "syntax": None, "minimal_change": None, "roundtrip": None,
                              "detail": "the original file was not kept, so the patch cannot be rebuilt for checking"}
        return patch
    try:
        patch_verify.verify_patch(patch, timeout)
    finally:
        patch.new_source = ""
    return patch


def verify_all(patches, sources, progress=None, timeout=60):
    """Verify every generated patch. progress(done, total, patch) is called after each one."""
    todo = [p for p in patches if p.status == "generated"]
    for i, p in enumerate(todo, 1):
        verify_one(p, sources, timeout)
        if progress:
            progress(i, len(todo), p)
    return patches


def badge(patch):
    """A short, honest label for what has been checked about a patch."""
    if patch.status != "generated":
        return "No patch"
    v = getattr(patch, "verification", None)
    if not v:
        return "Not verified"
    if v.get("method") == "none" or v.get("syntax") is None:
        return "Not verified (a tool is missing)" if v.get("method") != "none" else "Not verified"
    if v.get("syntax") is False:
        return "Failed: the patched code does not parse"
    if v.get("roundtrip") is False:
        return "Failed: the round-trip test"
    if v.get("minimal_change") is False:
        return "Failed: it changes more than the finding"
    level = v.get("level")
    if level == "executed" or (level is None and patch.verified):
        return "Executed"
    return "Syntax-verified"


def is_verified(patch):
    return badge(patch) in VERIFIED_LABELS


# ---------------------------------------------------------------------------
# merging and diffs
# ---------------------------------------------------------------------------
def merged_texts(patches, sources):
    """({file: patched text}, skipped [(finding_id, reason)]): all generated patches of a file applied together."""
    by_file = {}
    for p in patches:
        if p.status == "generated":
            by_file.setdefault(p.file, []).append(p)
    out, skipped = {}, []
    for file, group in sorted(by_file.items()):
        source = (sources or {}).get(file)
        if source is None:
            skipped += [(p.finding_id, "the original file was not kept") for p in group]
            continue
        edits, imports = [], []
        for p in group:
            mine = _edits(p)
            try:
                core.apply_edits(source, edits + mine, [])
            except ValueError:
                skipped.append((p.finding_id, "overlaps another patch on the same lines; apply it separately"))
                continue
            edits += mine
            imports += p.imports
        out[file] = core.apply_edits(source, edits, imports)
    return out, skipped


def _unique(patches, attr):
    """{path: text} of added_files / modified_files over all generated patches; the first one wins."""
    seen = {}
    for p in patches:
        if p.status == "generated":
            for rel, text in getattr(p, attr).items():
                seen.setdefault(rel, text)
    return seen


def combined_diff(patches, sources):
    """(unified diff for the whole scan, skipped list). Applies to the original tree with `git apply`."""
    texts, skipped = merged_texts(patches, sources)
    parts = [core.unified(sources[f], t, f) for f, t in sorted(texts.items())]
    parts += [core.new_file_diff(rel, text) for rel, text in sorted(_unique(patches, "added_files").items())]
    for rel, new in sorted(_unique(patches, "modified_files").items()):
        old = (sources or {}).get(rel)
        if old is not None:
            parts.append(core.unified(old, new, rel))
    return "".join(parts), skipped


# ---------------------------------------------------------------------------
# text files for the bundle
# ---------------------------------------------------------------------------
def dependencies_md(patches):
    gen = [p for p in patches if p.status == "generated"]
    pip, npm, maven = [], [], []
    for p in gen:
        for d in p.deps:
            bucket = maven if d.startswith("org.bouncycastle:") else npm if (d.startswith("@") or p.language in (
                "javascript", "typescript")) else pip
            if d not in bucket:
                bucket.append(d)
    lines = ["# Dependencies the patches need", ""]
    if pip:
        lines += ["## Python", "", "```", "pip install " + " ".join('"%s"' % d for d in sorted(pip)), "```", ""]
    if npm:
        lines += ["## JavaScript", "", "```", "npm install " + " ".join(sorted(npm)),
                  "```", "", "Node.js 20.19+ or 22.12+ is needed to load the ES-module-only packages with require().", ""]
    if maven:
        lines += ["## Java (Maven / Gradle)", ""] + ["- `%s`" % d for d in sorted(maven)]
        edited = sorted(_unique(gen, "modified_files"))
        lines += ["", "Build files edited by the patch: " + (", ".join(edited) if edited else
                                                              "none found, add the dependency by hand."), ""]
    if not (pip or npm or maven):
        lines += ["No extra dependencies.", ""]
    lines += ["These libraries are open-source implementations of the NIST standards, several of them educational or "
              "not FIPS-validated. For production prefer a validated provider (liboqs, OpenSSL 3.5+, BouncyCastle FIPS).",
              ""]
    return "\n".join(lines)


def notes_md(patches):
    lines = ["# Patch notes", ""]
    for p in patches:
        head = "%s:%s  %s (%s)" % (p.file, p.line, p.primitive, p.purpose)
        if p.status != "generated":
            lines += ["## %s: no patch" % head, "", (p.notes[0] if p.notes else "No template for this finding."), ""]
            continue
        lines += ["## %s: %s" % (head, p.template), "", "Checked: **%s**" % badge(p), ""]
        lines += ["- " + n for n in p.notes] + [""]
    return "\n".join(lines)


def _safe_path(rel):
    """A relative path that cannot leave the folder it is written into."""
    parts = [x for x in posixpath.normpath(str(rel).replace("\\", "/")).split("/") if x not in ("", ".", "..")]
    return "/".join(parts) or "file"


def _slug(text):
    return re.sub(r"[^\w.-]+", "_", text).strip("_")[:80] or "patch"


README = """PQC Migration Advisor: patch bundle

migration.patch      every patch of the scan in one diff:  git apply --check migration.patch  then  git apply migration.patch
patched_files/       the changed files with all patches applied (for comparing)
new_files/           helper files the patches add (the PQC wrappers)
patches/             one diff per finding, if you want to apply them one by one
DEPENDENCIES.md      the libraries to install
NOTES.md             what to do by hand for each finding, and how far each patch was checked

Nothing was applied to your repository. Review every change and run your own tests: the patches cover the
common shapes of each primitive, and "Executed" or "Syntax-verified" says what was checked, not that your
application is correct. Data and keys made with the old algorithm cannot be read with the new one.
"""


def patch_zip(patch):
    """One patch as a zip: the diff, the files it adds or edits, and its notes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("patch.diff", patch.diff or "")
        for rel, text in patch.added_files.items():
            z.writestr("new_files/" + _safe_path(rel), text)
        for rel, text in patch.modified_files.items():
            z.writestr("modified_files/" + _safe_path(rel), text)
        z.writestr("NOTES.md", notes_md([patch]))
    return buf.getvalue()


def bundle_zip(patches, sources):
    """Everything for the whole scan in one zip. Returns bytes."""
    diff, skipped = combined_diff(patches, sources)
    texts, _ = merged_texts(patches, sources)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        readme = README
        if skipped:
            readme += "\nLeft out of migration.patch:\n" + "".join("- %s: %s\n" % s for s in skipped)
        z.writestr("README.txt", readme)
        z.writestr("migration.patch", diff)
        z.writestr("DEPENDENCIES.md", dependencies_md(patches))
        z.writestr("NOTES.md", notes_md(patches))
        for rel, text in sorted(texts.items()):
            z.writestr("patched_files/" + _safe_path(rel), text)
        for rel, text in sorted(_unique(patches, "added_files").items()):
            z.writestr("new_files/" + _safe_path(rel), text)
        for n, p in enumerate((p for p in patches if p.status == "generated"), 1):
            z.writestr("patches/%03d_%s_line%s.diff" % (n, _slug(p.file), p.line), p.diff or "")
    return buf.getvalue()
