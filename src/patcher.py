"""
patcher.py - generate PQC migration patches for findings (Solo plan, Day 17).

    generate_patch(finding, source_text)      -> Patch (status "generated" or "unsupported")
    generate_patches(findings, root)          -> [Patch], reads the files under root
    merged_sources(patches, root)             -> {file: patched text} (several patches per file merged)
    patched_copy(patches, root)               -> context manager: a temporary COPY of root with the
                                                 patches applied. The original folder is never changed.

CLI (run from the repo root):
    python src/patcher.py outputs/findings.json --root data/targets/final-year-part1 --list
    python src/patcher.py outputs/findings.json --root data/targets/final-year-part1 --only rsa_utils.py:45

Patches are text only. `verified` stays False until the equivalence harness (Day 19) has run them.
"""
import json
import os
import shutil
import sys
import tempfile
from contextlib import contextmanager

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import patch_core as core  # noqa: E402
import patch_templates_py  # noqa: E402,F401  (importing registers the Python templates)
import patch_templates_py_more  # noqa: E402,F401
import patch_templates_py_sign  # noqa: E402,F401
import patch_templates_java  # noqa: E402,F401
import patch_templates_js  # noqa: E402,F401
import quantum_mapper as qm  # noqa: E402

SKIP_DIRS = (".git", "node_modules", "__pycache__", "venv", ".venv")


BUILD_FILES = ("pom.xml", "build.gradle.kts", "build.gradle")


def attach_build_changes(patches, root):
    """For Java patches: add BouncyCastle to the nearest pom.xml / build.gradle and show it in the diff.

    Looks from the patched file's folder up to root. Without a build file the dependency lines are
    given in the notes instead.
    """
    for p in patches:
        if p.status != "generated" or not any(d.startswith("org.bouncycastle:") for d in p.deps):
            continue
        folder = os.path.dirname(os.path.join(root, p.file))
        root_abs = os.path.abspath(root)
        found = None
        while True:
            for name in BUILD_FILES:
                if os.path.isfile(os.path.join(folder, name)):
                    found = os.path.join(folder, name)
                    break
            if found or os.path.abspath(folder) == root_abs or os.path.dirname(folder) == folder:
                break
            folder = os.path.dirname(folder)
        if not found:
            p.notes.append("No pom.xml or build.gradle found under the scan folder: add the BouncyCastle "
                           "dependency to your build by hand (lines above).")
            continue
        old = read_text(found)
        name = os.path.basename(found)
        new = (patch_templates_java.add_maven_dependency(old) if name == "pom.xml"
               else patch_templates_java.add_gradle_dependency(old, kts=name.endswith(".kts")))
        rel = os.path.relpath(found, root).replace("\\", "/")
        if new != old:
            p.modified_files[rel] = new
            p.diff += core.unified(old, new, rel)
        else:
            p.notes.append("%s already lists BouncyCastle (or could not be edited): check the version is 1.79 or newer." % rel)


def finding_id(f):
    return "%s:%s:%s" % (f.get("project") or "", f.get("file"), f.get("line"))


def _canonical(primitive):
    try:
        return qm.canonical_primitive(primitive) or str(primitive)
    except Exception:
        return str(primitive)


def generate_patch(finding, source_text):
    """Build the patch for one finding from the text of its file. Never raises for odd input."""
    language = finding.get("language") or "unknown"
    primitive = _canonical(finding.get("primitive"))
    purpose = finding.get("usage_purpose") or "unknown"
    patch = core.Patch(finding_id=finding_id(finding), file=str(finding.get("file")),
                       line=int(finding.get("line") or 0), language=language,
                       primitive=primitive, purpose=purpose)
    templates = core.REGISTRY.get((language, primitive, purpose), [])
    if not templates:
        patch.status = "unsupported"
        patch.notes = ["No template for (%s, %s, %s) yet; the recommendation text still applies."
                       % (language, primitive, purpose)]
        return patch
    if source_text is None:
        patch.status = "unsupported"
        patch.notes = ["Source file not found under the scan folder."]
        return patch
    lines = source_text.split("\n")
    if not 1 <= patch.line <= len(lines):
        patch.status = "unsupported"
        patch.notes = ["Line %d is outside the file." % patch.line]
        return patch
    reasons = []
    for template in templates:
        try:
            rewrite = template(source_text, finding)
        except Exception as exc:                      # a template bug must not break a scan
            rewrite = None
            reasons.append("Template %s failed: %s" % (template.__name__, exc))
        if isinstance(rewrite, str):                  # recognised, but cannot be patched safely
            reasons.append(rewrite)
            continue
        if rewrite is None:
            continue
        patch.template = rewrite.template or template.__name__
        patch.edits = [list(e) for e in rewrite.edits]
        patch.edit_line, patch.edit_end_line = rewrite.edits[0][0], max(e[1] for e in rewrite.edits)
        patch.before = "\n".join(l for first, last, _t in rewrite.edits for l in lines[first - 1:last])
        patch.after = "\n".join(l for _f, _l, t in rewrite.edits if t is not None for l in t.split("\n"))
        patch.imports = list(rewrite.imports)
        patch.deps = list(rewrite.deps)
        patch.notes = list(rewrite.notes)
        patch.added_files = dict(rewrite.added_files)
        patch.new_source = core.apply_edits(source_text, rewrite.edits, rewrite.imports)
        patch.diff = core.unified(source_text, patch.new_source, patch.file) + "".join(
            core.new_file_diff(path, content) for path, content in sorted(patch.added_files.items()))
        return patch
    patch.status = "unsupported"
    patch.notes = reasons or ["Line %d does not have a call shape the %s template handles."
                              % (patch.line, (language, primitive, purpose))]
    return patch


def _index_below(root):
    """{file name: [paths]} of every file under root, skipping .git, venv, node_modules, ..."""
    index = {}
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            index.setdefault(name, []).append(os.path.join(folder, name))
    return index


def find_source(root, finding, index=None):
    """(path, note): the finding's file under root, or (None, reason).

    Order: root/file, root/<project>/file, then a search below root (the scanner records a path
    relative to the project, and real projects keep files in sub-folders). A name that matches
    more than one file is refused instead of guessed.
    """
    rel = str(finding.get("file") or "")
    for base in (root, os.path.join(root, str(finding.get("project") or ""))):
        path = os.path.join(base, rel)
        if os.path.isfile(path):
            return path, ""
    if index is None:
        index = _index_below(root)
    tail = "/" + rel.replace("\\", "/").lstrip("/")
    hits = [p for p in index.get(os.path.basename(rel), []) if ("/" + p.replace("\\", "/")).endswith(tail)]
    if len(hits) == 1:
        return hits[0], ""
    if len(hits) > 1:
        return None, ("More than one file named %s under the scan folder (%d). Pass --root of the "
                      "project this finding belongs to." % (rel, len(hits)))
    return None, "Source file not found under the scan folder."


def resolve_source(root, finding):
    """Path of the finding's file under root, or None (see find_source)."""
    return find_source(root, finding)[0]


def resolve_source_quick(root, finding):
    """Like find_source but only the two obvious places (no folder walk)."""
    rel = str(finding.get("file") or "")
    for base in (root, os.path.join(root, str(finding.get("project") or ""))):
        path = os.path.join(base, rel)
        if os.path.isfile(path):
            return path
    return None


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        return fh.read().replace("\r\n", "\n")


def generate_patches(findings, root):
    """One Patch per finding, reading each file once. Unsupported findings are returned too."""
    cache, out, index = {}, [], None
    for f in findings:
        if index is None and resolve_source_quick(root, f) is None:
            index = _index_below(root)            # built once, only when a file is not at the obvious place
        path, note = find_source(root, f, index)
        if path is not None and path not in cache:
            cache[path] = read_text(path)
        g = dict(f)
        if path is not None:
            g["file"] = os.path.relpath(path, root).replace("\\", "/")   # relative to root, as patched_copy needs
        patch = generate_patch(g, cache.get(path) if path else None)
        if path is None and patch.status == "unsupported" and note and "Source file not found" in " ".join(patch.notes):
            patch.notes = [note]
        patch.finding_id = finding_id(f)
        out.append(patch)
    attach_build_changes(out, root)
    return out


def merged_sources(patches, root):
    """{file: patched text}: every generated patch of a file applied together (original line numbers).

    A patch whose edits overlap an earlier patch's edits is turned into "unsupported" instead of
    silently losing one of them.
    """
    by_file = {}
    for p in patches:
        if p.status == "generated":
            by_file.setdefault(p.file, []).append(p)
    result = {}
    for file, group in by_file.items():
        source = read_text(os.path.join(root, file))
        edits, imports = [], []
        for p in group:
            mine = [tuple(e) for e in p.edits] or [(p.edit_line or p.line, p.after)]
            try:
                core.apply_edits(source, edits + mine, [])          # does it still fit?
            except ValueError:
                p.status = "unsupported"
                p.notes = ["Overlaps another patch on the same lines; apply them one after the other."]
                continue
            edits += mine
            imports += p.imports
        result[file] = core.apply_edits(source, edits, imports)
    return result


@contextmanager
def patched_copy(patches, root):
    """Yield the path of a temporary copy of `root` with the generated patches applied.

    The copy is deleted when the block ends. The original folder is only ever read.
    """
    tmp = tempfile.mkdtemp(prefix="pqc_patch_")
    try:
        dest = os.path.join(tmp, "tree")
        shutil.copytree(root, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS))
        for file, text in merged_sources(patches, root).items():
            with open(os.path.join(dest, file), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        for p in patches:
            if p.status != "generated":
                continue
            for rel, content in {**p.added_files, **p.modified_files}.items():
                target = os.path.join(dest, rel)
                os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
                with open(target, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)
        yield dest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def summarize(patches):
    gen = [p for p in patches if p.status == "generated"]
    return {"findings": len(patches), "generated": len(gen), "unsupported": len(patches) - len(gen),
            "verified": sum(1 for p in gen if p.verified)}


USAGE = "usage: patcher.py FINDINGS.json --root DIR [--list] [--verify] [--only FILE:LINE] [--json OUT.json]"


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    opts = {"--root": None, "--only": None, "--json": None}
    flags = {"--list": False, "--verify": False}
    paths = []
    it = iter(args)
    for a in it:
        if a in opts:
            opts[a] = next(it, None)
        elif a in flags:
            flags[a] = True
        else:
            paths.append(a)
    if len(paths) != 1 or not opts["--root"]:
        print(USAGE)
        return 2
    with open(paths[0], "r", encoding="utf-8-sig") as fh:
        data = json.load(fh)
    findings = data["findings"] if isinstance(data, dict) else data
    if opts["--only"]:
        want = opts["--only"]
        findings = [f for f in findings if "%s:%s" % (f.get("file"), f.get("line")) == want]
        if not findings:
            print("No finding at %s" % want)
            return 1
    patches = generate_patches(findings, opts["--root"])
    if flags["--verify"]:
        import patch_verify                      # runs the template round-trip tests in subprocesses
        patch_verify.verify_patches(patches)
    if flags["--list"] or not opts["--only"]:
        for p in patches:
            mark = (" verified" if p.verified else " NOT-verified") if flags["--verify"] and p.status == "generated" else ""
            why = ("  <- " + p.notes[0][:70]) if p.status == "unsupported" and p.notes else ""
            print("%-12s %-30s %s %s/%s %s%s%s" % (p.status, "%s:%s" % (p.file, p.line), p.language,
                                                   p.primitive, p.purpose, p.template, mark, why))
        print(summarize(patches))
    if opts["--only"]:
        for p in patches:
            print(p.diff if p.status == "generated" else "UNSUPPORTED: " + " ".join(p.notes))
            for n in p.notes if p.status == "generated" else []:
                print("NOTE:", n)
    if opts["--json"]:
        with open(opts["--json"], "w", encoding="utf-8") as fh:
            json.dump([p.to_dict() for p in patches], fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
