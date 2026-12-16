"""
apply.py - apply the chosen plan items to a COPY of the scanned code (Week 3, Day 3).

    result = apply_selected(src_root, dest_root, selected_ids, findings, verify=True)

The original folder is only read. dest_root must not exist; it receives a full copy with the patches applied.
Per file: Level A first (libcst, line numbers do not move), then Level B generated again from the text that results,
so choosing only B, or A and B, both give correct line numbers. Level C ids are refused. A file whose patched text
does not parse is left as it was and reported, never written.

Level B patches are also run through src/patch_verify.py (template round trip, syntax, minimal change) when its
packages are installed. A Level B item that fails there is skipped; when the harness cannot run, the item is applied and
marked "not verified".
"""
import os
import shutil

from . import plan as plan_module
from .plan import build_plan, generate_b, parses, read_text, to_lf

IGNORE = shutil.ignore_patterns(".git", "__pycache__", "node_modules", "*.pyc")


class SelectionError(ValueError):
    pass


def verify_b(patches):
    """(ok, detail) for the Level B patches of one file, using patch_verify. ok is None when the harness cannot run."""
    try:
        import patch_verify
        missing = patch_verify.missing_required()
    except Exception as exc:                                   # the harness is optional
        return None, "verification harness unavailable: %s" % exc
    if missing:
        return None, "verification skipped: missing package(s) %s" % ", ".join(str(m) for m in missing)
    for p in patches:
        patch_verify.verify_patch(p)
        if not p.verified:
            return False, "line %d: %s" % (p.line, (p.verification or {}).get("detail") or "the equivalence check failed")
    return True, "template round trip, syntax and minimal-change checks passed for %d patch(es)" % len(patches)


def _write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def apply_selected(src_root, dest_root, selected_ids, findings, verify=True):
    plan = {item["id"]: item for item in build_plan(src_root, findings)}
    unknown = [i for i in selected_ids if i not in plan]
    refused = [i for i in selected_ids if i in plan and not plan[i]["applicable"]]
    if unknown:
        raise SelectionError("unknown patch item(s): %s" % ", ".join(unknown))
    if refused:
        raise SelectionError("suggestion-only items cannot be applied: %s" % ", ".join(refused))
    if os.path.exists(dest_root):
        raise FileExistsError(dest_root)
    shutil.copytree(src_root, dest_root, ignore=IGNORE)

    by_file = {}
    for item_id in selected_ids:
        by_file.setdefault(plan[item_id]["file"], []).append(plan[item_id]["level"])
    findings_by_file = {}
    for f in findings:
        findings_by_file.setdefault(f["file"], []).append(f)

    results, changed, added = [], [], {}
    for file, levels in sorted(by_file.items()):
        path = os.path.join(dest_root, *file.split("/"))
        raw = read_text(path)
        if raw is None:
            results += [{"id": "%s#%s" % (file, lv), "status": "skipped", "reason": "file is not readable UTF-8"} for lv in levels]
            continue
        text, crlf = to_lf(raw)
        restore = (lambda t: t.replace("\n", "\r\n")) if crlf else (lambda t: t)
        current = text
        for level in sorted(levels):                          # A before B
            item_id = "%s#%s" % (file, level)
            if level == "A":
                new = plan_module.fix_aes(plan_module.fix_hashes(current, file).source, file).source
                if new == current or not parses(new):
                    results.append({"id": item_id, "status": "skipped", "reason": "nothing to change, or the patched file would not parse"})
                    continue
                current = new
                results.append({"id": item_id, "status": "applied", "reason": ""})
            else:
                b = generate_b(current, file, findings_by_file.get(file, []))
                if not b["patches"] or not parses(b["new_text"]):
                    results.append({"id": item_id, "status": "skipped", "reason": "the hybrid patch could not be generated for this file now"})
                    continue
                ok, detail = verify_b(b["patches"]) if verify else (None, "verification not requested")
                if ok is False:
                    results.append({"id": item_id, "status": "skipped", "reason": "failed the equivalence check: " + detail})
                    continue
                current = b["new_text"]
                added.update(b["added_files"])
                results.append({"id": item_id, "status": "applied", "reason": "", "verified": ok, "verification": detail})
        if current != text:
            _write(path, restore(current))
            changed.append(file)
    for rel, content in added.items():
        _write(os.path.join(dest_root, *rel.split("/")), content)
    return {"results": results, "changed_files": changed, "added_files": sorted(added)}
