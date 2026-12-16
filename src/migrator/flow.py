"""
flow.py - one call that does the whole migration of a scan: apply, check, roll back if needed, zip (Week 3, Days 3-4).

    outcome = migrate(src_root, out_dir, findings, selected_ids, run_tests=True, timeout=120, on_step=print)

    applying -> testing -> (rolled back | zipped)

Tests are judged against a baseline: the project's tests are run on the ORIGINAL code first. Only if they pass there can
they say anything about the patch.
    baseline passes, patched fails or times out   -> ROLLBACK: the patched copy is deleted, the reason is reported
    baseline passes, patched passes               -> kept
    no tests, or tests already failing before     -> kept, with a warning that the patch is not confirmed by tests
The uploaded original is never modified; "rollback" means the patched copy is thrown away.
"""
import os
import shutil
import tempfile
import zipfile

from .apply import IGNORE, apply_selected
from .test_runner import run_project_tests


def _tests_on_copy(root, timeout):
    tmp = tempfile.mkdtemp(prefix="pqc_tests_")
    try:
        dest = os.path.join(tmp, "tree")
        shutil.copytree(root, dest, ignore=IGNORE)
        return run_project_tests(dest, timeout)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def make_zip(folder, zip_path):
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for dirpath, dirnames, filenames in os.walk(folder):
            dirnames.sort()
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                z.write(full, os.path.relpath(full, folder).replace(os.sep, "/"))
    return zip_path


def migrate(src_root, out_dir, findings, selected_ids, run_tests=True, timeout=120, verify=True, on_step=None):
    step = on_step or (lambda name: None)
    os.makedirs(out_dir, exist_ok=True)
    patched, zip_path = os.path.join(out_dir, "patched"), os.path.join(out_dir, "patched.zip")
    shutil.rmtree(patched, ignore_errors=True)
    step("applying")
    applied = apply_selected(src_root, patched, selected_ids, findings, verify=verify)
    outcome = {"status": "applied", "reason": "", "warnings": [], "items": applied["results"],
               "changed_files": applied["changed_files"], "added_files": applied["added_files"],
               "tests": {"baseline": None, "patched": None}, "patched_dir": patched, "zip_path": None}
    if not any(r["status"] == "applied" for r in applied["results"]):
        shutil.rmtree(patched, ignore_errors=True)
        outcome.update(status="nothing_applied", reason="No selected patch could be applied: " +
                       "; ".join("%s (%s)" % (r["id"], r["reason"]) for r in applied["results"]))
        return outcome
    for r in applied["results"]:
        if r.get("verified") is None and r["status"] == "applied" and r["id"].endswith("#B"):
            outcome["warnings"].append("%s was applied without the equivalence check: %s" % (r["id"], r.get("verification")))

    if run_tests:
        step("testing")
        base = _tests_on_copy(src_root, timeout)
        outcome["tests"]["baseline"] = base
        if base["status"] == "passed":
            after = _tests_on_copy(patched, timeout)
            outcome["tests"]["patched"] = after
            if after["status"] != "passed":
                shutil.rmtree(patched, ignore_errors=True)
                outcome.update(status="rolled_back", patched_dir=None,
                               reason="The project's tests passed before the patch but %s after it, so the patch was rolled back "
                                      "(the patched copy was discarded; your upload is untouched)." %
                                      ("timed out" if after["status"] == "timeout" else "failed" if after["status"] == "failed" else "could not run"))
                return outcome
        elif base["status"] == "no_tests":
            outcome["warnings"].append("The project has no tests, so nothing confirms that the patch keeps it working.")
        elif base["status"] == "disabled":
            outcome["warnings"].append("Running project tests is switched off on this server.")
        else:
            outcome["warnings"].append("The project's tests already %s before the patch, so they cannot confirm it." % base["status"])
    step("packaging")
    outcome["zip_path"] = make_zip(patched, zip_path)
    return outcome
