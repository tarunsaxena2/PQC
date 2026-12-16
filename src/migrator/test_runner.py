"""
test_runner.py - run a project's OWN tests in a subprocess, with a timeout (Week 3, Day 4).

THIS RUNS THE UPLOADED CODE. That is the point (a patch is only as good as the tests it keeps green), and also a risk:
use it for your own projects on your own machine. Limits that are in place: a separate process, a hard timeout, the
current folder is a temporary COPY, and the environment is stripped to what Python needs (no API keys or tokens from the
server's environment are passed on). Not in place: network isolation or a sandbox. Set PQC_RUN_TESTS=0 to switch it off.

    run_project_tests(root, timeout=120)  -> {"status", "runner", "returncode", "seconds", "output"}

status: passed | failed | timeout | error | no_tests | disabled
"""
import importlib.util
import os
import subprocess
import sys
import time

SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "env", "site-packages"}
KEEP_ENV = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "LANG", "LC_ALL",
            "COMSPEC", "PATHEXT")
OUTPUT_LIMIT = 4000


def enabled():
    return os.environ.get("PQC_RUN_TESTS", "1") != "0"


def has_tests(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py")):
                return True
    return False


def _env(root):
    env = {k: os.environ[k] for k in KEEP_ENV if k in os.environ}
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": root, "PYTHONIOENCODING": "utf-8", "CI": "1"})
    return env


def _tail(text):
    text = (text or "").strip()
    return text if len(text) <= OUTPUT_LIMIT else "..." + text[-OUTPUT_LIMIT:]


def run_project_tests(root, timeout=120):
    if not enabled():
        return {"status": "disabled", "runner": None, "returncode": None, "seconds": 0.0, "output": "project tests are switched off (PQC_RUN_TESTS=0)"}
    if not has_tests(root):
        return {"status": "no_tests", "runner": None, "returncode": None, "seconds": 0.0, "output": "no test files (test_*.py) found"}
    if importlib.util.find_spec("pytest") is not None:
        runner, cmd = "pytest", [sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", "--rootdir", root]
    else:
        runner, cmd = "unittest", [sys.executable, "-m", "unittest", "discover", "-s", root, "-p", "test*.py"]
    started = time.time()
    try:
        done = subprocess.run(cmd, cwd=root, env=_env(root), capture_output=True, text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"")
        out = out.decode("utf-8", "replace") if isinstance(out, bytes) else out
        return {"status": "timeout", "runner": runner, "returncode": None, "seconds": round(time.time() - started, 1),
                "output": _tail(out) + "\n(stopped after %d seconds)" % timeout}
    except OSError as exc:
        return {"status": "error", "runner": runner, "returncode": None, "seconds": 0.0, "output": str(exc)}
    output = _tail(done.stdout + ("\n" + done.stderr if done.stderr else ""))
    seconds = round(time.time() - started, 1)
    if runner == "pytest" and done.returncode == 5:
        return {"status": "no_tests", "runner": runner, "returncode": 5, "seconds": seconds, "output": output}
    status = "passed" if done.returncode == 0 else "failed"
    return {"status": status, "runner": runner, "returncode": done.returncode, "seconds": seconds, "output": output}
