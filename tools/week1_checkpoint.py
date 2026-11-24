"""Week 1 Friday checkpoint: run the whole flow once against a RUNNING server and print what happened.

    uvicorn backend.main:app                         (in another terminal, from the repo root)
    python tools/week1_checkpoint.py                 [--base http://127.0.0.1:8000] [--repo demo/sample_repo]

Standard library only. It signs up a fresh user on every run, so nothing needs cleaning up afterwards.
Exit code 0 means every step passed; 1 means a step failed (the message says which and why).
"""
import argparse
import io
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class StepFailed(Exception):
    pass


def call(base, method, path, json_body=None, data=None, content_type=None, token=None):
    """One HTTP call. Returns (status, parsed JSON). Network problems raise StepFailed."""
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if json_body is not None:
        data, content_type = json.dumps(json_body).encode("utf-8"), "application/json"
    if content_type:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            text = response.read().decode("utf-8")
            return response.status, (json.loads(text) if text else None)
    except urllib.error.HTTPError as err:
        text = err.read().decode("utf-8", "replace")
        try:
            return err.code, json.loads(text)
        except ValueError:
            return err.code, {"detail": text[:200]}
    except urllib.error.URLError as err:
        raise StepFailed("cannot reach %s (%s). Is the server running?" % (base, err.reason))


def multipart(field, filename, payload):
    boundary = "----pqc" + uuid.uuid4().hex
    head = ('--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\n'
            "Content-Type: application/zip\r\n\r\n" % (boundary, field, filename)).encode("ascii")
    body = head + payload + ("\r\n--%s--\r\n" % boundary).encode("ascii")
    return body, "multipart/form-data; boundary=" + boundary


def zip_folder(path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for dirpath, _, names in os.walk(path):
            for name in sorted(names):
                full = os.path.join(dirpath, name)
                z.write(full, os.path.relpath(full, path).replace(os.sep, "/"))
    return buf.getvalue()


def expect(condition, message):
    if not condition:
        raise StepFailed(message)


def run(base, repo, timeout=120):
    """Run every step. Returns a dict with the numbers to print. Raises StepFailed on the first problem."""
    out = {}

    def step(name):
        print("[..] " + name, flush=True)

    def ok(text=""):
        print("[ok] " + text, flush=True)

    step("server is up")
    status, body = call(base, "GET", "/health")
    expect(status == 200, "GET /health gave %s" % status)
    ok("GET /health")

    email = "checkpoint-%s@example.com" % uuid.uuid4().hex[:8]
    password = "correct horse battery"
    status, body = call(base, "POST", "/auth/signup", {"email": email, "password": password})
    expect(status == 201, "signup gave %s: %s" % (status, body))
    status, body = call(base, "POST", "/auth/login", {"email": email, "password": password})
    expect(status == 200 and body.get("access_token"), "login gave %s: %s" % (status, body))
    token = body["access_token"]
    status, body = call(base, "GET", "/auth/me", token=token)
    expect(status == 200 and body["email"] == email, "/auth/me gave %s: %s" % (status, body))
    ok("signup, login, /auth/me (%s)" % email)

    status, _ = call(base, "GET", "/projects")
    expect(status == 401, "GET /projects without a token gave %s, expected 401" % status)
    ok("endpoints refuse a request without a token")

    status, body = call(base, "POST", "/projects", {"name": "checkpoint"}, token=token)
    expect(status == 201, "create project gave %s: %s" % (status, body))
    project_id = body["id"]

    data, ctype = multipart("file", "repo.zip", zip_folder(repo))
    status, body = call(base, "POST", "/projects/%d/scans" % project_id, data=data, content_type=ctype, token=token)
    expect(status == 202 and body["status"] == "queued", "upload gave %s: %s" % (status, body))
    scan_id = body["id"]
    ok("upload accepted, scan %d queued" % scan_id)

    seen, started = [], time.time()
    while True:
        status, body = call(base, "GET", "/scans/%d" % scan_id, token=token)
        expect(status == 200, "GET /scans/%d gave %s" % (scan_id, status))
        mark = (body["status"], body["progress"])
        if mark not in seen:
            seen.append(mark)
        if body["status"] == "done":
            break
        expect(body["status"] != "failed", "the scan failed: %s" % body.get("error"))
        expect(time.time() - started < timeout, "the scan was still %s after %d seconds" % (body["status"], timeout))
        time.sleep(1)
    out["seconds"] = round(time.time() - started, 1)
    out["scan"] = body
    ok("polling reached done: " + " -> ".join("%s %d%%" % m for m in seen))
    expect(body["total_findings"] is not None and body["risk_score"] is not None, "done scan has no totals: %s" % body)

    status, listing = call(base, "GET", "/scans/%d/findings" % scan_id, token=token)
    expect(status == 200 and listing["total"] == len(listing["items"]), "findings list gave %s" % status)
    expect(listing["total"] == out["scan"]["total_findings"], "findings total %s differs from the scan's total_findings %s"
           % (listing["total"], out["scan"]["total_findings"]))
    risks = [i["risk"] for i in listing["items"]]
    expect(risks == sorted(risks, reverse=True), "findings are not sorted riskiest first")
    for field in ("file", "line", "algo", "risk", "hndl_flag", "rule_id"):
        expect(all(field in i for i in listing["items"]), "a finding is missing the field %r" % field)
    ok("%d findings, contract fields present, sorted by risk" % listing["total"])

    if os.path.isdir(os.path.join(ROOT, "src")):            # compare with the engine run directly
        sys.path.insert(0, ROOT)
        try:
            from src.scanner import scan as engine_scan
            from backend.scan_options import web_scan_options
            direct = len(engine_scan(repo, web_scan_options()).findings)
            expect(direct == listing["total"],
                   "the API found %d but the engine alone finds %d with the same filters. If the server runs with "
                   "PQC_SKIP_TEST_DIRS or PQC_SKIP_PYTHON_IMPORTS set differently, set them the same in this terminal."
                   % (listing["total"], direct))
            ok("the same count as the engine run directly with the web filters (%d)" % direct)
        except ImportError:
            print("[--] engine not importable here: skipped the direct comparison")

    by_severity = {}
    for item in listing["items"]:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
    for severity, count in sorted(by_severity.items()):
        status, filtered = call(base, "GET", "/scans/%d/findings?severity=%s" % (scan_id, severity), token=token)
        expect(status == 200 and filtered["total"] == count and all(i["severity"] == severity for i in filtered["items"]),
               "severity filter %s gave %s" % (severity, filtered))
    out["by_severity"] = by_severity
    ok("severity filter agrees with the full list")

    first = listing["items"][0]
    status, detail = call(base, "GET", "/findings/%d" % first["id"], token=token)
    expect(status == 200 and detail.get("recommendation"), "finding detail gave %s: %s" % (status, detail))
    out["first"] = detail
    ok("finding detail has a recommendation")

    evil = io.BytesIO()
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("../evil.py", "x = 1\n")
    data, ctype = multipart("file", "evil.zip", evil.getvalue())
    status, body = call(base, "POST", "/projects/%d/scans" % project_id, data=data, content_type=ctype, token=token)
    expect(status == 400, "a zip-slip upload gave %s, expected 400: %s" % (status, body))
    ok("a malicious zip is rejected (400)")
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--repo", default=os.path.join(ROOT, "demo", "sample_repo"))
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args(argv)
    try:
        out = run(args.base.rstrip("/"), args.repo, args.timeout)
    except StepFailed as err:
        print("\n[FAIL] %s\n\nCHECKPOINT FAILED" % err)
        return 1
    scan = out["scan"]
    print("\nCHECKPOINT PASSED")
    print("  findings: %s   by severity: %s" % (scan["total_findings"], out["by_severity"]))
    print("  project risk score: %s   scan time: %ss" % (scan["risk_score"], out["seconds"]))
    print("  top finding: %s:%s  %s  risk %s" % (out["first"]["file"], out["first"]["line"],
                                              out["first"]["rule_id"], out["first"]["risk"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
