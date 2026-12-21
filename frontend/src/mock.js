// mock.js - a tiny in-memory stand-in for the API, so the pages can be built and shown without a server
// (VITE_USE_MOCK=1) and so api.js can be tested. It follows the real contract: same paths, same status codes,
// same error shapes (docs/api_contract.md). It is NOT a second implementation of the rules: it keeps just enough.

const EMAIL = /^[^@\s]+@[^@\s]+$/;

function reply(status, data, extra = {}) {
  return { ok: status >= 200 && status < 300, status, json: async () => data, headers: { get: () => "" }, ...extra };
}

function invalid(field, msg) {
  return reply(422, { detail: [{ loc: ["body", field], msg, type: "value_error" }] });
}

export function createMockFetch({ seed = false } = {}) {
  const users = new Map(); // email -> {id, email, password}
  const projects = []; // {id, ownerId, name, created_at}
  let nextUserId = 1;
  let nextProjectId = 1;

  const addUser = (email, password) => {
    const user = { id: nextUserId++, email, password };
    users.set(email, user);
    return user;
  };
  const addProject = (ownerId, name) => {
    const project = { id: nextProjectId++, ownerId, name, created_at: new Date().toISOString() };
    projects.push(project);
    return project;
  };
  const publicProject = ({ id, name, created_at }) => ({ id, name, created_at });
  const scans = [];
  let nextScanId = 1;
  const migrations = [];
  let nextMigrationId = 1;
  // queued -> applying -> testing -> rescanning -> done, one step per poll; a rolled-back run stops after "testing"
  const publicMigration = (m) => {
    const order = m.runTests ? ["queued", "applying", "testing", "rescanning", "done"] : ["queued", "applying", "rescanning", "done"];
    let status = order[Math.min(m.polls, order.length - 1)];
    if (m.rollback && status === "rescanning") status = "rolled_back";
    const out = {
      id: m.id, scan_id: m.scan.id, new_scan_id: null, status, reason: null, warnings: [], items: [], tests: {}, changed_files: [],
      added_files: [], risk_before: null, risk_after: null, download_url: null, created_at: m.created_at, finished_at: null,
    };
    if (status === "rolled_back") {
      out.reason = "The project's tests passed before the patch but failed after it, so the patch was rolled back (the patched copy was discarded; your upload is untouched).";
      out.tests = { baseline: { status: "passed", runner: "pytest", seconds: 0.4, output: "4 passed in 0.31s" },
                    patched: { status: "failed", runner: "pytest", seconds: 0.5, output: "FAILED tests/test_keys.py::test_encrypt - assert len(blob) == 256\n1 failed, 3 passed" } };
      out.items = m.accept.map((id) => ({ id, status: "applied", reason: "" }));
    }
    if (status === "done") {
      if (!m.newScanId) {
        const fresh = { id: scans.length ? Math.max(...scans.map((x) => x.id)) + 1 : 1, project_id: m.scan.project_id, ownerId: m.scan.ownerId,
                        polls: 9, fails: false, created_at: new Date().toISOString(), patchedFrom: m.scan.id, migrationId: m.id };
        scans.push(fresh);
        m.newScanId = fresh.id;
      }
      out.new_scan_id = m.newScanId;
      out.risk_before = 71;
      out.risk_after = 48;
      out.items = m.accept.map((id) => ({ id, status: "applied", reason: "" }));
      out.changed_files = m.accept.map((id) => id.split("#")[0]);
      out.tests = m.runTests ? { baseline: { status: "passed", runner: "pytest", seconds: 0.4, output: "4 passed" }, patched: { status: "passed", runner: "pytest", seconds: 0.4, output: "4 passed" } } : {};
      out.warnings = m.runTests ? [] : ["Tests were not run, so nothing confirms that the patch keeps the project working."];
      out.download_url = `/migrations/${m.id}/download`;
      out.finished_at = new Date().toISOString();
    }
    return out;
  };
  const publicScan = (scan) => {
    if (scan.patchedFrom) {
      return { id: scan.id, project_id: scan.project_id, status: "done", progress: 100, created_at: scan.created_at, error: null, warning: null,
               total_findings: 3, risk_score: 48 };
    }
    const status = scan.polls < 1 ? "queued" : scan.polls < 3 ? "running" : scan.fails ? "failed" : "done";
    const progress = status === "queued" ? 0 : status === "running" ? (scan.polls === 1 ? 40 : 80) : scan.fails ? 80 : 100;
    return {
      id: scan.id, project_id: scan.project_id, status, progress, created_at: scan.created_at,
      error: status === "failed" ? "the scan could not read the project (demo failure)" : null, warning: null,
      total_findings: status === "done" ? SAMPLE_FINDINGS.length : null, risk_score: status === "done" ? 71 : null,
    };
  };

  if (seed) {
    const demo = addUser("demo@example.com", "correct horse");
    addProject(demo.id, "demo_sample_repo");
    addProject(demo.id, "payments-service");
  }

  return async function mockFetch(url, init = {}) {
    const path = new URL(url, "http://mock").pathname;
    const method = (init.method || "GET").toUpperCase();
    const body = typeof init.body === "string" && init.body ? JSON.parse(init.body) : {}; // a FormData upload has no JSON body
    const header = (init.headers && init.headers.Authorization) || "";
    const tokenUser = header.startsWith("Bearer mock-token-")
      ? [...users.values()].find((u) => u.id === Number(header.slice("Bearer mock-token-".length)))
      : undefined;

    if (path === "/health") return reply(200, { status: "ok" });

    if (path === "/auth/signup" && method === "POST") {
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!EMAIL.test(email)) return invalid("email", "String should match pattern");
      if (password.length < 8) return invalid("password", "String should have at least 8 characters");
      if (password.length > 72) return invalid("password", "String should have at most 72 characters");
      if (users.has(email)) return reply(409, { detail: "email already registered" });
      const user = addUser(email, password);
      return reply(201, { id: user.id, email: user.email });
    }
    if (path === "/auth/login" && method === "POST") {
      const user = users.get(String(body.email || "").trim().toLowerCase());
      if (!user || user.password !== body.password) return reply(401, { detail: "incorrect email or password" });
      return reply(200, { access_token: `mock-token-${user.id}`, token_type: "bearer" });
    }

    if (!tokenUser) return reply(401, { detail: "not authenticated" });

    if (path === "/auth/me" && method === "GET") return reply(200, { id: tokenUser.id, email: tokenUser.email });
    if (path === "/projects" && method === "GET") {
      return reply(200, projects.filter((p) => p.ownerId === tokenUser.id).map(publicProject));
    }
    if (path === "/projects" && method === "POST") {
      const name = String(body.name || "").trim();
      if (name.length < 1 || name.length > 100) return invalid("name", "String should have at least 1 character");
      return reply(201, publicProject(addProject(tokenUser.id, name)));
    }

    // ---- scans and findings (Week 2). A scan moves on by itself each time it is polled: queued, running 40, running 80, done.
    // A ZIP whose name contains "fail" ends as failed, so the error state can be tried without a server.
    let match = path.match(/^\/projects\/(\d+)\/scans$/);
    if (match && method === "POST") {
      const project = projects.find((p) => p.id === Number(match[1]) && p.ownerId === tokenUser.id);
      if (!project) return reply(404, { detail: "project not found" });
      const file = init.body && typeof init.body.get === "function" ? init.body.get("file") : null;
      if (!file || !/\.zip$/i.test(file.name || "")) return reply(400, { detail: "the upload is not a valid ZIP file" });
      const scan = { id: nextScanId++, project_id: project.id, ownerId: tokenUser.id, polls: 0, fails: /fail/i.test(file.name), created_at: new Date().toISOString() };
      scans.push(scan);
      return reply(202, publicScan(scan));
    }
    match = path.match(/^\/scans\/(\d+)$/);
    if (match && method === "GET") {
      const scan = scans.find((x) => x.id === Number(match[1]) && x.ownerId === tokenUser.id);
      if (!scan) return reply(404, { detail: "scan not found" });
      scan.polls += 1;
      return reply(200, publicScan(scan));
    }
    match = path.match(/^\/scans\/(\d+)\/findings$/);
    if (match && method === "GET") {
      const scan = scans.find((x) => x.id === Number(match[1]) && x.ownerId === tokenUser.id);
      if (!scan) return reply(404, { detail: "scan not found" });
      const query = new URL(url, "http://mock").searchParams;
      const severity = query.get("severity");
      const needle = (query.get("file") || "").toLowerCase();
      const items = SAMPLE_FINDINGS.filter((f) => (!severity || f.severity === severity) && (!needle || f.file.toLowerCase().includes(needle)))
        .map((f) => ({ ...f, scan_id: scan.id }));
      return reply(200, { items, total: items.length });
    }
    match = path.match(/^\/findings\/(\d+)$/);
    if (match && method === "GET") {
      const found = SAMPLE_FINDINGS.find((f) => f.id === Number(match[1]));
      if (!found) return reply(404, { detail: "finding not found" });
      return reply(200, { ...found, scan_id: scans.length ? scans[scans.length - 1].id : 1, ...SAMPLE_DETAIL[found.id] });
    }

    // ---- migrate (Week 3). Demo rule: with "run tests" on, the Level B patch (auth/keys.py#B) breaks the demo project's
    // tests and is rolled back; Level A applies cleanly and the risk score falls from 71 to 48.
    match = path.match(/^\/scans\/(\d+)\/migrate$/);
    if (match && method === "POST") {
      const scan = scans.find((x) => x.id === Number(match[1]) && x.ownerId === tokenUser.id);
      if (!scan) return reply(404, { detail: "scan not found" });
      const query = new URL(url, "http://mock").searchParams;
      if (query.get("dry_run") !== "false") {
        const items = SAMPLE_PLAN.map((i) => ({ ...i }));
        return reply(200, { scan_id: scan.id, dry_run: true, items, summary: { files: 3, A: 1, B: 1, C: 1, applicable: 2 } });
      }
      const accept = Array.isArray(body.accept) ? body.accept : [];
      if (!accept.length) return reply(400, { detail: "choose at least one patch to apply (accept: [...])" });
      const known = SAMPLE_PLAN.map((i) => i.id);
      if (accept.some((a) => !known.includes(a))) return reply(400, { detail: "unknown patch item(s)" });
      if (accept.some((a) => a.endsWith("#C"))) return reply(400, { detail: "level C items are suggestions and cannot be applied" });
      const migration = { id: nextMigrationId++, scan, accept, runTests: body.run_tests !== false, polls: 0, created_at: new Date().toISOString() };
      migration.rollback = migration.runTests && accept.includes("auth/keys.py#B");
      migrations.push(migration);
      return reply(202, publicMigration(migration));
    }
    match = path.match(/^\/migrations\/(\d+)$/);
    if (match && method === "GET") {
      const migration = migrations.find((x) => x.id === Number(match[1]) && x.scan.ownerId === tokenUser.id);
      if (!migration) return reply(404, { detail: "migration not found" });
      migration.polls += 1;
      return reply(200, publicMigration(migration));
    }
    match = path.match(/^\/migrations\/(\d+)\/download$/);
    if (match && method === "GET") {
      const migration = migrations.find((x) => x.id === Number(match[1]) && x.scan.ownerId === tokenUser.id);
      if (!migration) return reply(404, { detail: "migration not found" });
      if (publicMigration(migration).status !== "done") return reply(409, { detail: "the patched ZIP is not available" });
      return reply(200, null, { blob: async () => new Blob(["PK-demo"]), headers: { get: (n) => (n === "content-disposition" ? 'attachment; filename="demo-patched.zip"' : "") } });
    }
    match = path.match(/^\/scans\/(\d+)\/migrations$/);
    if (match && method === "GET") {
      return reply(200, migrations.filter((m) => m.scan.id === Number(match[1]) && m.scan.ownerId === tokenUser.id).map(publicMigration).reverse());
    }
    match = path.match(/^\/projects\/(\d+)\/scans$/);
    if (match && method === "GET") {
      const project = projects.find((p) => p.id === Number(match[1]) && p.ownerId === tokenUser.id);
      if (!project) return reply(404, { detail: "project not found" });
      return reply(200, scans.filter((x) => x.project_id === project.id).map((x) => ({
        ...publicScan(x), kind: x.patchedFrom ? "patched" : "upload", parent_scan_id: x.patchedFrom || null, migration_id: x.migrationId || null,
      })));
    }
    if (path.startsWith("/stego")) return reply(503, { detail: "The Stego Lab needs the real backend. It is not available in demo mode." });

    // ---- the home page summary, built from the same fake scans as the other routes
    if (path === "/dashboard" && method === "GET") {
      if (!tokenUser) return reply(401, { detail: "Not authenticated" });
      const mine = projects.filter((p) => p.ownerId === tokenUser.id);
      const LEVELS = ["Critical", "High", "Medium", "Low"];
      const sev = { Critical: 0, High: 0, Medium: 0, Low: 0 };
      const algo = {};
      for (const f of SAMPLE_FINDINGS) { sev[f.severity] += 1; algo[f.algo] = (algo[f.algo] || 0) + 1; }
      const point = (s) => { const v = publicScan(s); return { id: v.id, created_at: v.created_at, status: v.status, total_findings: v.total_findings, risk_score: v.risk_score }; };
      const cards = mine.map((p) => {
        const items = scans.filter((s) => s.project_id === p.id);
        const done = items.filter((s) => publicScan(s).status === "done");
        const last = done[done.length - 1];
        return { id: p.id, name: p.name, created_at: p.created_at, scans_count: items.length, latest_scan: items.length ? point(items[items.length - 1]) : null,
          latest_done: last ? point(last) : null, severity: last ? { ...sev } : { Critical: 0, High: 0, Medium: 0, Low: 0 }, algorithms: last ? { ...algo } : {},
          worst: last ? LEVELS.find((l) => sev[l]) || null : null, history: done.slice(-12).map(point) };
      });
      const withDone = cards.filter((c) => c.latest_done);
      const total = (k) => withDone.length * sev[k];
      const totalAlgo = {};
      for (const c of withDone) for (const [k, v] of Object.entries(c.algorithms)) totalAlgo[k] = (totalAlgo[k] || 0) + v;
      const risks = withDone.map((c) => c.latest_done.risk_score).filter((r) => typeof r === "number");
      const mineScans = scans.filter((s) => mine.some((p) => p.id === s.project_id));
      return reply(200, {
        totals: { projects: mine.length, scans: mineScans.length, findings: LEVELS.reduce((n, l) => n + total(l), 0), critical: total("Critical"), high: total("High"),
          avg_risk: risks.length ? Math.round((risks.reduce((a, b) => a + b, 0) / risks.length) * 10) / 10 : null },
        projects: cards,
        recent_scans: [...mineScans].reverse().slice(0, 8).map((s) => ({ ...point(s), project_id: s.project_id, project_name: mine.find((p) => p.id === s.project_id).name })),
        algorithms: totalAlgo, severity: Object.fromEntries(LEVELS.map((l) => [l, total(l)])),
        stego: { runs: 0, hides: 0, decrypts: 0, compares: 0, failed: 0, avg_psnr: null, best_ber: null, recent: [] },
        top_findings: withDone.length ? [...SAMPLE_FINDINGS].sort((a, b) => b.risk - a.risk).slice(0, 8).map((f) => ({ id: f.id, scan_id: withDone[0].latest_done.id, project_id: withDone[0].id,
          project_name: withDone[0].name, file: f.file, line: f.line, algo: f.algo, risk: f.risk, severity: f.severity, hndl_flag: Boolean(f.hndl_flag) })) : [],
      });
    }
    // ---- Week 4: roadmap, reports, ML-KEM demo (fake but shaped like the real answers)
    match = path.match(/^\/scans\/(\d+)\/roadmap$/);
    if (match && method === "GET") {
      const scan = scans.find((x) => x.id === Number(match[1]) && x.ownerId === tokenUser.id);
      if (!scan) return reply(404, { detail: "scan not found" });
      return reply(200, sampleRoadmap(scan.id));
    }
    match = path.match(/^\/scans\/(\d+)\/report\/(cbom|pdf)$/);
    if (match && method === "GET") {
      const scan = scans.find((x) => x.id === Number(match[1]) && x.ownerId === tokenUser.id);
      if (!scan) return reply(404, { detail: "scan not found" });
      const isPdf = match[2] === "pdf";
      return reply(200, null, { blob: async () => new Blob([isPdf ? "%PDF-demo" : "{\"bomFormat\":\"CycloneDX\"}"]),
        headers: { get: (n) => (n === "content-disposition" ? `attachment; filename="demo-scan-${scan.id}.${isPdf ? "pdf" : "json"}"` : "") } });
    }
    if (path === "/mlkem/demo" && method === "POST") {
      const sizes = { "ML-KEM-512": [800, 1632, 768], "ML-KEM-768": [1184, 2400, 1088], "ML-KEM-1024": [1568, 3168, 1568] }[body.param_set || "ML-KEM-768"];
      if (!sizes) return reply(422, { detail: "param_set must be one of: ML-KEM-1024, ML-KEM-512, ML-KEM-768" });
      const prev = (n) => ({ hex: "a1b2c3d4e5f60718...", bytes: n });
      return reply(200, { algorithm: body.param_set || "ML-KEM-768", sizes_bytes: { encapsulation_key: sizes[0], decapsulation_key: sizes[1], ciphertext: sizes[2], shared_secret: 32 },
        timings_ms: { keygen: 12.4, encaps: 15.1, decaps: 18.9 }, shared_secret_match: true,
        preview: { encapsulation_key: prev(sizes[0]), decapsulation_key: prev(sizes[1]), ciphertext: prev(sizes[2]), shared_secret_bob: prev(32), shared_secret_alice: prev(32) },
        tampered_ciphertext_gives_different_secret: true, warning: "Educational implementation: pure Python, not constant-time, not for production use." });
    }
    return reply(404, { detail: "Not Found" });
  };
}

// Fake findings for demo mode, in the shape of the frozen contract plus the optional fields.
const finding = (id, file, line, algo, risk, severity, hndl_flag, rule_id, usage_purpose, snippet) => ({
  id, file, line, algo, risk, severity, hndl_flag, rule_id, usage_purpose, snippet, language: "Python", confidence: "high", flags: [],
});
const SAMPLE_FINDINGS = [
  finding(1, "auth/keys.py", 12, "RSA", 86.4, "Critical", true, "RSA-GEN-PYCRYPTODOME", "keygen", "key = RSA.generate(2048)"),
  finding(2, "auth/keys.py", 30, "RSA", 72.0, "High", true, "RSA-MODEXP", "decrypt", "return pow(c, d, n)"),
  finding(3, "api/tokens.py", 8, "ECC", 61.5, "High", false, "ECC-ECDSA", "sign", "key = ec.generate_private_key(ec.SECP256R1())"),
  finding(4, "utils/hash.py", 5, "SHA", 40.0, "Medium", false, "HASH-SHA1-HASHLIB", "hash", "h = hashlib.sha1(data)"),
  finding(5, "utils/crypto.py", 22, "AES", 20.0, "Low", false, "AES-128-KEY", "encrypt", "key = os.urandom(16)"),
];
const SAMPLE_DETAIL = {
  1: { recommendation: "Replace RSA key exchange with ML-KEM-768 (FIPS 203), or a hybrid X25519 + ML-KEM-768.",
       context: { start_line: 7, highlight_line: 12, lines: ["from Crypto.PublicKey import RSA", "", "", "", "", "key = RSA.generate(2048)", "pub = key.publickey()", "", "def load():", "    return key", ""] },
       chain: [{ kind: "source", file: "auth/keys.py", line: 12, note: "Key or key material is created or loaded here." },
               { kind: "sink", file: "auth/keys.py", line: 30, note: "The key is used to decrypt here." }] },
};
for (const f of SAMPLE_FINDINGS) {
  SAMPLE_DETAIL[f.id] = SAMPLE_DETAIL[f.id] || {
    recommendation: "Migrate to a NIST post-quantum or quantum-safe replacement.",
    context: { start_line: f.line, highlight_line: f.line, lines: [f.snippet] },
    chain: [{ kind: "sink", file: f.file, line: f.line, note: "This line matches a rule." }],
  };
}

const PHASE_META = [[0, "Fix now", "Classically weak or insecure: broken without any quantum computer"],
  [1, "0-6 months", "Public-key confidentiality (encryption, key exchange): exposed to harvest-now-decrypt-later"],
  [2, "6-12 months", "Signatures and authentication: forgeable once a quantum computer exists"],
  [3, "Later", "Symmetric ciphers and hashes: only weakened by Grover's algorithm"]];
function sampleRoadmap(scanId) {
  const phaseOf = (f) => (f.algo === "SHA" ? 0 : f.algo === "RSA" ? 1 : f.algo === "ECC" ? 2 : 3);
  const item = (f) => ({ finding_id: f.id, file: f.file, line: f.line, algo: f.algo, purpose: f.usage_purpose, risk: f.risk, severity: f.severity,
    phase: phaseOf(f), phase_label: PHASE_META[phaseOf(f)][1], why: "demo data", recommendation: SAMPLE_DETAIL[f.id].recommendation });
  const items = SAMPLE_FINDINGS.map(item).sort((a, b) => b.risk - a.risk);
  const bands = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const i of items) bands[i.severity] += 1;
  return { scan_id: scanId, total: items.length, bands, assumptions: { sensitivity: 0.5, shelf_life_years: 10, migration_years: 3, years_to_crqc: 15 },
    mosca: { shelf_life: 10, migration: 3, crqc: 15, margin: -2, at_risk: false, text: "Demo data. Data must stay secret 10 years and migrating takes 3 years: 13 years in total, 2 less than the 15 years assumed." },
    top: items.slice(0, 10),
    phases: PHASE_META.map(([phase, label, reason]) => { const group = items.filter((i) => i.phase === phase); return { phase, label, reason, count: group.length, items: group, truncated: false }; }),
    nist_timeline: [{ id: "fips-203-204-205", date: "2024-08-13", status: "final", title: "FIPS 203, 204 and 205 published", detail: "Demo entry.", source: "https://csrc.nist.gov/projects/post-quantum-cryptography", verified: false, checked_on: null }],
    nist_all_verified: false };
}

const SAMPLE_PLAN = [
  { id: "utils/hash.py#A", file: "utils/hash.py", level: "A", level_name: "Safe auto-patch", title: "Safe fixes in utils/hash.py", applicable: true, default_selected: true,
    diff: "--- a/utils/hash.py\n+++ b/utils/hash.py\n@@ -3,4 +3,4 @@\n import hashlib\n \n def hash_password(password):\n-    return hashlib.sha1(password.encode()).hexdigest()\n+    return hashlib.sha256(password.encode()).hexdigest()\n",
    before: "", after: "", lines: [6], notes: ["SHA-256 digests are 64 hex characters (SHA-1: 40, MD5: 32): columns, comparisons and stored hashes that use them must be updated."],
    added_files: [], suggestions: [], finding_ids: [4] },
  { id: "auth/keys.py#B", file: "auth/keys.py", level: "B", level_name: "Protocol change (hybrid KEM)", title: "Hybrid KEM key exchange in auth/keys.py", applicable: true, default_selected: false,
    diff: "--- a/auth/keys.py\n+++ b/auth/keys.py\n@@ -1,5 +1,6 @@\n from cryptography.hazmat.primitives.asymmetric import ec\n+from pqc_hybrid import kem_encapsulate, kem_decapsulate\n \n def agree(priv, peer):\n-    shared = priv.exchange(ec.ECDH(), peer)\n+    shared, kem_ct = kem_encapsulate(peer)\n     return shared\n--- /dev/null\n+++ b/auth/pqc_hybrid.py\n@@ -0,0 +1,3 @@\n+\"\"\"pqc_hybrid.py - HybridKEM (X25519 + ML-KEM-768) with AES-256-GCM.\"\"\"\n+import hashlib\n+import os\n",
    before: "", after: "", lines: [5],
    notes: ["Level B is a PROTOCOL change, not a drop-in swap: the sender runs kem_encapsulate(peer_ek) and SENDS the ciphertext; the receiver runs kem_decapsulate(dk, ct).",
            "Hybrid = X25519 + ML-KEM-768. Sizes: encapsulation key 1216 bytes, ciphertext 1120 bytes (RSA-2048: 270-byte public key, 256-byte ciphertext)."],
    added_files: ["auth/pqc_hybrid.py"], suggestions: [], finding_ids: [1] },
  { id: "api/tokens.py#C", file: "api/tokens.py", level: "C", level_name: "Suggestion only", title: "Suggestions for api/tokens.py (not applied)", applicable: false, default_selected: false,
    diff: "", before: null, after: null, lines: [8], notes: [], added_files: [],
    suggestions: [{ line: 8, kind: "review", text: "Signatures are not a drop-in swap. Replace with ML-DSA-65 (FIPS 204): the signature grows from about 64 bytes (ECDSA P-256) to 3309 bytes and the public key to 1952 bytes. No automatic patch is generated." }],
    finding_ids: [3] },
];
