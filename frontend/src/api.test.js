// Run with: npm test   (Node's built-in test runner, nothing to install)
import assert from "node:assert/strict";
import { test } from "node:test";

import { ApiError, TOKEN_KEY, createApi, describeError } from "./api.js";
import { createMockFetch } from "./mock.js";

class MemoryStorage {
  constructor() { this.map = new Map(); }
  getItem(key) { return this.map.has(key) ? this.map.get(key) : null; }
  setItem(key, value) { this.map.set(key, String(value)); }
  removeItem(key) { this.map.delete(key); }
}

const PASSWORD = "correct horse";

function setup({ seed = false, fetchImpl } = {}) {
  const storage = new MemoryStorage();
  const calls = { unauthorized: 0, requests: [] };
  const mock = createMockFetch({ seed });
  const spy = async (url, init) => {
    calls.requests.push({ url, init });
    return (fetchImpl || mock)(url, init);
  };
  const api = createApi({ baseUrl: "http://api", storage, fetchImpl: spy, onUnauthorized: () => { calls.unauthorized += 1; } });
  return { api, storage, calls };
}

// ---------- describeError ----------

test("describeError: a string detail is used as it is", () => {
  assert.equal(describeError(409, { detail: "email already registered" }), "email already registered");
});

test("describeError: a 422 list becomes 'field: message' without the word body", () => {
  const payload = { detail: [
    { loc: ["body", "password"], msg: "String should have at least 8 characters" },
    { loc: ["body", "email"], msg: "String should match pattern" },
  ] };
  assert.equal(describeError(422, payload),
    "password: String should have at least 8 characters; email: String should match pattern");
});

test("describeError: no usable detail gives a generic message with the status", () => {
  assert.equal(describeError(500, null), "Request failed (HTTP 500).");
  assert.equal(describeError(502, { detail: [] }), "Request failed (HTTP 502).");
});

// ---------- login, token, header ----------

test("login stores the token and later requests send it as a Bearer header", async () => {
  const { api, storage, calls } = setup();
  await api.signup("a@example.com", PASSWORD);
  await api.login("a@example.com", PASSWORD);
  assert.match(storage.getItem(TOKEN_KEY), /^mock-token-/);
  await api.listProjects();
  const last = calls.requests.at(-1);
  assert.equal(last.url, "http://api/projects");
  assert.equal(last.init.headers.Authorization, "Bearer " + storage.getItem(TOKEN_KEY));
});

test("login and signup never send an Authorization header", async () => {
  const { api, storage, calls } = setup();
  storage.setItem(TOKEN_KEY, "mock-token-1");
  await api.signup("a@example.com", PASSWORD);
  await api.login("a@example.com", PASSWORD);
  for (const r of calls.requests) assert.equal(r.init.headers.Authorization, undefined);
});

test("the token survives a new api object on the same storage, and logout removes it", async () => {
  const { api, storage } = setup();
  await api.signup("a@example.com", PASSWORD);
  await api.login("a@example.com", PASSWORD);
  assert.equal(api.hasToken(), true);
  const again = createApi({ storage, fetchImpl: createMockFetch() });
  assert.equal(again.hasToken(), true);
  api.logout();
  assert.equal(api.hasToken(), false);
  assert.equal(storage.getItem(TOKEN_KEY), null);
});

test("a JSON body is sent as JSON with the right content type", async () => {
  const { api, calls } = setup();
  await api.signup("a@example.com", PASSWORD);
  const sent = calls.requests[0].init;
  assert.equal(sent.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(sent.body), { email: "a@example.com", password: PASSWORD });
});

// ---------- 401 handling ----------

test("a 401 on a logged-in request clears the token and calls onUnauthorized once", async () => {
  const { api, storage, calls } = setup();
  storage.setItem(TOKEN_KEY, "mock-token-999"); // a token the server does not know
  await assert.rejects(api.listProjects(), (err) => err instanceof ApiError && err.status === 401);
  assert.equal(storage.getItem(TOKEN_KEY), null);
  assert.equal(calls.unauthorized, 1);
});

test("a request without any token is a 401 too, and also logs out", async () => {
  const { api, calls } = setup();
  await assert.rejects(api.me(), (err) => err.status === 401);
  assert.equal(calls.unauthorized, 1);
});

test("a wrong password is a 401 but NOT a logout: the message comes back and nothing is cleared", async () => {
  const { api, storage, calls } = setup();
  await api.signup("a@example.com", PASSWORD);
  storage.setItem(TOKEN_KEY, "mock-token-1");
  await assert.rejects(api.login("a@example.com", "not the password"),
    (err) => err.status === 401 && err.message === "incorrect email or password");
  assert.equal(calls.unauthorized, 0);
  assert.equal(storage.getItem(TOKEN_KEY), "mock-token-1");
});

// ---------- other errors ----------

test("signup errors keep the server's message: duplicate email and a short password", async () => {
  const { api } = setup();
  await api.signup("a@example.com", PASSWORD);
  await assert.rejects(api.signup("A@Example.com", PASSWORD), (err) => err.status === 409 && err.message === "email already registered");
  await assert.rejects(api.signup("b@example.com", "short"),
    (err) => err.status === 422 && err.message === "password: String should have at least 8 characters");
});

test("a server that cannot be reached gives status 0 and a clear message", async () => {
  const { api, calls } = setup({ fetchImpl: async () => { throw new TypeError("Failed to fetch"); } });
  await assert.rejects(api.listProjects(), (err) => err.status === 0 && /Cannot reach the server/.test(err.message));
  assert.equal(calls.unauthorized, 0);
});

test("a reply that is not JSON still gives an error with the status", async () => {
  const html = { ok: false, status: 502, json: async () => { throw new SyntaxError("Unexpected token <"); } };
  const { api } = setup({ fetchImpl: async () => html });
  await assert.rejects(api.signup("a@example.com", PASSWORD), (err) => err.status === 502 && err.message === "Request failed (HTTP 502).");
});

test("storage that throws does not crash the api (private browsing)", async () => {
  const broken = { getItem() { throw new Error("blocked"); }, setItem() { throw new Error("blocked"); }, removeItem() { throw new Error("blocked"); } };
  const api = createApi({ storage: broken, fetchImpl: createMockFetch() });
  await api.signup("a@example.com", PASSWORD);
  await api.login("a@example.com", PASSWORD);        // the token cannot be kept, but nothing throws
  assert.equal(api.hasToken(), false);
  api.logout();
});

// ---------- projects ----------

test("projects: empty at first, then show what was created, and trim the name", async () => {
  const { api } = setup();
  await api.signup("a@example.com", PASSWORD);
  await api.login("a@example.com", PASSWORD);
  assert.deepEqual(await api.listProjects(), []);
  const created = await api.createProject("  my repo  ");
  assert.equal(created.name, "my repo");
  const list = await api.listProjects();
  assert.deepEqual(list.map((p) => p.name), ["my repo"]);
  assert.ok(list[0].created_at);
});

test("projects: an empty name is rejected with a readable message", async () => {
  const { api } = setup();
  await api.signup("a@example.com", PASSWORD);
  await api.login("a@example.com", PASSWORD);
  await assert.rejects(api.createProject("   "), (err) => err.status === 422 && /^name: /.test(err.message));
});

test("projects: each user sees only their own", async () => {
  const mock = createMockFetch();
  const a = createApi({ baseUrl: "http://api", storage: new MemoryStorage(), fetchImpl: mock });
  const b = createApi({ baseUrl: "http://api", storage: new MemoryStorage(), fetchImpl: mock });
  await a.signup("a@example.com", PASSWORD); await a.login("a@example.com", PASSWORD);
  await b.signup("b@example.com", PASSWORD); await b.login("b@example.com", PASSWORD);
  await a.createProject("alice-only");
  assert.deepEqual((await a.listProjects()).map((p) => p.name), ["alice-only"]);
  assert.deepEqual(await b.listProjects(), []);
});

test("the mock's demo user has two projects (VITE_USE_MOCK=1)", async () => {
  const { api } = setup({ seed: true });
  await api.login("demo@example.com", PASSWORD);
  assert.equal((await api.listProjects()).length, 2);
  assert.equal((await api.me()).email, "demo@example.com");
});
