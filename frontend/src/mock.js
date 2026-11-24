// mock.js - a tiny in-memory stand-in for the API, so the pages can be built and shown without a server
// (VITE_USE_MOCK=1) and so api.js can be tested. It follows the real contract: same paths, same status codes,
// same error shapes (docs/api_contract.md). It is NOT a second implementation of the rules: it keeps just enough.

const EMAIL = /^[^@\s]+@[^@\s]+$/;

function reply(status, data) {
  return { ok: status >= 200 && status < 300, status, json: async () => data };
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

  if (seed) {
    const demo = addUser("demo@example.com", "correct horse");
    addProject(demo.id, "demo_sample_repo");
    addProject(demo.id, "payments-service");
  }

  return async function mockFetch(url, init = {}) {
    const path = new URL(url, "http://mock").pathname;
    const method = (init.method || "GET").toUpperCase();
    const body = init.body ? JSON.parse(init.body) : {};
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
    return reply(404, { detail: "Not Found" });
  };
}
