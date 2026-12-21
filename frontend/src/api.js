// api.js - the one place that talks to the FastAPI server. Plain JavaScript (no React), so it can be tested with `node --test`.
//
// Rules the pages rely on:
//   - the login token is kept in storage (localStorage in the browser) and sent as "Authorization: Bearer <token>"
//   - a 401 on a logged-in request clears the token and calls onUnauthorized() once, so the app can log the user out
//   - a wrong password on the login form is also a 401, but that is NOT a logout: it just returns the message
//   - every failure becomes an ApiError with a message that is fine to show to the user

export const TOKEN_KEY = "pqc_token";

export class ApiError extends Error {
  constructor(status, message, payload = null) {
    super(message);
    this.name = "ApiError";
    this.status = status; // 0 means the server could not be reached
    this.payload = payload; // the parsed JSON body of the error, when there was one
  }
}

// FastAPI sends {"detail": "text"} for most errors and {"detail": [{loc, msg}, ...]} for a 422 validation error.
export function describeError(status, payload) {
  const detail = payload && payload.detail;
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail) && detail.length) {
    return detail
      .map((item) => {
        const field = Array.isArray(item.loc) ? item.loc.filter((part) => part !== "body").join(".") : "";
        return field ? `${field}: ${item.msg}` : String(item.msg);
      })
      .join("; ");
  }
  return `Request failed (HTTP ${status}).`;
}

export function createApi({ baseUrl = "", storage = null, fetchImpl = null, onUnauthorized = () => {} } = {}) {
  const doFetch = fetchImpl || ((...args) => globalThis.fetch(...args));

  // Storage can throw (private mode, blocked cookies). The app must still work, just without remembering the login.
  const getToken = () => {
    try {
      return storage ? storage.getItem(TOKEN_KEY) : null;
    } catch {
      return null;
    }
  };
  const setToken = (token) => {
    try {
      if (storage) storage.setItem(TOKEN_KEY, token);
    } catch {
      /* not remembered */
    }
  };
  const clearToken = () => {
    try {
      if (storage) storage.removeItem(TOKEN_KEY);
    } catch {
      /* nothing to clear */
    }
  };

  async function request(method, path, { body, auth = true } = {}) {
    const headers = { Accept: "application/json" };
    // A FormData body (the ZIP upload) must not get a Content-Type: the browser adds it with the multipart boundary.
    const isForm = typeof FormData !== "undefined" && body instanceof FormData;
    if (body !== undefined && !isForm) headers["Content-Type"] = "application/json";
    const token = auth ? getToken() : null;
    if (token) headers.Authorization = `Bearer ${token}`;

    let response;
    try {
      response = await doFetch(baseUrl + path, {
        method,
        headers,
        body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
      });
    } catch {
      throw new ApiError(0, "Cannot reach the server. Is it running?");
    }

    let payload = null;
    try {
      payload = await response.json();
    } catch {
      /* empty body or not JSON */
    }
    if (response.ok) return payload;

    if (response.status === 401 && auth) {
      clearToken();
      onUnauthorized();
    }
    throw new ApiError(response.status, describeError(response.status, payload), payload);
  }

  // A file from the server as a Blob. It needs the login token, so a plain link cannot be used (audio players, downloads).
  async function fetchBlob(path, fallbackName = "download") {
    const token = getToken();
    let response;
    try {
      response = await doFetch(`${baseUrl}${path}`, { method: "GET", headers: token ? { Authorization: `Bearer ${token}` } : {} });
    } catch {
      throw new ApiError(0, "Cannot reach the server. Is it running?");
    }
    if (!response.ok) {
      let payload = null;
      try { payload = await response.json(); } catch { /* not JSON */ }
      if (response.status === 401) { clearToken(); onUnauthorized(); }
      throw new ApiError(response.status, describeError(response.status, payload), payload);
    }
    const disposition = (response.headers && response.headers.get && response.headers.get("content-disposition")) || "";
    const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
    return { blob: await response.blob(), filename: match ? decodeURIComponent(match[1]) : fallbackName };
  }

  return {
    request,
    fetchBlob,
    getToken,
    hasToken: () => Boolean(getToken()),
    clearToken,
    logout: clearToken,
    signup: (email, password) => request("POST", "/auth/signup", { body: { email, password }, auth: false }),
    async login(email, password) {
      const data = await request("POST", "/auth/login", { body: { email, password }, auth: false });
      setToken(data.access_token);
      return data;
    },
    me: () => request("GET", "/auth/me"),
    listProjects: () => request("GET", "/projects"),
    createProject: (name) => request("POST", "/projects", { body: { name } }),
    uploadScan(projectId, file) {
      const form = new FormData();
      form.append("file", file, file.name);
      return request("POST", `/projects/${projectId}/scans`, { body: form });
    },
    getScan: (scanId) => request("GET", `/scans/${scanId}`),
    listFindings(scanId, { severity, file } = {}) {
      const query = new URLSearchParams();
      if (severity) query.set("severity", severity);
      if (file) query.set("file", file);
      const text = query.toString();
      return request("GET", `/scans/${scanId}/findings${text ? `?${text}` : ""}`);
    },
    getFinding: (findingId) => request("GET", `/findings/${findingId}`),

    // ---- Week 3: migrate ----
    migratePlan: (scanId) => request("POST", `/scans/${scanId}/migrate?dry_run=true`), // a dry run: nothing is written
    migrate: (scanId, accept, runTests = true) =>
      request("POST", `/scans/${scanId}/migrate?dry_run=false`, { body: { accept, run_tests: runTests } }),
    getMigration: (migrationId) => request("GET", `/migrations/${migrationId}`),
    listMigrations: (scanId) => request("GET", `/scans/${scanId}/migrations`),
    listProjectScans: (projectId) => request("GET", `/projects/${projectId}/scans`),
    // The ZIP needs the login token, so a plain <a href> cannot fetch it: read it as a Blob and let the page save it.
    async downloadPatched(migrationId) {
      const token = getToken();
      let response;
      try {
        response = await doFetch(`${baseUrl}/migrations/${migrationId}/download`, {
          method: "GET",
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
      } catch {
        throw new ApiError(0, "Cannot reach the server. Is it running?");
      }
      if (!response.ok) {
        let payload = null;
        try {
          payload = await response.json();
        } catch {
          /* not JSON */
        }
        if (response.status === 401) {
          clearToken();
          onUnauthorized();
        }
        throw new ApiError(response.status, describeError(response.status, payload));
      }
      const disposition = (response.headers && response.headers.get && response.headers.get("content-disposition")) || "";
      const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
      return { blob: await response.blob(), filename: match ? decodeURIComponent(match[1]) : `patched-${migrationId}.zip` };
    },

    getDashboard: () => request("GET", "/dashboard"),

    // ---- Stego Lab (audio steganography with ML-KEM). Forms are FormData: they carry audio and key files.
    stegoOverview: () => request("GET", "/stego/overview"),
    stegoCarriers: () => request("GET", "/stego/carriers"),
    stegoCapacity: (form) => request("POST", "/stego/capacity", { body: form }),
    stegoHide: (form) => request("POST", "/stego/hide", { body: form }),
    stegoDecrypt: (form) => request("POST", "/stego/decrypt", { body: form }),
    stegoVerify: (form) => request("POST", "/stego/verify", { body: form }),
    stegoCompare: (form) => request("POST", "/stego/compare", { body: form }),
    stegoWaveform: (id, startS, ms) => request("GET", `/stego/compare/${id}/waveform?start_s=${startS}&ms=${ms}`),
    stegoHistory: () => request("GET", "/stego/history"),
    stegoDelete: (kind, id) => request("DELETE", `/stego/runs/${kind}/${id}`),

    // ---- Week 4: roadmap, reports, ML-KEM demo ----
    getRoadmap(scanId, assumptions = {}) {
      const query = new URLSearchParams();
      for (const [key, value] of Object.entries(assumptions)) if (value !== undefined && value !== null && value !== "") query.set(key, String(value));
      const text = query.toString();
      return request("GET", `/scans/${scanId}/roadmap${text ? `?${text}` : ""}`);
    },
    mlkemDemo: (paramSet = "ML-KEM-768") => request("POST", "/mlkem/demo", { body: { param_set: paramSet } }),
    // kind: "cbom" (CycloneDX JSON) or "pdf". Needs the login token, so it is read as a Blob and saved by the page.
    async downloadReport(scanId, kind) {
      const token = getToken();
      let response;
      try {
        response = await doFetch(`${baseUrl}/scans/${scanId}/report/${kind}`, { method: "GET", headers: token ? { Authorization: `Bearer ${token}` } : {} });
      } catch {
        throw new ApiError(0, "Cannot reach the server. Is it running?");
      }
      if (!response.ok) {
        let payload = null;
        try { payload = await response.json(); } catch { /* not JSON */ }
        if (response.status === 401) { clearToken(); onUnauthorized(); }
        throw new ApiError(response.status, describeError(response.status, payload));
      }
      const disposition = (response.headers && response.headers.get && response.headers.get("content-disposition")) || "";
      const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
      return { blob: await response.blob(), filename: match ? decodeURIComponent(match[1]) : `scan-${scanId}.${kind === "pdf" ? "pdf" : "json"}` };
    },
  };
}
