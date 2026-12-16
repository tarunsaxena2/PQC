// auth.jsx - who is logged in. Wraps the app, owns the API client, and logs the user out on any 401.
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

import { createApi } from "./api.js";
import { createMockFetch } from "./mock.js";

export const USE_MOCK = import.meta.env.VITE_USE_MOCK === "1";
const BASE_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

const AuthContext = createContext(null);

function browserStorage() {
  try {
    return typeof window !== "undefined" ? window.localStorage : null; // access itself can throw in a sandbox
  } catch {
    return null;
  }
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [expired, setExpired] = useState(false); // true after a 401 on a logged-in request: the login page says why
  const [ready, setReady] = useState(false); // false until we know whether a saved token still works

  const api = useMemo(
    () =>
      createApi({
        baseUrl: BASE_URL,
        storage: browserStorage(),
        fetchImpl: USE_MOCK ? createMockFetch({ seed: true }) : null,
        onUnauthorized: () => { setExpired(true); setUser(null); }, // a 401 anywhere logs the user out
      }),
    [],
  );

  useEffect(() => {
    let cancelled = false;
    async function restore() {
      if (api.hasToken()) {
        try {
          const me = await api.me();
          if (!cancelled) setUser(me);
        } catch {
          /* a 401 already cleared the token; if the server is down the user simply sees the login page */
        }
      }
      if (!cancelled) setReady(true);
    }
    restore();
    return () => {
      cancelled = true;
    };
  }, [api]);

  const login = useCallback(
    async (email, password) => {
      await api.login(email, password);
      setUser(await api.me());
      setExpired(false);
    },
    [api],
  );

  const signup = useCallback(
    async (email, password) => {
      await api.signup(email, password);
      await login(email, password);
    },
    [api, login],
  );

  const logout = useCallback(() => {
    api.logout();
    setExpired(false); // a log-out the user chose is not an expiry
    setUser(null);
  }, [api]);

  const value = useMemo(() => ({ api, user, ready, expired, login, signup, logout }), [api, user, ready, expired, login, signup, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside <AuthProvider>");
  return value;
}
