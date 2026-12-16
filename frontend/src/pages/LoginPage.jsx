import { useState } from "react";
import { Link, Navigate } from "react-router-dom";

import { USE_MOCK, useAuth } from "../auth.jsx";

// One page for both forms: mode is "login" or "signup".
export default function LoginPage({ mode }) {
  const isSignup = mode === "signup";
  const { user, expired, login, signup } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/" replace />;

  async function onSubmit(event) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      await (isSignup ? signup : login)(email, password);
      // on success `user` is set and this page redirects to the projects list
    } catch (err) {
      setError(err.message || "Something went wrong.");
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto mt-16 max-w-sm px-4">
      <h1 className="mb-1 text-2xl font-semibold">PQC Migration Advisor</h1>
      <p className="mb-6 text-sm text-slate-600">
        {isSignup ? "Create an account to scan a project." : "Log in to see your projects."}
      </p>
      {expired && !isSignup && (
        <p role="alert" className="mb-4 rounded bg-amber-100 px-3 py-2 text-sm text-amber-900">
          Your session has expired. Please log in again.
        </p>
      )}
      {USE_MOCK && (
        <p className="mb-4 rounded bg-amber-100 px-3 py-2 text-sm text-amber-900">
          Demo mode. Log in with demo@example.com / correct horse.
        </p>
      )}
      <form onSubmit={onSubmit} className="space-y-4 rounded border border-slate-200 bg-white p-6 shadow-sm">
        <label className="block text-sm">
          <span className="mb-1 block font-medium">Email</span>
          <input
            type="email"
            name="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full rounded border border-slate-300 px-3 py-2"
          />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block font-medium">Password</span>
          <input
            type="password"
            name="password"
            autoComplete={isSignup ? "new-password" : "current-password"}
            required
            minLength={isSignup ? 8 : undefined}
            maxLength={isSignup ? 72 : undefined}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded border border-slate-300 px-3 py-2"
          />
          {isSignup && <span className="mt-1 block text-xs text-slate-500">8 to 72 characters.</span>}
        </label>
        {error && (
          <p role="alert" className="rounded bg-red-50 px-3 py-2 text-sm text-red-700">
            {error}
          </p>
        )}
        <button
          type="submit"
          disabled={busy}
          className="w-full rounded bg-slate-900 px-4 py-2 text-white hover:bg-slate-700 disabled:opacity-50"
        >
          {busy ? "Please wait..." : isSignup ? "Create account" : "Log in"}
        </button>
      </form>
      <p className="mt-4 text-center text-sm text-slate-600">
        {isSignup ? (
          <>
            Already have an account? <Link to="/login" className="underline">Log in</Link>
          </>
        ) : (
          <>
            New here? <Link to="/signup" className="underline">Create an account</Link>
          </>
        )}
      </p>
    </div>
  );
}
