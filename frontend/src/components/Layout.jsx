import { USE_MOCK, useAuth } from "../auth.jsx";

export default function Layout({ children }) {
  const { user, logout } = useAuth();
  return (
    <div className="min-h-screen">
      {USE_MOCK && (
        <div className="bg-amber-100 px-4 py-1 text-center text-sm text-amber-900">
          Demo mode: no server is used, the data below is fake.
        </div>
      )}
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-4xl items-center justify-between px-4 py-3">
          <span className="text-lg font-semibold">PQC Migration Advisor</span>
          <div className="flex items-center gap-3 text-sm">
            <span className="text-slate-600">{user ? user.email : ""}</span>
            <button
              type="button"
              onClick={logout}
              className="rounded border border-slate-300 px-3 py-1 hover:bg-slate-100"
            >
              Log out
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-4xl px-4 py-8">{children}</main>
    </div>
  );
}
