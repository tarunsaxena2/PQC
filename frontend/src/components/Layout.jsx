import { useEffect, useState } from "react";
import { Link, NavLink } from "react-router-dom";

import { USE_MOCK, useAuth } from "../auth.jsx";

// The header of website/index.html: glass, sticky, gradient logo tile, pill buttons.
const HOME_URL = import.meta.env.BASE_URL === "/" ? null : "/";      // the landing page exists when the app is served under /app/

const link = ({ isActive }) =>
  `rounded-xl px-3.5 py-2 font-semibold transition hover:bg-brand-soft hover:text-brand ${isActive ? "bg-brand-soft text-brand" : "text-slate-900"}`;

export default function Layout({ children }) {
  const { user, logout } = useAuth();
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);
  return (
    <div className="min-h-screen">
      {USE_MOCK && (
        <div className="bg-amber-100 px-4 py-1 text-center text-sm text-amber-900">
          Demo mode: no server is used, the data below is fake.
        </div>
      )}
      <header className={`sticky top-0 z-50 border-b backdrop-blur-md transition ${scrolled ? "border-slate-200 bg-white/80 shadow-soft" : "border-transparent bg-white/50"}`}>
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-5 py-3">
          <Link to="/" className="flex items-center gap-3 font-extrabold text-slate-900">
            <span className="grid h-10 w-10 place-items-center rounded-xl bg-[linear-gradient(120deg,#4f46e5,#7c3aed_45%,#ec4899)] text-xl shadow-[0_8px_20px_-6px_rgba(124,58,237,.6)]" aria-hidden="true">🛡️</span>
            <span className="leading-tight">
              <span className="block text-xl">PQC Advisor</span>
              <span className="-mt-0.5 block text-xs font-semibold text-slate-500">Quantum-safe migration</span>
            </span>
          </Link>
          <nav className="flex flex-wrap items-center gap-1 text-base" aria-label="Main">
            <NavLink to="/" end className={link}>Projects</NavLink>
            <NavLink to="/mlkem" className={link}>ML-KEM demo</NavLink>
            {HOME_URL && <a href={HOME_URL} className="rounded-xl px-3.5 py-2 font-semibold hover:bg-brand-soft hover:text-brand">Website</a>}
            <span className="hidden px-2 text-sm text-slate-500 sm:inline">{user ? user.email : ""}</span>
            <button type="button" onClick={logout}
              className="rounded-full bg-[linear-gradient(120deg,#4f46e5,#7c3aed_45%,#ec4899)] px-5 py-2 font-bold text-white shadow-[0_10px_24px_-8px_rgba(124,58,237,.65)] transition hover:-translate-y-0.5 hover:brightness-110">
              Log out
            </button>
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-5 py-8">{children}</main>
      <footer className="relative mt-14 border-t border-slate-200 bg-white py-7 text-center text-sm text-slate-500">
        <span className="absolute inset-x-0 -top-px h-1 bg-[linear-gradient(90deg,#4f46e5,#ec4899,#f59e0b,#10b981,#06b6d4)]" aria-hidden="true" />
        <span className="font-bold text-slate-900">PQC Migration Advisor</span> · A student project at HCST, Mathura ·
        static analysis is not sound; the ML-KEM here is educational
      </footer>
    </div>
  );
}
