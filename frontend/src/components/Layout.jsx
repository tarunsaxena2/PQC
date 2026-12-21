import { useEffect, useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";

import { USE_MOCK, useAuth } from "../auth.jsx";
import { clockText, pageMeta, scanIdFromPath } from "../dashboard.js";

// The shell of the ColdTrust dashboard: a sidebar (brand, navigation, the signed-in person) and, above every page, a banner with
// the page title and two pills (the clock and the state of the API).
const HOME_URL = import.meta.env.BASE_URL === "/" ? null : "/";      // the landing page exists when the app is served under /app/

const navClass = ({ isActive }) =>
  `flex items-center gap-2.5 whitespace-nowrap rounded-xl px-3 py-2.5 font-semibold transition ${isActive ? "bg-white/20 text-white shadow-[inset_3px_0_#fde68a]" : "text-indigo-100 hover:bg-white/10"}`;

export default function Layout({ children }) {
  const { user, logout, api } = useAuth();
  const { pathname } = useLocation();
  const meta = pageMeta(pathname);
  const scanId = scanIdFromPath(pathname);
  const [now, setNow] = useState(() => new Date());
  const [apiState, setApiState] = useState(USE_MOCK ? "demo" : "checking");

  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 30000);
    return () => clearInterval(timer);
  }, []);
  useEffect(() => {
    if (USE_MOCK) return undefined;
    let alive = true;
    const check = () => api.request("GET", "/health").then(() => alive && setApiState("online")).catch(() => alive && setApiState("offline"));
    check();
    const timer = setInterval(check, 20000);
    return () => { alive = false; clearInterval(timer); };
  }, [api]);

  const initial = (user && user.email ? user.email[0] : "?").toUpperCase();
  return (
    <div className="min-h-screen md:grid md:grid-cols-[250px_1fr]">
      <aside className="flex items-center gap-1 overflow-x-auto bg-[linear-gradient(180deg,#312e81,#4f46e5_55%,#7c3aed)] p-2 text-indigo-100 md:sticky md:top-0 md:h-screen md:flex-col md:items-stretch md:gap-0 md:overflow-y-auto md:p-4">
        <Link to="/" className="hidden items-center gap-3 px-2 pb-5 pt-1 md:flex">
          <span className="grid h-10 w-10 place-items-center rounded-xl bg-white/20 text-xl backdrop-blur" aria-hidden="true">🛡️</span>
          <span className="leading-tight"><span className="block text-xl font-extrabold text-white">PQC <span className="text-amber-300">Advisor</span></span>
            <span className="block text-xs font-semibold text-indigo-200">Quantum-safe migration</span></span>
        </Link>
        <nav className="flex gap-1 md:flex-col" aria-label="Main">
          <NavLink to="/" end className={navClass}>🏠 Dashboard</NavLink>
          <NavLink to="/projects" end className={navClass}>📁 Projects</NavLink>
          <NavLink to="/mlkem" className={navClass}>🔑 ML-KEM demo</NavLink>
          <span className="hidden px-3 pb-1 pt-4 text-[11px] font-bold uppercase tracking-widest text-indigo-300 md:block">Stego Lab</span>
          <NavLink to="/stego" end className={navClass}>🎧 Overview</NavLink>
          <NavLink to="/stego/hide" className={navClass}>📤 Hide in audio</NavLink>
          <NavLink to="/stego/decrypt" className={navClass}>🔓 Decrypt and measure</NavLink>
          <NavLink to="/stego/compare" className={navClass}>📊 Compare 3 audios</NavLink>
          {scanId && (
            <>
              <span className="hidden px-3 pb-1 pt-4 text-[11px] font-bold uppercase tracking-widest text-indigo-300 md:block">Scan #{scanId}</span>
              <NavLink to={`/scans/${scanId}/findings`} className={navClass}>🔍 Findings</NavLink>
              <NavLink to={`/scans/${scanId}/migrate`} className={navClass}>🛠️ Migrate</NavLink>
              <NavLink to={`/scans/${scanId}/roadmap`} className={navClass}>🗺️ Roadmap</NavLink>
              <NavLink to={`/scans/${scanId}/reports`} className={navClass}>📋 Reports</NavLink>
            </>
          )}
          {HOME_URL && <a href={HOME_URL} className="flex items-center gap-2.5 whitespace-nowrap rounded-xl px-3 py-2.5 font-semibold text-indigo-100 hover:bg-white/10 md:mt-3">🌐 Website</a>}
        </nav>
        <div className="ml-auto hidden border-t border-white/15 px-2 pt-3 text-xs md:mt-auto md:block">
          <div className="mb-2 flex items-center gap-2.5">
            <span className="grid h-10 w-10 shrink-0 place-items-center rounded-full border-2 border-amber-300 bg-white/20 font-extrabold text-white" aria-hidden="true">{initial}</span>
            <span className="min-w-0"><b className="block truncate text-sm text-white">{user ? user.email : ""}</b><span className="text-indigo-200">Signed in</span></span>
          </div>
          <button type="button" onClick={logout} className="font-semibold text-rose-200 hover:text-white">Sign out</button>
        </div>
        <button type="button" onClick={logout} className="ml-auto whitespace-nowrap rounded-xl px-3 py-2.5 font-semibold text-rose-200 md:hidden">Sign out</button>
      </aside>

      <div className="min-w-0">
        {USE_MOCK && <div className="bg-amber-100 px-4 py-1 text-center text-sm text-amber-900">Demo mode: no server is used, the data below is fake.</div>}
        <main className="px-4 py-5 md:px-7 md:py-6" data-page={meta.key}>
          <section className="relative mb-5 flex min-h-[124px] flex-wrap content-end gap-2 overflow-hidden rounded-3xl px-6 py-5 text-white shadow-card"
            style={{ background: `linear-gradient(110deg, ${meta.from}, ${meta.to})` }}>
            <span className="pointer-events-none absolute -right-2 -top-4 select-none text-[120px] leading-none opacity-25" aria-hidden="true">{meta.icon}</span>
            <span className="pointer-events-none absolute -left-10 -bottom-16 h-44 w-44 rounded-full bg-white/15" aria-hidden="true" />
            <h2 className="relative m-0 w-full text-3xl font-extrabold !text-white drop-shadow">{meta.icon} {meta.title}</h2>
            {meta.sub && <p className="relative m-0 w-full text-sm text-white/85">{meta.sub}</p>}
            <span className="relative rounded-full bg-white/20 px-3 py-0.5 text-xs font-semibold backdrop-blur">{clockText(now)}</span>
            <span className="relative rounded-full bg-white/20 px-3 py-0.5 text-xs font-semibold backdrop-blur">
              {apiState === "demo" ? "Demo data" : apiState === "online" ? "API online" : apiState === "offline" ? "API offline" : "Checking API..."}
            </span>
          </section>
          {children}
        </main>
        <footer className="relative mt-6 border-t border-slate-200 bg-white py-6 text-center text-sm text-slate-500">
          <span className="absolute inset-x-0 -top-px h-1 bg-[linear-gradient(90deg,#4f46e5,#ec4899,#f59e0b,#10b981,#06b6d4)]" aria-hidden="true" />
          <span className="font-bold text-slate-900">PQC Migration Advisor</span> · A student project at HCST, Mathura · static analysis is not sound; the ML-KEM here is educational
        </footer>
      </div>
    </div>
  );
}
