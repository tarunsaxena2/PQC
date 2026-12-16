import { Link } from "react-router-dom";
import { useCallback, useEffect, useState } from "react";

import { useAuth } from "../auth.jsx";

function formatDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleDateString();
}

export default function ProjectsPage() {
  const { api } = useAuth();
  const [projects, setProjects] = useState(null); // null until the first load works
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setProjects(await api.listProjects());
      setError("");
    } catch (err) {
      if (err.status !== 401) setError(err.message); // a 401 logs the user out, which leaves this page
    }
  }, [api]);

  useEffect(() => {
    load();
  }, [load]);

  async function onCreate(event) {
    event.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) return;
    setBusy(true);
    setError("");
    try {
      const project = await api.createProject(trimmed);
      setProjects((list) => [...(list || []), project]);
      setName("");
    } catch (err) {
      if (err.status !== 401) setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <h1 className="mb-6 text-2xl font-semibold">Projects</h1>

      <form onSubmit={onCreate} className="mb-6 flex gap-2">
        <input
          type="text"
          name="project-name"
          placeholder="New project name"
          maxLength={100}
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="flex-1 rounded border border-slate-300 px-3 py-2"
        />
        <button
          type="submit"
          disabled={busy || !name.trim()}
          className="rounded bg-slate-900 px-4 py-2 text-white hover:bg-slate-700 disabled:opacity-50"
        >
          Create project
        </button>
      </form>

      {error && (
        <div role="alert" className="mb-4 flex items-center justify-between rounded bg-red-50 px-3 py-2 text-sm text-red-700">
          <span>{error}</span>
          {projects === null && (
            <button type="button" onClick={load} className="underline">
              Try again
            </button>
          )}
        </div>
      )}

      {projects === null && !error && <p className="text-slate-500">Loading projects...</p>}

      {projects !== null && projects.length === 0 && (
        <p className="rounded border border-dashed border-slate-300 bg-white p-6 text-center text-slate-500">
          No projects yet. Create one above to start scanning.
        </p>
      )}

      {projects !== null && projects.length > 0 && (
        <ul className="divide-y divide-slate-200 rounded border border-slate-200 bg-white">
          {projects.map((project) => (
            <li key={project.id} className="flex items-center justify-between px-4 py-3">
              <span className="font-medium">{project.name}</span>
              <span className="flex items-center gap-4 text-sm text-slate-500">
                {formatDate(project.created_at)}
                <Link to={`/projects/${project.id}/history`} className="underline">History</Link>
                <Link to={`/projects/${project.id}/scan`} className="rounded bg-slate-900 px-3 py-1 text-white hover:bg-slate-700">
                  New scan
                </Link>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
