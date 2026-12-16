# PQC Migration Advisor: web UI

React + Vite + Tailwind. It only talks to the FastAPI server in `backend/`; the scanner stays in Python.
Needs Node 20 or newer.

```powershell
cd frontend
npm install
npm run dev          # http://localhost:5173  (the port is fixed: the API's CORS setting allows exactly this origin)
npm test             # tests for the API client (Node's built-in test runner, nothing extra to install)
npm run build        # production build into dist/
```

Start the API first, from the repo root: `uvicorn backend.main:app --reload`.

## Settings (copy `.env.example` to `.env.local`)

| Variable | Default | Meaning |
|---|---|---|
| `VITE_API_URL` | `http://127.0.0.1:8000` | where the API runs |
| `VITE_USE_MOCK` | `0` | `1` = no server: the pages use a small in-memory fake (`src/mock.js`). Log in with `demo@example.com` / `correct horse`. The fake forgets new projects when the page reloads. |

## How it works

- `src/api.js` is the only code that calls the server. The token is kept in `localStorage` and sent as `Authorization: Bearer ...`.
  A 401 on a logged-in request clears the token and logs the user out. A wrong password on the login form is not a logout.
- `src/auth.jsx` holds the logged-in user. At start-up a saved token is checked with `GET /auth/me`; a dead token sends the user to the login page.
- Pages: `/login`, `/signup`, `/` (projects), `/projects/:id/scan` (New Scan: drag-drop ZIP, progress bar polled every 2 s),
  `/scans/:id/findings` (sortable, filterable table; click a row) and `/findings/:id` (code, source-to-sink chain, replacement).
- `/scans/:id/migrate` (Migrate: colour diffs, tick patches per file, apply to a copy, watch the steps, before/after risk, download the patched ZIP) and `/projects/:id/history` (risk score of every scan as a line chart).
- `src/findings.js` (sort, filter, badge colours, ZIP checks) and `src/poll.js` (the polling loop) are plain JavaScript, so `npm test` covers them.
- `src/diff.js`, `src/migrate.js` hold the diff reader, selection rules and chart numbers; `src/poll.js` also polls migrations.
- In demo mode, ticking the Level B patch with "run my tests" on shows the rollback; Level A shows the score falling 71 to 48.
- In demo mode (`VITE_USE_MOCK=1`) a ZIP whose name contains `fail` ends as a failed scan, to try the error state.
