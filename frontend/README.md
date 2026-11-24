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
- Pages: `/login`, `/signup`, and `/` (projects). More pages follow in Week 2 (New Scan, Findings, Finding detail).
