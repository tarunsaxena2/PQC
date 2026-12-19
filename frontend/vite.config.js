import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// strictPort: the API only allows the origins http://localhost:5173 and http://127.0.0.1:5173 (CORS),
// so the dev server must not quietly move to another port.
// VITE_BASE: "/" normally; the Docker image builds with "/app/" because the landing page is served at "/".
export default defineConfig({
  base: process.env.VITE_BASE || "/",
  plugins: [react()],
  server: { port: 5173, strictPort: true },
});
