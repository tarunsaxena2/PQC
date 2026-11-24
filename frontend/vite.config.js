import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// strictPort: the API only allows the origins http://localhost:5173 and http://127.0.0.1:5173 (CORS),
// so the dev server must not quietly move to another port.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
});
