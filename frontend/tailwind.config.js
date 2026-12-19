/** @type {import('tailwindcss').Config} */
// The look of website/index.html: light surfaces, soft colour, indigo-violet-pink gradients. Tailwind's own slate is used for text
// and borders; `brand`, `accent` and `gold` are the colours of the website.
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: { sans: ['"Plus Jakarta Sans"', "Inter", "system-ui", "Segoe UI", "sans-serif"], mono: ['"JetBrains Mono"', "ui-monospace", "Menlo", "monospace"] },
      colors: {
        brand: { DEFAULT: "#4f46e5", dark: "#4338ca", soft: "#eef0ff" },
        accent: { DEFAULT: "#ec4899", violet: "#7c3aed", cyan: "#06b6d4" },
        gold: { DEFAULT: "#f59e0b", light: "#fde68a" },
      },
      boxShadow: { card: "0 20px 50px -22px rgba(79,70,229,.35)", soft: "0 8px 24px -12px rgba(15,23,42,.18)" },
    },
  },
  plugins: [],
};
