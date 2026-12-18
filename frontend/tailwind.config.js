/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#05080f",
        panel: "#0b1220",
        panel2: "#0f1a2c",
        line: "#1c2b44",
        accent: "#22d3ee",
        accent2: "#34d399",
        danger: "#f43f5e",
        warn: "#f59e0b",
        muted: "#8aa0bd",
      },
      fontFamily: {
        sans: ["Inter", "Noto Sans Arabic", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "IBM Plex Mono", "monospace"],
      },
      boxShadow: {
        glow: "0 0 0 1px rgba(34,211,238,0.15), 0 8px 30px -12px rgba(34,211,238,0.35)",
      },
    },
  },
  plugins: [],
};
