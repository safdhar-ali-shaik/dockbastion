/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#090e17",
        panel: "#111a27",
        panelRaised: "#172333",
        line: "#263447",
        muted: "#91a0b5",
        mint: "#6de0b0",
      },
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "sans-serif"],
      },
      boxShadow: {
        panel: "0 12px 32px rgba(0, 0, 0, 0.18)",
      },
    },
  },
  plugins: [],
};
