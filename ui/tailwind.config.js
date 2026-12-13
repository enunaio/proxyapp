/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // Графит и уголь, как в требованиях к оформлению. Названия по роли,
        // а не по цвету: так проще поменять палитру, не трогая разметку.
        surface: {
          base: "#0e1013",
          raised: "#15181d",
          card: "#1a1e24",
          border: "#262b33",
          hover: "#20242b",
        },
        ink: {
          bright: "#f2f4f7",
          normal: "#c3c9d4",
          muted: "#8b93a1",
          faint: "#5d6572",
        },
        accent: {
          DEFAULT: "#5b8cf5",
          dim: "#3f5fa8",
          wash: "#1b2236",
        },
        state: {
          ok: "#4ade80",
          warn: "#fbbf24",
          bad: "#f87171",
        },
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "Cascadia Mono", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
