import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Tauri serves the built files from disk, so assets must be referenced
// relatively; an absolute "/assets/..." would not resolve.
export default defineConfig({
  plugins: [react()],
  base: "./",
  clearScreen: false,
  server: {
    port: 5183,
    strictPort: true,
  },
  build: {
    target: "chrome110",
    outDir: "dist",
    emptyOutDir: true,
  },
});
