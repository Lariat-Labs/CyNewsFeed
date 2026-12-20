import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The production build is written into the Go module and embedded in the binary.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "../backend/internal/web/dist", emptyOutDir: true, assetsInlineLimit: 0 },
  server: {
    port: 5173,
    proxy: { "/api": "http://localhost:8080", "/healthz": "http://localhost:8080" },
  },
});
