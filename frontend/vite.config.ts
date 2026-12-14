import path from "node:path"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

// Entwicklung: "npm run dev" startet die Oberfläche auf :5173 und leitet /api an das
// Backend (certpilot serve, Port 8443, selbstsigniert) weiter.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "./src") },
  },
  server: {
    proxy: { "/api": { target: "https://127.0.0.1:8443", secure: false } },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
    chunkSizeWarningLimit: 1000,
  },
})
