import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    strictPort: true,
    // The browser Origin uses Vite's host and port. Preserve that Host
    // through the loopback proxy so the API's same-origin check stays exact.
    proxy: { "/api": { target: "http://127.0.0.1:8000", changeOrigin: false } },
  },
  test: { environment: "jsdom", setupFiles: ["./src/test-setup.ts"], css: true, include: ["src/**/*.test.ts", "src/**/*.test.tsx"] },
});
