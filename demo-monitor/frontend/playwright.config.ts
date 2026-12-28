import { defineConfig } from "@playwright/test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const python = process.env.DRO_PYTHON ?? "python";
if (python.includes('"')) throw new Error("DRO_PYTHON must be an interpreter path");

export default defineConfig({
  testDir: "./e2e",
  testMatch: "observatory.spec.ts",
  timeout: 120_000,
  expect: { timeout: 12_000 },
  workers: 1,
  reporter: "list",
  use: { baseURL: "http://127.0.0.1:8765", browserName: "chromium", actionTimeout: 10_000 },
  projects: [
    { name: "desktop-1366", use: { viewport: { width: 1366, height: 768 } } },
    { name: "desktop-1920", use: { viewport: { width: 1920, height: 1080 } } },
  ],
  webServer: {
    command: `"${python}" -B -m uvicorn app:app --host 127.0.0.1 --port 8765 --no-access-log`,
    cwd: root,
    url: "http://127.0.0.1:8765/api/healthz",
    env: { APP_MODE: "local", PYTHONDONTWRITEBYTECODE: "1" },
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
