import { defineConfig } from "@playwright/test";
import { fileURLToPath } from "node:url";
import { delimiter, join } from "node:path";

const root = fileURLToPath(new URL("../..", import.meta.url));
const frontend = fileURLToPath(new URL(".", import.meta.url));
const python = process.env.DRO_PYTHON ?? "python";
if (python.includes('"')) throw new Error("DRO_PYTHON must be an interpreter path");

export default defineConfig({
  testDir: "./e2e",
  testMatch: "development.spec.ts",
  timeout: 45_000,
  use: { baseURL: "http://127.0.0.1:5173", browserName: "chromium", actionTimeout: 10_000 },
  webServer: [
    {
      command: `"${python}" -B -m uvicorn backend.api:app --app-dir demo-monitor --host 127.0.0.1 --port 8000 --no-access-log`,
      cwd: root,
      url: "http://127.0.0.1:8000/api/healthz",
      env: { APP_MODE: "local", PYTHONPATH: [join(root, "project2", "src"), join(root, "demo-monitor")].join(delimiter) },
      reuseExistingServer: false,
    },
    {
      command: "npm run dev",
      cwd: frontend,
      url: "http://127.0.0.1:5173",
      reuseExistingServer: false,
    },
  ],
});
