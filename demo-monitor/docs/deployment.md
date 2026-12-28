# Deployment and storage

## Release candidate and hosting status

The repository root is the Vercel project root. `app.py` imports the single FastAPI app from `demo-monitor/backend/api.py` and puts the canonical engine at `project2/src` on Python's module path. Root `requirements.txt` contains runtime dependencies. `.python-version` requests Python 3.12. `vercel.json` runs `npm ci` and the Vite production build, explicitly includes the canonical engine, backend and built frontend, and excludes submission PDFs, evidence, member information, test and development directories, environment files and caches.

Vercel supports FastAPI as an ASGI function, Python selection through `.python-version`, and file inclusion/exclusion patterns. The configured build command produces `demo-monitor/frontend/dist`, which FastAPI serves at `/` when present. The application's top-level middleware also protects API responses. The configured 1 MiB action and 2 MiB state caps are below the documented 4.5 MB non-streaming function response limit. See [FastAPI on Vercel](https://vercel.com/docs/frameworks/backend/fastapi), [Python runtime](https://vercel.com/docs/functions/runtimes/python), [Vercel configuration](https://vercel.com/docs/project-configuration/vercel-json), and [function limits](https://vercel.com/docs/functions/limitations).

QA01 accepted the local release candidate, including both Python versions, the built frontend, real Chromium workflows, and encrypted Redis emulator tests. The coordinator confirmed publication rights for the feature branch and pull request. REL01 published the approved source to `feat/double-ratchet-observatory` and opened [PR #1](https://github.com/HoangMaizzz/DoubleRatchet-Lab/pull/1) targeting `main`. Both hosted GitHub Actions workflows passed for the release source at `0879eb73f8075631512995b9961df20afa415899` ([push run](https://github.com/HoangMaizzz/DoubleRatchet-Lab/actions/runs/52229344852), [PR run](https://github.com/HoangMaizzz/DoubleRatchet-Lab/actions/runs/52229398034)). Each Python version passed 18 official, 11 supplemental and 29 Observatory backend tests. Frontend lint, five component tests, types, build, six built-app Chromium tests and one Vite proxy test passed. The PR checks track the current feature commit. A protected Vercel Preview and live Redis verification require the correct authorized provider configuration.

## Local production-shape check

From the repository root:

```powershell
.\demo-monitor\setup.ps1
npm --prefix demo-monitor/frontend ci
npm --prefix demo-monitor/frontend run build
.\demo-monitor\run.ps1 -Production
```

The script explicitly selects local mode when no mode is set. For a direct launch of the root entrypoint, set `APP_MODE=local` first. Then check `http://127.0.0.1:8000/api/healthz` and open `http://127.0.0.1:8000`. The Playwright suite also runs the root entrypoint with local mode and verifies the real built application at both desktop resolutions.

## Public-mode configuration

Create a Redis-compatible REST store with HTTPS. Supply these environment variables in a secret manager (for Vercel, Project Settings → Environment Variables):

| Variable | Required | Value |
| --- | --- | --- |
| `APP_MODE` | Yes | `public` |
| `UPSTASH_REDIS_REST_URL` | Yes | HTTPS REST endpoint |
| `UPSTASH_REDIS_REST_TOKEN` | Yes | Store access token |
| `SESSION_ENCRYPTION_KEY` | Yes | Standard Base64 encoding of exactly 32 random bytes |

After linking the authorized existing project, use Vercel CLI 64.6 or later. Generate 32 random bytes and pipe the Base64 value directly to the branch-scoped Preview secret manager from PowerShell. Keep the key out of terminal output, local files, command arguments and Git.

```powershell
& .\demo-monitor\.venv\Scripts\python.exe -c "import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())" |
    vercel env add SESSION_ENCRYPTION_KEY --environment preview --git-branch feat/double-ratchet-observatory --type secret --yes
```

Keep the existing encryption key for later deployments that should retain active sessions. Configure `APP_MODE` and the Redis endpoint/token in the same Preview branch using project Environment Variables. Use Secret type for the Redis credentials. See [Vercel environment CLI](https://vercel.com/docs/cli/env). The root `app.py` entrypoint defaults to public mode even when optional Vercel environment variables are unavailable. It fails at startup if public mode lacks required values or the key is invalid. Explicit local mode is rejected when `VERCEL=1` is present; an unknown mode is also rejected.

The adapter sends encrypted version 2 session records over HTTPS with redirect following disabled. AES-GCM authenticates session ID, revision and expiry. Lua checks the old revision and unchanged fixed expiry before replacing a record. A separate Lua admission counter limits new public sessions to 20 per fixed hour. The record stores engine state in explicit tagged JSON; action results use compact validated JSON. The 4 MiB cap plus Base64 expansion is below the documented 10 MB single-request limit for applicable Upstash Redis plans. Verify the selected provider's current quotas and actual record sizes during deployment review. See [Upstash request size limits](https://upstash.com/docs/redis/troubleshooting/max_request_size_exceeded).

Configure actual values in the deployment secret manager after separate deployment authorization. Local tests use synthetic keys and a Redis emulator.

## Vercel Preview preparation, access and rollback

REL01 is limited to Preview. Vercel targets Production for the first deployment of a project, including when `--target=preview` or a feature branch is selected. Confirm the correct account/team and an existing authorized project with deployment history before connecting or deploying. If no eligible project is available, pause this operation. See [Vercel environments](https://vercel.com/docs/deployments/environments).

After separate deployment authorization:

1. Verify the existing project's repository connection, production branch, deployment history, plan and root directory. Use `HoangMaizzz/DoubleRatchet-Lab` at the repository root, with `main` as the production branch. Enable Vercel Authentication with Standard Protection for Preview access and grant the coordinator access. See [Deployment Protection](https://vercel.com/docs/deployment-protection).
2. Keep the configured build command from `vercel.json`. Confirm that `demo-monitor/frontend/dist` is produced and the FastAPI entrypoint is root `app.py`.
3. Use Python 3.12 through `.python-version` and Node.js 24.x or 26.x for the Vite build. The frontend manifest requires Node.js 24 or later. See [Node.js runtime versions](https://vercel.com/docs/functions/runtimes/node-js/node-js-versions).
4. Reuse an authorized dedicated Redis REST database, or obtain approval for a specific free database. Configure the four environment variables above for Preview on `feat/double-ratchet-observatory`. Confirm the plan, HTTPS endpoint, quota, deployment protection and available platform traffic controls before deploying.
5. Once GitHub CI passes, deploy the verified feature commit to Preview using the connected Git project or `vercel deploy --target=preview` from the linked project with its prior deployment history confirmed. Record the commit, deployment ID, URL, status, runtime versions and storage integration. Access the protected Preview URL through the Vercel dashboard or PR check, authenticated as an authorized reviewer.
6. Confirm `/api/healthz`, built assets, session creation, same-origin HTTPS cookies, real send/deliver, revision protection, Redis persistence, scenario workflows and browser console/HTTP errors. Use only synthetic messages. Inspect hosting logs for normalized failures. Keep session records, keys and credentials out of logs and screenshots.
7. Choose **Reset** in the Observatory to regenerate the current sandbox. The one-hour absolute session expiry remains in effect.
8. To redeploy, select the eligible feature-branch commit and verify the deployment target is Preview. For rollback, use an earlier known-good Preview URL when available, or redeploy its approved commit as Preview. Recheck session compatibility, protection, health and send/deliver. Preserve `main` and the current production deployment.

The verified local build and hosted GitHub CI use the root FastAPI entrypoint. Redis adapter verification uses an isolated emulator. At the REL01 GitHub integration checkpoint, Vercel project/account access and an authorized dedicated Redis instance are pending. Preview URL, deployment ID, hosted persistence, browser acceptance and hosting logs remain unverified.

## Operational limits and caveats

- Vercel function instances rely on Redis REST for authoritative public session state. Public mode fails closed if the required configuration is absent, and the Vercel runtime rejects local mode.
- HTTPS Preview should issue `Secure`, `HttpOnly`, `SameSite=Strict` owner cookies. Verify actual proxy headers, session persistence across independent requests, and same-origin behavior on the deployed URL.
- The request body limit is 48 KiB. Action results are limited to 1 MiB, state responses to 2 MiB, and plaintext session records to 4 MiB. The REST response cap is 8 MiB. These are below the applicable 4.5 MB non-streaming Vercel response and 10 MB Upstash single-request ceilings for the respective payloads. Actual worst-case encoded record requests and function duration still require hosted measurement. Vercel's documented Python bundle limit is 500 MB and Hobby fluid-compute duration is at most 300 seconds. See [function limits](https://vercel.com/docs/functions/limitations) and [Upstash request limits](https://upstash.com/docs/redis/troubleshooting/max_request_size_exceeded).
- A dedicated Upstash Free database is suitable for a small, protected educational demonstration subject to its actual quotas. The documented allowance is 250 MB data, 10 GB monthly bandwidth and 500,000 monthly commands. Forty maximum-sized sessions could overlap across two hours' admission windows; their Base64-encoded records alone could approach 224 MB before metadata or Redis overhead. A busy demo can exhaust bandwidth earlier. Keep access limited, check command/data/bandwidth usage regularly, and pause usage if the free allowance is approached. Paid upgrades require separate authorization. See [Upstash Redis pricing](https://upstash.com/pricing/redis) and [billing](https://upstash.com/docs/redis/overall/billing).
- Each public sandbox expires after one hour and allows up to 200 actions. New public sandboxes are globally capped at 20 per fixed hour. Use the project's available free firewall/protection settings and monitor usage; Vercel Authentication is the recommended Preview gate for this review. See [Vercel Hobby limits](https://vercel.com/docs/plans/hobby) and [WAF pricing](https://vercel.com/docs/vercel-firewall/vercel-waf/usage-and-pricing).
- The coordinator confirmed rights to publish the approved source to the existing repository. Hosting credentials, the Preview account/project, provider configuration, deployment authorization and live test evidence must be confirmed separately. The deployment package excludes course submissions, historical evidence, development artifacts and environment files.
