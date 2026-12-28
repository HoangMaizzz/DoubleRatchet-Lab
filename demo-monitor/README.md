# Double Ratchet Observatory

An interactive teaching monitor for the repository's `MessengerClient`. The browser displays actual certificate checks, ratchet events, packet bytes, authentication results, state snapshots, and network actions captured by the Python engine. Timeline playback reads the recorded trace and never reruns cryptography.

This is a synthetic lab. Its Government Access demonstration is a fixture in the submitted protocol and is labelled **“Lab-specific key escrow — not standard Signal Double Ratchet.”** It is not a production messenger.

## Public teaching demo

[Open Double Ratchet Observatory](https://double-ratchet-observatory.vercel.app) without a Vercel account. Follow the [five-minute classroom demonstration](docs/live-demo.md), or choose one of 14 guided scenarios. Use synthetic messages only.

## What is included

- React, TypeScript, Vite, and a responsive dark technical dashboard.
- FastAPI action API around `project2/src/messenger.py`.
- Separate Alice, Bob, Claire, and Dave identities and per-contact ratchet state.
- A three-column Alice / network / Bob workspace with manual or automatic delivery, hold, drop, reorder, tamper, replay, and original retry.
- Ratchet Explorer, Packet Inspector, Security Lab, and Event Timeline panels.
- Base64 and hexadecimal packet byte views, message-key and chain fingerprints, counters, skipped-key cache, state diffs, playback controls, and presentation mode.
- Fourteen recorded guided scenarios, including simultaneous initiation (S14), plus Free Play.
- Bounded local sessions and an encrypted Redis REST storage adapter for the hosted educational demo.

## Requirements

- Python 3.12 or 3.14.
- Node.js 24 or newer and npm.
- The repository source at `project2/src`.

The original lab uses `pycryptodome`. Dependency versions are pinned in `backend/requirements.txt`; test-only dependencies are in `backend/requirements-dev.txt`.

## Run locally on Windows

From the repository root in PowerShell:

```powershell
.\demo-monitor\setup.ps1
```

The setup script discovers installed Python 3.12 and 3.14 interpreters, preferring 3.12, and reuses an existing compatible `.venv`. In the QA01 Windows environment, `py -3.12` did not resolve the uv-managed interpreter. To select an interpreter explicitly, use its full path:

```powershell
.\demo-monitor\setup.ps1 -PythonPath "C:\path\to\python.exe"
```

On this workstation, `py -V:Astral/CPython3.12.15 --version` is a working company-qualified launcher selector. Run `py -0p` to discover the actual path/version on another workstation.

Start the API in one terminal:

```powershell
.\demo-monitor\run.ps1
```

Start Vite in a second terminal:

```powershell
cd demo-monitor\frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api` to FastAPI at `http://127.0.0.1:8000`. The API also serves `frontend/dist` when built, so the production-shape local check can use `http://127.0.0.1:8000` after a frontend build.

To run the built application from one server, stop the dev servers, then from the repository root:

```powershell
npm --prefix demo-monitor/frontend ci
npm --prefix demo-monitor/frontend run build
.\demo-monitor\run.ps1 -Production
```

## Run locally on Linux or macOS

From the repository root:

```sh
python3.12 -m venv demo-monitor/.venv
demo-monitor/.venv/bin/python -m pip install -r demo-monitor/backend/requirements-dev.txt
```

Start the API with `./demo-monitor/run.sh`. In another terminal, run:

```sh
cd demo-monitor/frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. If the shell does not preserve executable bits on the script, use `sh demo-monitor/run.sh` from the repository root.

For the built app, run `npm --prefix demo-monitor/frontend ci`, `npm --prefix demo-monitor/frontend run build`, then `sh demo-monitor/run.sh --production`.

## Using the UI

1. Choose **Free play** or a guided scenario from the workspace selector.
2. Send from Alice or Bob. Each panel can also select Claire or Dave as its participant, and choose a verified contact. Outgoing messages appear as soon as they are queued; incoming plaintext appears after authentication.
3. With **Auto deliver** off, the network queue waits for Hold, Release, Deliver, Reorder, or Drop. Choose a packet to open its actual header and ciphertext/tag.
4. Use Security Lab to alter a sandbox packet copy, replay a delivered packet, retry the original, or inspect a synthetic packet with Government Access.
5. Use the shared recording and playback controls to select an action, play, pause, step, seek, set speed, or jump to the final event. The Ratchet Explorer follows the selected recorded connection and can switch to live committed state. Export trace downloads validated snapshots and events without chat plaintext or action results.
6. Use Reset to create fresh identities, certificates, and packet state in the current isolated sandbox.

S01–S14 are listed in [API and scenarios](docs/api-and-scenarios.md). Every guided run regenerates the sandbox's authority, identities, certificates, fingerprint key, connections and queue. Running another scenario or resetting invalidates earlier downloadable server action results and old packets.

## API

All action requests require an owner cookie, `expected_revision`, and an idempotency `action_id`. Every published action advances the revision, including completed rejection and escrow inspection. See [API and scenarios](docs/api-and-scenarios.md).

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/healthz` | Health and API version |
| `POST` | `/api/sessions` | Create a sandbox and HttpOnly owner cookie |
| `GET` | `/api/session` | Current participants, state, messages, queue, and packet summary |
| `GET` | `/api/participants` | Participant/contact state |
| `POST` | `/api/session/reset` | New keys/certificates and empty protocol state |
| `POST` | `/api/actions/send` | Real message encryption and optional delivery |
| `POST` | `/api/packets/{id}/deliver` | Real receiver processing |
| `POST` | `/api/network` | Hold, drop, reorder, tamper, replay, or retry original |
| `GET` | `/api/packets/{id}` | Packet view with approved bytes and metadata |
| `GET` | `/api/actions/{id}` | Retrieve one of the recent retained action traces |
| `GET` | `/api/scenarios` | Scenario descriptions |
| `POST` | `/api/scenarios/{id}/run` | Execute one real scenario transaction |
| `POST` | `/api/government-access` | Decrypt the selected lab-generated packet through its real escrow envelope |

## Tests and build

From the repository root after setup:

```powershell
$python = ".\demo-monitor\.venv\Scripts\python.exe"
& $python -B tools\run_tests.py
& $python -B tools\test_participants.py
$env:PYTHONPATH = "project2\src;demo-monitor"
& $python -B -m unittest discover -s demo-monitor\tests -p "test_*.py" -v
```

The differential protocol test uses the baseline Git blob at `7507985e669ba149a3e2707fcc4d5e0c042c4d9c`; a coordinator review bundle includes the same baseline source for offline execution. The Redis tests execute the adapter's actual Lua in an isolated Redis emulator.

Frontend checks:

```powershell
cd demo-monitor\frontend
npm ci
npm run lint
npm test -- --run
npm run build
npx playwright install chromium
$env:DRO_PYTHON = (Resolve-Path ..\.venv\Scripts\python.exe).Path
npm run test:e2e
npm run test:e2e:dev
```

`npm run build` runs TypeScript checks for the application and browser test code before Vite emits `dist/`. Playwright starts the actual built app at port 8765 and tests workflows at 1366 × 768 and 1920 × 1080. The separate development-proxy test starts Vite and the API at ports 5173 and 8000, verifying browser-origin preservation and authenticated delivery. Stop any existing demo servers before running these tests. On Linux, use `npx playwright install --with-deps chromium` and set `DRO_PYTHON` to the virtual environment's Python path. Optional `DRO_QA_SCREEN_DIR` names an output directory for representative synthetic screenshots. Test outputs are ignored by Git.

GitHub Actions runs both Python versions, frontend lint/types/components/build, and the real Chromium workflows.

## Limits and current boundaries

- Local mode uses a process-local, bounded 128-session store. It is for local development only; process restart loses sessions.
- Session lifetime is fixed at one hour from creation, matching the owner cookie. A fresh sandbox reset does not extend that lifetime. Each session can publish up to 200 actions. Older action IDs remain reserved after their response is evicted.
- Message plaintext is at most 4096 UTF-8 bytes; packet history retains up to 128 records; the live queue holds up to 64 packets. The live transcript exposes the latest 64 entries out of at most 256 retained send/receive entries.
- Action results are capped at 1 MiB, state responses at 2 MiB, and serialized session records at 4 MiB in either store. A transaction with an oversized result or record fails before publication.
- Browser history retains eight recordings per workspace. The server retains two recent full action results, plus the bounded action-ID ledger for the session's lifetime.
- Public mode requires an HTTPS Redis REST endpoint, token, and a Base64 32-byte AES-GCM encryption key. Production uses a distinct session namespace, a fresh encryption key and restricted Redis ACL token; the protected Preview uses its existing namespace. Credentials are stored in Vercel Secret variables.
- Public mode limits new sandboxes globally to 20 per fixed hour and requires actual hosted storage. The root deployment entrypoint defaults to public mode; the local run scripts set local mode explicitly.
- Publication and the educational production demo were authorized. See [deployment and storage](docs/deployment.md) for deployment, recovery and operational limits.
- The engine implements this repository's lab protocol and its known limitations. It is not Signal-compatible or a substitute for a reviewed messaging implementation.

## Technical notes

- [Architecture and transaction model](docs/architecture-and-transactions.md)
- [Event and state schemas](docs/event-schema.md)
- [API and scenario coverage](docs/api-and-scenarios.md)
- [Deployment and storage](docs/deployment.md)
