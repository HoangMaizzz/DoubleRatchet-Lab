# Architecture and transaction model

## Components

```text
Browser (React / TypeScript / Vite)
        │ same-origin JSON actions
        ▼
FastAPI API ── DemoController ── SessionStore
                    │                 ├─ bounded process-local store
                    │                 └─ encrypted Redis REST adapter (public mode)
                    ▼
            EngineAdapter / Sandbox
                    │ observer callback, bound per client and action
                    ▼
     project2/src/messenger.py + existing lib.py
```

The engine remains the source of packet, state, and authentication facts. The adapter creates sandbox participants, signed certificates, the transport queue, and the lab Government Access operation using the existing crypto helpers. It does not provide another ratchet implementation.

## Observation boundary

`MessengerClient` accepts an optional observer. With no observer, the hook returns immediately. There is no process-wide hook or monkey patch. Each controller action clones its published sandbox, binds a collector to the cloned clients, runs the canonical engine, validates the trace, and attempts a revision compare-and-swap.

The engine catches observer exceptions so instrumentation does not change a cryptographic return/raise path. It sets a sticky failure flag. The adapter checks that flag after engine execution; the controller then discards the clone and its staged packets and trace. The original operation has already completed only in the uncommitted clone.

Engine source anchors use function identifiers such as `project2/src/messenger.py#MessengerClient.receive_message`. Function anchors remain stable when instrumentation changes line numbers. Controller and network events use their own source file anchors.

## Commit and rejection behavior

1. Read the owned session and check expiry, revision, action ID, and rate limits.
2. Clone participants, certificates, keys, packet records, queue, and messages.
3. Bind an action-local `TraceCollector` to cloned clients.
4. Run one real action or guided scenario.
5. Validate all collected observations and check observer failure flags.
6. Build and validate the full sanitized action result and state view. Enforce the 1 MiB action and 2 MiB state response bounds. Detach the observer before publication.
7. Serialize and validate the staged record against the 4 MiB session bound, then publish the state and trace together with a store-level compare-and-swap.

An expected engine rejection is a completed action: the receiver's committed ratchet state remains unchanged, the rejection event is retained, and network attempt metadata can be committed. Input precondition errors return a normalized HTTP error before publication. Collector, schema, or serialization errors discard the staged transaction. A lost storage response can be ambiguous; a client retries the same action ID.

Every published result advances the session revision by one, even if the connection/transport state is unchanged. This also protects the action ledger during simultaneous escrow reads. Repeating an action ID with the same revision and payload returns its cached result while retained; older IDs remain reserved for the session's fixed lifetime. Reset and guided execution replace the workspace with fresh CA, government, identities, certificates, packet state and fingerprint key, and invalidate old retained responses.

The in-memory store enforces its count and serialization limits under a lock. The Redis REST adapter stores a versioned, explicit JSON encoding inside AES-GCM with session ID, revision and expiry as associated data. A Redis Lua compare-and-swap verifies revision and unchanged expiry before replacing the ciphertext atomically. Both adapters preserve the fixed original one-hour expiration. The hosted adapter is verified with codec/seal/open tests, actual Lua execution in an isolated Redis emulator, REST boundary tests, and concurrent CAS tests. Live provider access remains a deployment gate.

## Fingerprints and public data

- Public keys: `pk_` plus the first 128 bits of SHA-256.
- Secret keys: `sk_` plus the first 128 bits of HMAC-SHA-256 using a random 256-bit sandbox key.
- Equal actual Message Keys in send, receive, and Government Access paths therefore correlate within one sandbox. The sandbox HMAC key is reset with a new sandbox and is never returned in API responses.
- Public traces allowlist exact event detail fields, validate fingerprint formats and trace references, and serialize cache entries through a shared ordered reference table. Packet header byte fields and ciphertext/tag bytes are Base64 and length-labelled.
- Full session state, including private keys, stays server-side. The hosted record is encrypted before Redis REST storage. Plaintext appears only for the educational chat and Government Access result in the owner session response.

## Bounds

The controller caps message input at 4096 UTF-8 bytes, retained packets at 128, queue entries at 64, transcript entries at 256 (64 in the state response), trace events at 2048 per action, and published actions at 200 per fixed session. The API caps request bytes at 48 KiB, action JSON responses at 1 MiB, and state responses at 2 MiB. Session records are capped at 4 MiB in both stores. Public creation uses an atomic Redis counter for 20 new sessions per fixed hour. The ledger retains at most 201 IDs (including initial creation) and two full responses. Oversized results fail before compare-and-swap.
