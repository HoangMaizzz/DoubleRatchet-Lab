# API and scenario coverage

## Session and action contract

`POST /api/sessions` creates a fresh sandbox and returns a `dro_session` HttpOnly, SameSite=Strict cookie. Public mode also sets Secure. Writes with an Origin must match the scheme and host, cross-site fetches are rejected, and the actual streamed request body is capped at 48 KiB. API responses are private and use `Cache-Control: no-store`. The cookie contains an opaque session ID and high-entropy owner token; only a SHA-256 token hash is stored.

Every mutating action carries:

```json
{
  "expected_revision": 4,
  "action_id": "act_0123456789abcdef0123456789abcdef"
}
```

Action bodies reject unknown properties and type coercions. Participant names, network controls, packet IDs, and tamper targets use explicit allowlists. Successful and expected protocol-rejection results share the `ActionResult` envelope (status, normalized error, state effect, before/after revision, packet views, action data, snapshot references, and full trace). Every published action advances the revision, including escrow inspection. A protocol rejection can change transport attempt metadata while preserving the receiver's committed connection.

A repeat of a retained action ID with the identical revision and payload returns the original result. Every published ID stays reserved for the one-hour session lifetime, so evicted or reset-invalidated IDs return 409. The server retains the most recent two full results. Reset and new guided runs clear older cached responses and packets while preserving the ID ledger and fixed expiry.

| Status | HTTP | Meaning |
| --- | ---: | --- |
| Created session | 201 | New sandbox and owner cookie |
| Completed action | 200 | Action committed; a protocol rejection may be in the result |
| Invalid request | 422 | Normalized request validation or invalid sandbox selection |
| Cross origin | 403 | Origin scheme/host or cross-site check failed |
| Request too large | 413 | Content or streamed request exceeded 48 KiB |
| Missing/wrong owner | 401 | Cookie is absent or not owned by caller |
| Expired session | 410 | One-hour session no longer exists |
| Revision/action conflict | 409 | Stale revision or action ID reused for different input |
| Rate/packet bound | 429 | Session or packet operation limit reached |
| Monitor/storage failure | 503 | Staged state was discarded or the store is unavailable; an ambiguous lost response should be retried with its original action ID |

## Endpoint details

- `GET /api/healthz` returns service identity and API version.
- `POST /api/sessions` creates identities, authority keys, certificates, verified contacts, initial trace, and state. `GET /api/session` returns the owner's current sanitized state, all retained packet summaries, latest 64 transcript entries, public authority fingerprints and recent action IDs.
- `GET /api/participants` returns participant/contact views.
- `POST /api/session/reset` creates fresh CA/government/client keys and certificates and clears ratchet, messages, and packets.
- `POST /api/actions/send` accepts `sender`, `recipient`, `plaintext`, and `automatic`. It calls the actual sender and optionally the actual receiver. Transcript entries distinguish outgoing text from authenticated incoming text.
- `POST /api/packets/{packet_id}/deliver` calls the real receiver. `recipient_override` is available for the wrong-recipient scenario.
- `POST /api/network` accepts `hold`, `drop`, `reorder`, `tamper`, `replay`, and `retry_original`. Tampering creates a distinct copy at the original queue position and retains the canonical original ID across repeated mutations. Reordering must name every queued packet exactly once. Replay requires a packet with a prior successful delivery.
- `GET /api/packets/{packet_id}` returns the selected packet's validated packet view and queue status.
- `GET /api/actions/{action_id}` returns an owner-scoped retained action result. An evicted or reset-invalidated ID returns 422.
- `GET /api/scenarios` lists scenario names/explanations; `POST /api/scenarios/{scenario_id}/run` runs a full atomic scenario transaction.
- `POST /api/government-access` recovers the selected synthetic packet's Message Key through its actual header envelope and decrypts its actual body.

## Scenario coverage

Every scenario creates fresh sandbox authority and participant keys, signed and verified certificates, fingerprint scope, and empty connection/message/packet state. It invokes the original `MessengerClient`, records a complete action trace, and can be run again with a new action ID. Playback operates on the recorded events.

| ID | Behavior and actual observation |
| --- | --- |
| S01 | Records twelve successful contact verifications and then mutates Dave's certificate public key; Alice's actual CA check rejects it. |
| S02 | Alice's first identity-based session, actual encrypted packet, Bob's authenticated delivery. |
| S03 | Same plaintext sent twice; distinct real Message Key fingerprints, then both authenticated. |
| S04 | AABAB five-message conversation; verifies header counters (0,0), (1,0), (0,0), (0,2), (0,1) and two actual root derivations per receive ratchet. |
| S05 | Three actual sends without a reply; sender chain advances and packets remain queued. |
| S06 | Sends three packets and delivers 3 → 1 → 2; actual skipped-key store and consumption. |
| S07 | Leaves an old-chain packet queued, crosses a real DH boundary, then consumes its cached old-chain key. |
| S08 | Tampered ciphertext is rejected with rollback; retry of immutable original authenticates. |
| S09 | Delivers once, replays, and confirms real counter/replay rejection with unchanged receiver state. |
| S10 | Delivers a later packet to cache an earlier key, rejects a tampered cached-key packet, then accepts its original. |
| S11 | Actual 33-key skip gap rejection, fills the receiver's 32-key skipped cache, crosses a DH boundary, and records eviction. |
| S12 | A Bob-addressed packet fails at Claire; Alice's Bob and Claire contact states stay independent. |
| S13 | Sender, authenticated receiver, and Government Access recover the same Message Key fingerprint. The government path records actual ECDH, wrapping-key derivation, envelope recovery, and AES-GCM plaintext recovery. |
| S14 | Alice and Bob both initiate before receiving; both incoming packets reject and both post-send states remain committed. |

S14 reports the behavior of this lab engine. The Observatory does not alter the protocol to make this unsupported case succeed.

## UI trace playback

The UI retains up to eight action recordings within a workspace. Previous/next, play/pause, seek, speed, and instant controls select recorded event indices only. Packet selection may fetch an existing immutable owner-session packet view. Export downloads the expanded sanitized trace without chat plaintext or action results.
