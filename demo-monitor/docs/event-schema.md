# Event and state schemas

Public action, event, packet and standalone state models use `schema_version: 1`. The wire `TraceCollection` uses version 2 to share repeated ordered skipped-key entries. Models are frozen Python dataclasses and validate fields before serialization. Unknown event types, unexpected detail fields, invalid fingerprints, non-finite numbers, deep JSON values, invalid identifiers, and unsupported packet objects fail collection.

## Trace collection

`TraceCollection` contains:

- `schema_version`, `sandbox_id`, `action_id`, and `status` (`complete` or `incomplete`).
- `first_seq` and `last_seq`, with a contiguous monotonically increasing sequence.
- `events`, `snapshots`, unique-pair `diffs`, and `skipped_entries`, a table of actual `{dh_public_fp, n, message_key_fp}` entries. Each trace connection snapshot's `skipped_refs` is an ordered array of zero-based indices into that table. The standalone session state view uses explicit `skipped` arrays. The browser expands the table and exports the explicit version 1 trace shape for independent inspection.

The controller publishes only a complete trace. A collector overflow or schema failure aborts publication; it does not silently remove tail events.

## Protocol event

Each `ProtocolEvent` serializes these fields:

```json
{
  "schema_version": 1,
  "seq": 7,
  "sandbox_id": "sbx_…",
  "action_id": "act_…",
  "packet_id": "pkt_…",
  "actor": "Alice",
  "contact": "Bob",
  "origin": "engine",
  "type": "MESSAGE_KEY_DERIVED",
  "stage": "send",
  "source": {
    "function": "MessengerClient._advance_chain",
    "anchor": "project2/src/messenger.py#MessengerClient._advance_chain"
  },
  "state_scope": "none",
  "status": "ok",
  "error": null,
  "before_snapshot_id": null,
  "after_snapshot_id": null,
  "details": {
    "message_key_fp": "sk_…",
    "previous_chain_fp": "sk_…",
    "message_number": "0",
    "sender_dh_fp": "pk_…"
  }
}
```

`origin` is `engine`, `controller`, or `network`; `state_scope` is `none`, `candidate`, or `committed`. `status` distinguishes success and expected rejection. Infrastructure failures abort the whole action. Snapshot references are `null` when an event does not carry state. A snapshot with `connection: null` explicitly represents a captured uninitialized connection. Event references must belong to the same action, actor, and contact; both references have a validated corresponding diff.

Event types and detail fields are allowlisted in `backend/schemas.py`. Core engine families cover certificate creation/verification, ECDH and root updates, chain/message-key advancement, header construction, government-envelope creation, AES-GCM attempts, candidate/commit/rollback, skipped-key cache changes, and protocol rejection. Controller/network families cover packet queue mutation, scenario boundaries, and lab Government Access.

## State snapshots and diffs

`StateSnapshot` contains actor/contact, candidate or committed scope, public identity/contact fingerprints, and a `ConnectionSnapshot`. Connection state includes root/local/peer/send/receive fingerprints, `ns`, `nr`, `pn`, and the ordered skipped-key entries with capacity 32. No raw key bytes are serialized.

`StateDiff` identifies `from_snapshot_id` and `to_snapshot_id`, changed state fields, added/removed skipped keys, cache ordering, and before/after cache counts. Repeated references to the same snapshot pair share one diff entry.

Candidate snapshots describe a working receive/send state. A receive candidate is committed only after actual AES-GCM authentication and successful plaintext decoding. A rejected cached-key attempt records the candidate removal and the restored committed snapshot with the original ordered cache. Cache and root events carry the actual contact. Header validation, skip rejection, authentication failure, and commitment have separate events.

## Packet models

`PacketMetadata` carries sandbox/action identity, sender/recipient, variant, and canonical original packet identity. `PacketView` keeps header insertion order as an array of `{name, value}` entries and separately exposes actual body ciphertext/tag Base64 byte views with lengths. Public key bytes are fingerprint-labelled. Counters in state and event details are decimal strings; packet header counters use JSON numbers within the safe integer range and decimal strings above it. Header AAD is represented by a SHA-256 digest; the engine authenticates its original `str(header)` representation.

## Secret fingerprint examples

Fingerprint prefixes are typed so public material and sandbox HMAC fingerprints are visually distinct. Fingerprints are teaching aids, not key material. The 128-bit truncation is applied after SHA-256/HMAC-SHA-256, and the secret HMAC key never leaves the server.
