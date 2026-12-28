"""Versioned, allowlisted models returned by the Observatory backend."""

from __future__ import annotations

import base64
import json
import math
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping, TypeAlias


JsonValue: TypeAlias = None | bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"]

EVENT_DETAIL_FIELDS: dict[str, frozenset[str]] = {
    "SANDBOX_CREATED": frozenset({"participants"}),
    "AUTHORITY_KEY_GENERATED": frozenset({"role", "public_key_fp"}),
    "IDENTITY_KEY_GENERATED": frozenset({"public_key_fp"}),
    "CERTIFICATE_GENERATED": frozenset({"public_key_fp", "newly_generated"}),
    "CERTIFICATE_SIGNED": frozenset({"username", "public_key_fp", "signature_length"}),
    "CERTIFICATE_VERIFICATION": frozenset({"verified", "ca_public_key_fp", "certificate_key_fp"}),
    "CERTIFICATE_REJECTED": frozenset({"error_code"}),
    "CONTACT_SAVED": frozenset({"public_key_fp"}),
    "INITIAL_ROOT_DERIVED": frozenset({"local_public_key_fp", "peer_public_key_fp", "root_key_fp"}),
    "CANDIDATE_CREATED": frozenset({"before_snapshot_id", "after_snapshot_id"}),
    "DH_KEY_GENERATED": frozenset({"role", "public_key_fp"}),
    "DH_AGREEMENT_COMPLETED": frozenset({"step", "local_public_key_fp", "peer_public_key_fp", "shared_secret_fp"}),
    "ROOT_KEY_UPDATED": frozenset({"step", "direction", "previous_root_fp", "new_root_fp", "chain_key_fp"}),
    "SESSION_INITIALIZED": frozenset({"mode"}),
    "MESSAGE_KEY_DERIVED": frozenset({"message_key_fp", "previous_chain_fp", "message_number", "sender_dh_fp"}),
    "CHAIN_ADVANCED": frozenset({"direction", "purpose", "message_key_fp", "previous_chain_fp", "next_chain_fp", "message_number", "sender_dh_fp", "applied"}),
    "HEADER_CORE_BUILT": frozenset({"header_fields"}),
    "GOVERNMENT_DH_AGREEMENT": frozenset({"local_public_key_fp", "peer_public_key_fp", "shared_secret_fp"}),
    "GOVERNMENT_WRAP_KEY_DERIVED": frozenset({"wrap_key_fp"}),
    "GOVERNMENT_ENVELOPE_CREATED": frozenset({"message_key_fp", "wrap_key_fp", "iv", "envelope"}),
    "HEADER_BUILT": frozenset({"header_fields", "field_order"}),
    "MESSAGE_ENCRYPTED": frozenset({"message_key_fp", "iv", "aad_sha256", "ciphertext", "plaintext_length"}),
    "SEND_STATE_CANDIDATE": frozenset({"before_snapshot_id", "after_snapshot_id"}),
    "RECEIVE_STATE_CANDIDATE": frozenset({"before_snapshot_id", "after_snapshot_id"}),
    "STATE_COMMITTED": frozenset({"operation", "before_snapshot_id", "after_snapshot_id"}),
    "SKIP_RANGE_REJECTED": frozenset({"target", "current", "gap", "reason"}),
    "SKIP_RANGE_CHECKED": frozenset({"target", "current", "gap", "capacity"}),
    "SKIPPED_KEY_EVICTED": frozenset({"entry_dh_fp", "entry_n", "message_key_fp", "cache_count"}),
    "SKIPPED_KEY_STORED": frozenset({"entry_dh_fp", "entry_n", "message_key_fp", "cache_count"}),
    "HEADER_VALIDATION_REJECTED": frozenset({"error_code"}),
    "HEADER_VALIDATION_PASSED": frozenset({"field_order", "n", "pn"}),
    "RECEIVE_REJECTED": frozenset({"error_code", "candidate_created"}),
    "SKIPPED_KEY_LOOKUP": frozenset({"dh_public_key_fp", "message_number", "cache_hit", "cache_count"}),
    "SKIPPED_KEY_CONSUMED": frozenset({"entry_dh_fp", "entry_n", "message_key_fp", "cache_count"}),
    "PEER_DH_CHECKED": frozenset({"previous_peer_fp", "incoming_peer_fp", "changed"}),
    "RATCHET_COUNTERS_RESET": frozenset({"peer_public_key_fp", "pn", "ns", "nr"}),
    "DH_RATCHET_EXECUTED": frozenset({"peer_public_key_fp"}),
    "DECRYPT_ATTEMPTED": frozenset({"message_key_fp", "iv", "aad_sha256", "ciphertext", "key_source"}),
    "MESSAGE_AUTHENTICATED": frozenset({"plaintext_length", "key_source"}),
    "AUTHENTICATION_FAILED": frozenset({"error_code"}),
    "CANDIDATE_DISCARDED": frozenset({"error_code", "before_snapshot_id", "after_snapshot_id"}),
    "PACKET_ENQUEUED": frozenset({"packet_id", "sender", "recipient", "queue_count"}),
    "PACKET_HELD": frozenset({"packet_id", "queue_count", "held"}),
    "PACKET_DROPPED": frozenset({"packet_id", "queue_count"}),
    "PACKET_REORDERED": frozenset({"packet_ids", "queue_count"}),
    "PACKET_DELIVERED": frozenset({"packet_id", "recipient", "delivery_status"}),
    "PACKET_TAMPERED": frozenset({"packet_id", "original_packet_id", "field"}),
    "PACKET_REPLAYED": frozenset({"packet_id", "attempt"}),
    "GOVERNMENT_KEY_RECOVERED": frozenset({"message_key_fp"}),
    "GOVERNMENT_DECRYPT_ATTEMPTED": frozenset({"message_key_fp", "iv", "aad_sha256", "ciphertext"}),
    "GOVERNMENT_ACCESS_REJECTED": frozenset({"error_code", "step"}),
    "GOVERNMENT_DECRYPTED": frozenset({"message_key_fp", "plaintext_length"}),
    "SANDBOX_RESET": frozenset({"sandbox_id"}),
    "SCENARIO_STARTED": frozenset({"scenario_id", "title"}),
    "SCENARIO_COMPLETED": frozenset({"scenario_id", "step_count", "status"}),
}

_NESTED_KEYS = frozenset({
    "name", "type", "encoding", "value", "byte_length", "fingerprint",
    "ciphertext", "tag", "ciphertext_length", "tag_length", "fields",
    "dh_public_fp", "n", "message_key_fp", "status", "reason",
    "sender", "recipient", "queued", "delivered", "plaintext", "packet_id",
    "packet_ids", "attempt", "action_id", "revision", "result", "error",
    "code", "category", "scenario_id", "title", "explanation", "step_count",
    "participants", "keys", "items", "count", "capacity", "id", "label",
    "direction", "mode", "automatic", "delivery_status", "authenticated",
    "message", "messages", "header_fields", "metadata", "body", "aad_sha256",
    "network_action", "queue", "reset", "received_plaintext", "delivery_error",
    "packet_count", "max_queue", "expires_at", "verified", "public_key_fp",
    "identity_public_fp", "connections", "contacts", "connection", "scope",
    "root_fp", "local_public_fp", "local_key_role", "peer_public_fp",
    "send_chain_fp", "recv_chain_fp", "ns", "nr", "pn", "skipped",
    "skipped_capacity", "participants", "revision_before", "revision_after",
    "state_effect", "action_type", "schema_version", "events", "snapshots",
    "diffs", "first_seq", "last_seq", "source", "function", "anchor",
    "origin", "stage", "state_scope", "before_snapshot_id", "after_snapshot_id",
    "signature_length", "newly_generated", "public_key_fp", "certificate_key_fp",
    "ca_public_key_fp", "local_public_key_fp", "peer_public_key_fp", "root_key_fp",
    "shared_secret_fp", "previous_root_fp", "new_root_fp", "chain_key_fp",
    "wrap_key_fp", "message_number", "sender_dh_fp", "previous_chain_fp",
    "next_chain_fp", "purpose", "applied", "field_order", "iv", "envelope",
    "plaintext_length", "operation", "target", "current", "gap", "capacity",
    "entry_dh_fp", "entry_n", "cache_count", "error_code", "candidate_created",
    "dh_public_key_fp", "cache_hit", "previous_peer_fp", "incoming_peer_fp",
    "key_source", "scenario_id", "title", "step_count", "explanation", "outcomes",
    "packet_ids", "message_key_fp", "delivery_status", "held", "variant",
    "original_packet_id", "field", "attempts", "action_id", "revision",
})
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_ERROR_CODES = frozenset({
    "CERT_INVALID_SIGNATURE", "CERT_INVALID_FIELD", "CERT_CONTACT_KEY_CHANGED",
    "SESSION_PREREQUISITES_MISSING", "INVALID_HEADER", "INVALID_COUNTER",
    "INVALID_PACKET_SHAPE", "COUNTER_BEHIND", "SKIP_LIMIT_EXCEEDED",
    "RECEIVING_CHAIN_MISSING", "AUTHENTICATION_FAILED",
    "PLAINTEXT_DECODE_FAILED", "INPUT_INVALID", "REVISION_CONFLICT",
    "SESSION_EXPIRED", "SESSION_NOT_FOUND", "RATE_LIMITED", "TRACE_FAILED",
    "INTERNAL_ERROR", "SCENARIO_FAILED", "STORAGE_UNAVAILABLE",
})


def _freeze_json(value: Any, *, depth: int = 0) -> Any:
    if depth > 8:
        raise ValueError("JSON value is nested too deeply")
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite numbers are not valid trace values")
        return value
    if isinstance(value, Mapping):
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or key not in _NESTED_KEYS:
                raise ValueError(f"Unapproved nested field: {key!r}")
            frozen[key] = _freeze_json(item, depth=depth + 1)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(item, depth=depth + 1) for item in value)
    raise TypeError(f"Unsupported public JSON value: {type(value).__name__}")


def _thaw_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    return value


def _identifier(value: str, field: str) -> None:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"Invalid {field}")


def _hex_digest(value: str, field: str, length: int = 64) -> None:
    if not isinstance(value, str) or len(value) != length or any(c not in "0123456789abcdef" for c in value):
        raise ValueError(f"Invalid {field}")


@dataclass(frozen=True)
class NormalizedError:
    category: str
    code: str

    def __post_init__(self) -> None:
        if self.category not in {"protocol", "input", "infrastructure", "conflict"}:
            raise ValueError("Invalid error category")
        if self.code not in _ERROR_CODES:
            raise ValueError("Invalid error code")

    def to_dict(self) -> dict[str, str]:
        return {"category": self.category, "code": self.code}


@dataclass(frozen=True)
class ProtocolEvent:
    schema_version: int
    seq: int
    sandbox_id: str
    action_id: str
    packet_id: str | None
    actor: str | None
    contact: str | None
    origin: str
    event_type: str
    stage: str
    source_function: str
    code_anchor: str
    state_scope: str
    status: str
    error: NormalizedError | None
    before_snapshot_id: str | None
    after_snapshot_id: str | None
    details: Mapping[str, Any]

    def __post_init__(self) -> None:
        if self.schema_version != 1 or self.seq < 1:
            raise ValueError("Invalid event version or sequence")
        for value, name in ((self.sandbox_id, "sandbox id"), (self.action_id, "action id")):
            _identifier(value, name)
        for value, name in ((self.packet_id, "packet id"), (self.actor, "actor"), (self.contact, "contact")):
            if value is not None:
                _identifier(value, name)
        if self.origin not in {"engine", "controller", "network"}:
            raise ValueError("Invalid event origin")
        allowed = EVENT_DETAIL_FIELDS.get(self.event_type)
        if allowed is None:
            raise ValueError("Unknown event type")
        if self.state_scope not in {"none", "candidate", "committed"}:
            raise ValueError("Invalid event state scope")
        if self.status not in {"ok", "rejected", "error"}:
            raise ValueError("Invalid event status")
        if not isinstance(self.source_function, str) or not self.source_function:
            raise ValueError("Missing source function")
        if not isinstance(self.code_anchor, str) or not self.code_anchor:
            raise ValueError("Missing source anchor")
        if not isinstance(self.details, Mapping):
            raise TypeError("Event details must be a mapping")
        keys = set(self.details)
        if keys != allowed:
            raise ValueError(f"Unexpected detail fields for {self.event_type}")
        if (self.status == "ok") != (self.error is None):
            raise ValueError("Event status and error disagree")
        for key, value in self.details.items():
            if key.endswith("_fp") and value is not None:
                if not isinstance(value, str) or not re.fullmatch(r"(?:pk|sk)_[0-9a-f]{32}", value):
                    raise ValueError("Invalid event fingerprint")
        frozen = {key: _freeze_json(value) for key, value in self.details.items()}
        object.__setattr__(self, "details", MappingProxyType(frozen))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "seq": self.seq,
            "sandbox_id": self.sandbox_id,
            "action_id": self.action_id,
            "packet_id": self.packet_id,
            "actor": self.actor,
            "contact": self.contact,
            "origin": self.origin,
            "type": self.event_type,
            "stage": self.stage,
            "source": {"function": self.source_function, "anchor": self.code_anchor},
            "state_scope": self.state_scope,
            "status": self.status,
            "error": self.error.to_dict() if self.error else None,
            "before_snapshot_id": self.before_snapshot_id,
            "after_snapshot_id": self.after_snapshot_id,
            "details": _thaw_json(self.details),
        }


@dataclass(frozen=True)
class SkippedKeyEntry:
    dh_public_fp: str
    n: str
    message_key_fp: str

    def __post_init__(self) -> None:
        _identifier(self.dh_public_fp, "public fingerprint")
        if not self.n.isdecimal():
            raise ValueError("Invalid skipped-key counter")
        _identifier(self.message_key_fp, "secret fingerprint")

    def to_dict(self) -> dict[str, str]:
        return {"dh_public_fp": self.dh_public_fp, "n": self.n, "message_key_fp": self.message_key_fp}


@dataclass(frozen=True)
class ConnectionSnapshot:
    root_fp: str
    local_public_fp: str
    local_key_role: str
    peer_public_fp: str | None
    send_chain_fp: str | None
    recv_chain_fp: str | None
    ns: str
    nr: str
    pn: str
    skipped: tuple[SkippedKeyEntry, ...]
    skipped_capacity: int

    def __post_init__(self) -> None:
        for value in (self.root_fp, self.local_public_fp):
            _identifier(value, "fingerprint")
        for value in (self.peer_public_fp, self.send_chain_fp, self.recv_chain_fp):
            if value is not None:
                _identifier(value, "fingerprint")
        if self.local_key_role not in {"identity", "ratchet"}:
            raise ValueError("Invalid local key role")
        if any(not value.isdecimal() for value in (self.ns, self.nr, self.pn)):
            raise ValueError("Invalid connection counter")
        if self.skipped_capacity < 0 or len(self.skipped) > self.skipped_capacity:
            raise ValueError("Invalid skipped-key capacity")
        object.__setattr__(self, "skipped", tuple(self.skipped))

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_fp": self.root_fp,
            "local_public_fp": self.local_public_fp,
            "local_key_role": self.local_key_role,
            "peer_public_fp": self.peer_public_fp,
            "send_chain_fp": self.send_chain_fp,
            "recv_chain_fp": self.recv_chain_fp,
            "ns": self.ns,
            "nr": self.nr,
            "pn": self.pn,
            "skipped": [entry.to_dict() for entry in self.skipped],
            "skipped_capacity": self.skipped_capacity,
        }


@dataclass(frozen=True)
class StateSnapshot:
    schema_version: int
    snapshot_id: str
    sandbox_id: str
    action_id: str
    actor: str
    contact: str | None
    scope: str
    identity_public_fp: str | None
    verified_contact_fp: str | None
    connection: ConnectionSnapshot | None

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ValueError("Unsupported snapshot version")
        for value, name in ((self.snapshot_id, "snapshot id"), (self.sandbox_id, "sandbox id"), (self.action_id, "action id"), (self.actor, "actor")):
            _identifier(value, name)
        if self.contact is not None:
            _identifier(self.contact, "contact")
        if self.scope not in {"candidate", "committed"}:
            raise ValueError("Invalid snapshot scope")
        for value in (self.identity_public_fp, self.verified_contact_fp):
            if value is not None:
                _identifier(value, "fingerprint")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "sandbox_id": self.sandbox_id,
            "action_id": self.action_id,
            "actor": self.actor,
            "contact": self.contact,
            "scope": self.scope,
            "identity_public_fp": self.identity_public_fp,
            "verified_contact_fp": self.verified_contact_fp,
            "connection": self.connection.to_dict() if self.connection else None,
        }


@dataclass(frozen=True)
class FieldChange:
    path: str
    before: JsonValue
    after: JsonValue

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "before": self.before, "after": self.after}


@dataclass(frozen=True)
class StateDiff:
    schema_version: int
    from_snapshot_id: str
    to_snapshot_id: str
    connection_change: str
    fields: tuple[FieldChange, ...]
    cache_added: tuple[SkippedKeyEntry, ...]
    cache_removed: tuple[SkippedKeyEntry, ...]
    cache_updated: tuple[FieldChange, ...]
    cache_order_changed: bool
    before_count: int
    after_count: int

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ValueError("Unsupported diff version")
        if self.connection_change not in {"none", "created", "removed"}:
            raise ValueError("Invalid connection diff")
        if self.before_count < 0 or self.after_count < 0:
            raise ValueError("Invalid cache count")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "from_snapshot_id": self.from_snapshot_id,
            "to_snapshot_id": self.to_snapshot_id,
            "connection_change": self.connection_change,
            "fields": [change.to_dict() for change in self.fields],
            "cache_added": [entry.to_dict() for entry in self.cache_added],
            "cache_removed": [entry.to_dict() for entry in self.cache_removed],
            "cache_updated": [change.to_dict() for change in self.cache_updated],
            "cache_order_changed": self.cache_order_changed,
            "before_count": self.before_count,
            "after_count": self.after_count,
        }


@dataclass(frozen=True)
class PacketMetadata:
    packet_id: str
    sandbox_id: str
    created_action_id: str
    sender: str
    recipient: str
    variant: str = "original"
    original_packet_id: str | None = None

    def __post_init__(self) -> None:
        for value, name in ((self.packet_id, "packet id"), (self.sandbox_id, "sandbox id"), (self.created_action_id, "action id"), (self.sender, "sender"), (self.recipient, "recipient")):
            _identifier(value, name)
        if self.variant not in {"original", "tampered"}:
            raise ValueError("Invalid packet variant")
        if self.original_packet_id is not None:
            _identifier(self.original_packet_id, "original packet id")

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet_id": self.packet_id,
            "sandbox_id": self.sandbox_id,
            "created_action_id": self.created_action_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "variant": self.variant,
            "original_packet_id": self.original_packet_id,
        }


@dataclass(frozen=True)
class BytesView:
    encoding: str
    value: str
    byte_length: int

    def __post_init__(self) -> None:
        if self.encoding != "base64" or self.byte_length < 0:
            raise ValueError("Invalid byte view")
        try:
            decoded = base64.b64decode(self.value, validate=True)
        except Exception as error:
            raise ValueError("Invalid Base64 byte view") from error
        if len(decoded) != self.byte_length:
            raise ValueError("Byte-view length mismatch")

    @classmethod
    def from_bytes(cls, value: bytes) -> "BytesView":
        return cls("base64", base64.b64encode(value).decode("ascii"), len(value))

    def to_dict(self) -> dict[str, Any]:
        return {"encoding": self.encoding, "value": self.value, "byte_length": self.byte_length}


@dataclass(frozen=True)
class PublicKeyView:
    data: BytesView
    fingerprint: str

    def __post_init__(self) -> None:
        _identifier(self.fingerprint, "public fingerprint")

    def to_dict(self) -> dict[str, Any]:
        return {"type": "public_key", "value": self.data.to_dict(), "fingerprint": self.fingerprint}


@dataclass(frozen=True)
class CipherPairView:
    ciphertext: BytesView
    tag: BytesView

    def to_dict(self) -> dict[str, Any]:
        return {"type": "ciphertext_tag", "ciphertext": self.ciphertext.to_dict(), "tag": self.tag.to_dict()}


HeaderValue: TypeAlias = str | int | BytesView | PublicKeyView | CipherPairView


@dataclass(frozen=True)
class HeaderField:
    name: str
    value: HeaderValue

    def to_dict(self) -> dict[str, Any]:
        if isinstance(self.value, (BytesView, PublicKeyView, CipherPairView)):
            value = self.value.to_dict()
        else:
            value = self.value
        return {"name": self.name, "value": value}


@dataclass(frozen=True)
class PacketView:
    schema_version: int
    metadata: PacketMetadata
    header_fields: tuple[HeaderField, ...]
    missing_fields: tuple[str, ...]
    body: CipherPairView
    aad_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ValueError("Unsupported packet view version")
        _hex_digest(self.aad_sha256, "AAD digest")
        if len(self.header_fields) > 16:
            raise ValueError("Too many packet header fields")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "metadata": self.metadata.to_dict(),
            "header_fields": [field.to_dict() for field in self.header_fields],
            "missing_fields": list(self.missing_fields),
            "body": self.body.to_dict(),
            "aad_sha256": self.aad_sha256,
        }


@dataclass(frozen=True)
class TraceCollection:
    schema_version: int
    sandbox_id: str
    action_id: str
    status: str
    first_seq: int | None
    last_seq: int | None
    events: tuple[ProtocolEvent, ...]
    snapshots: tuple[StateSnapshot, ...]
    diffs: tuple[StateDiff, ...]

    def __post_init__(self) -> None:
        if self.schema_version != 2 or self.status not in {"complete", "incomplete"}:
            raise ValueError("Invalid trace collection")
        _identifier(self.sandbox_id, "sandbox id")
        _identifier(self.action_id, "action id")
        seqs = [event.seq for event in self.events]
        if seqs != list(range(1, len(seqs) + 1)):
            raise ValueError("Trace sequence is not contiguous")
        snapshot_ids = {snapshot.snapshot_id for snapshot in self.snapshots}
        if len(snapshot_ids) != len(self.snapshots):
            raise ValueError("Duplicate snapshot identifier")
        snapshots = {snapshot.snapshot_id: snapshot for snapshot in self.snapshots}
        for snapshot in self.snapshots:
            if (snapshot.sandbox_id, snapshot.action_id) != (self.sandbox_id, self.action_id):
                raise ValueError("Snapshot belongs to a different trace")
        diff_pairs = set()
        for diff in self.diffs:
            pair = (diff.from_snapshot_id, diff.to_snapshot_id)
            if pair in diff_pairs or any(ref not in snapshot_ids for ref in pair):
                raise ValueError("Invalid or duplicate snapshot diff")
            if diff != diff_snapshots(snapshots[pair[0]], snapshots[pair[1]]):
                raise ValueError("Snapshot diff does not match its references")
            diff_pairs.add(pair)
        for event in self.events:
            if (event.sandbox_id, event.action_id) != (self.sandbox_id, self.action_id):
                raise ValueError("Event belongs to a different trace")
            if event.before_snapshot_id is not None and event.before_snapshot_id not in snapshot_ids:
                raise ValueError("Unknown before-snapshot reference")
            if event.after_snapshot_id is not None and event.after_snapshot_id not in snapshot_ids:
                raise ValueError("Unknown after-snapshot reference")
            for ref in (event.before_snapshot_id, event.after_snapshot_id):
                if ref and (snapshots[ref].actor, snapshots[ref].contact) != (event.actor, event.contact):
                    raise ValueError("Event references an unrelated connection")
            if event.before_snapshot_id and event.after_snapshot_id and (
                event.before_snapshot_id, event.after_snapshot_id
            ) not in diff_pairs:
                raise ValueError("Event has no corresponding snapshot diff")
        if seqs:
            if self.first_seq != seqs[0] or self.last_seq != seqs[-1]:
                raise ValueError("Trace bounds do not match its events")
        elif self.first_seq is not None or self.last_seq is not None:
            raise ValueError("Empty trace has sequence bounds")
        if len(self.events) > 4096 or len(self.snapshots) > 4096:
            raise ValueError("Trace exceeds the response bound")

    def to_dict(self) -> dict[str, Any]:
        # Cache entries repeat across many intermediate snapshots (especially
        # when a full old chain is skipped). Preserve order and every value
        # with a shared table instead of serializing the same keys repeatedly.
        entries: list[dict[str, str]] = []
        entry_ids: dict[SkippedKeyEntry, int] = {}
        snapshots = []
        for snapshot in self.snapshots:
            row = snapshot.to_dict()
            if snapshot.connection is not None:
                refs = []
                for entry in snapshot.connection.skipped:
                    if entry not in entry_ids:
                        entry_ids[entry] = len(entries)
                        entries.append(entry.to_dict())
                    refs.append(entry_ids[entry])
                del row["connection"]["skipped"]
                row["connection"]["skipped_refs"] = refs
            snapshots.append(row)
        return {
            "schema_version": self.schema_version,
            "sandbox_id": self.sandbox_id,
            "action_id": self.action_id,
            "status": self.status,
            "first_seq": self.first_seq,
            "last_seq": self.last_seq,
            "events": [event.to_dict() for event in self.events],
            "snapshots": snapshots,
            "skipped_entries": entries,
            "diffs": [diff.to_dict() for diff in self.diffs],
        }


@dataclass(frozen=True)
class ActionResult:
    schema_version: int
    sandbox_id: str
    action_id: str
    action_type: str
    status: str
    error: NormalizedError | None
    state_effect: str
    revision_before: int
    revision_after: int
    packet_views: tuple[PacketView, ...]
    result: Mapping[str, Any] | None
    committed_before: tuple[str, ...]
    committed_after: tuple[str, ...]
    trace: TraceCollection

    def __post_init__(self) -> None:
        if self.schema_version != 1 or self.status not in {"ok", "rejected", "error"}:
            raise ValueError("Invalid action result")
        if self.state_effect not in {"committed_change", "unchanged"}:
            raise ValueError("Invalid action state effect")
        if self.revision_before < 0 or self.revision_after != self.revision_before + 1:
            raise ValueError("Invalid action revision")
        if (self.status == "ok") != (self.error is None):
            raise ValueError("Action status and error disagree")
        _identifier(self.sandbox_id, "sandbox id")
        _identifier(self.action_id, "action id")
        if self.trace.sandbox_id != self.sandbox_id or self.trace.action_id != self.action_id:
            raise ValueError("Action and trace identifiers differ")
        if self.trace.status != "complete":
            raise ValueError("An action result must contain a complete trace")
        committed = {snapshot.snapshot_id for snapshot in self.trace.snapshots if snapshot.scope == "committed"}
        if any(ref not in committed for ref in self.committed_before + self.committed_after):
            raise ValueError("Action references a noncommitted snapshot")
        if self.result is not None:
            if not isinstance(self.result, Mapping):
                raise TypeError("Action data must be a mapping")
            object.__setattr__(self, "result", _freeze_json(self.result))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "sandbox_id": self.sandbox_id,
            "action_id": self.action_id,
            "action_type": self.action_type,
            "status": self.status,
            "error": self.error.to_dict() if self.error else None,
            "state_effect": self.state_effect,
            "revision_before": self.revision_before,
            "revision_after": self.revision_after,
            "packet_views": [packet.to_dict() for packet in self.packet_views],
            "result": _thaw_json(self.result) if self.result is not None else None,
            "committed_before": list(self.committed_before),
            "committed_after": list(self.committed_after),
            "trace": self.trace.to_dict(),
        }


def diff_snapshots(before: StateSnapshot, after: StateSnapshot) -> StateDiff:
    if before.sandbox_id != after.sandbox_id or before.actor != after.actor or before.contact != after.contact:
        raise ValueError("Snapshots belong to different connection scopes")
    fields: list[FieldChange] = []
    connection_change = "none"
    if before.connection is None and after.connection is not None:
        connection_change = "created"
    elif before.connection is not None and after.connection is None:
        connection_change = "removed"
    elif before.connection is not None and after.connection is not None:
        left = before.connection.to_dict()
        right = after.connection.to_dict()
        for name in ("root_fp", "local_public_fp", "local_key_role", "peer_public_fp", "send_chain_fp", "recv_chain_fp", "ns", "nr", "pn", "skipped_capacity"):
            if left[name] != right[name]:
                fields.append(FieldChange(f"connection.{name}", left[name], right[name]))
    left_cache = before.connection.skipped if before.connection else ()
    right_cache = after.connection.skipped if after.connection else ()
    left_by_id = {(entry.dh_public_fp, entry.n): entry for entry in left_cache}
    right_by_id = {(entry.dh_public_fp, entry.n): entry for entry in right_cache}
    added = tuple(entry for entry in right_cache if (entry.dh_public_fp, entry.n) not in left_by_id)
    removed = tuple(entry for entry in left_cache if (entry.dh_public_fp, entry.n) not in right_by_id)
    updated = tuple(
        FieldChange(f"connection.skipped[{entry.dh_public_fp},{entry.n}].message_key_fp", left_by_id[(entry.dh_public_fp, entry.n)].message_key_fp, entry.message_key_fp)
        for entry in right_cache
        if (entry.dh_public_fp, entry.n) in left_by_id
        and left_by_id[(entry.dh_public_fp, entry.n)].message_key_fp != entry.message_key_fp
    )
    return StateDiff(
        1, before.snapshot_id, after.snapshot_id, connection_change,
        tuple(fields), added, removed, updated,
        [(entry.dh_public_fp, entry.n) for entry in left_cache] != [(entry.dh_public_fp, entry.n) for entry in right_cache],
        len(left_cache), len(right_cache),
    )
