"""Sanitize real engine observations into versioned, public trace models."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Mapping

from messenger import EngineObservation

from .schemas import (
    BytesView,
    CipherPairView,
    ConnectionSnapshot,
    PacketMetadata,
    PacketView,
    NormalizedError,
    ProtocolEvent,
    PublicKeyView,
    SkippedKeyEntry,
    StateSnapshot,
    TraceCollection,
    diff_snapshots,
)

RECORD_SOURCES = {
    "SANDBOX_CREATED": ("engine", "EngineAdapter.create_sandbox"),
    "AUTHORITY_KEY_GENERATED": ("engine", "EngineAdapter.create_sandbox"),
    "CERTIFICATE_SIGNED": ("engine", "EngineAdapter.create_sandbox"),
    "SANDBOX_RESET": ("controller", "DemoController._fresh_sandbox"),
    "SCENARIO_STARTED": ("controller", "DemoController.run_scenario"),
    "SCENARIO_COMPLETED": ("controller", "DemoController.run_scenario"),
    "PACKET_ENQUEUED": ("engine", "EngineAdapter.send"),
    "PACKET_HELD": ("engine", "EngineAdapter.hold"),
    "PACKET_DROPPED": ("engine", "EngineAdapter.drop"),
    "PACKET_REORDERED": ("engine", "EngineAdapter.reorder"),
    "PACKET_DELIVERED": ("engine", "EngineAdapter.deliver"),
    "PACKET_TAMPERED": ("engine", "EngineAdapter.tamper"),
    "PACKET_REPLAYED": ("engine", "EngineAdapter.replay"),
    "GOVERNMENT_DH_AGREEMENT": ("engine", "EngineAdapter.government_access"),
    "GOVERNMENT_WRAP_KEY_DERIVED": ("engine", "EngineAdapter.government_access"),
    "GOVERNMENT_KEY_RECOVERED": ("engine", "EngineAdapter.government_access"),
    "GOVERNMENT_DECRYPT_ATTEMPTED": ("engine", "EngineAdapter.government_access"),
    "GOVERNMENT_DECRYPTED": ("engine", "EngineAdapter.government_access"),
    "GOVERNMENT_ACCESS_REJECTED": ("engine", "EngineAdapter._government_rejection"),
}


def public_fingerprint(value: bytes) -> str:
    return "pk_" + hashlib.sha256(value).digest()[:16].hex()


class TraceCollector:
    """Collect one action's observations using a sandbox-local secret HMAC key."""

    def __init__(
        self,
        sandbox_id: str,
        action_id: str,
        action_type: str,
        fingerprint_key: bytes,
        identity_public_keys: Mapping[str, bytes],
        verified_contact_public_keys: Mapping[str, Mapping[str, bytes]] | None = None,
        *,
        maximum_events: int = 2048,
    ) -> None:
        if len(fingerprint_key) != 32:
            raise ValueError("Fingerprint key must be 256 bits")
        self.sandbox_id = sandbox_id
        self.action_id = action_id
        self.action_type = action_type
        self.fingerprint_key = fingerprint_key
        self.identity_public_keys = dict(identity_public_keys)
        self.verified_contact_public_keys = {
            actor: dict(contacts)
            for actor, contacts in (verified_contact_public_keys or {}).items()
        }
        self.maximum_events = maximum_events
        self.events: list[ProtocolEvent] = []
        self.snapshots: list[StateSnapshot] = []
        self.diffs = []
        self._snapshot_seq = 0
        self._snapshot_cache: dict[tuple[Any, ...], str] = {}
        self._snapshots_by_id: dict[str, StateSnapshot] = {}
        self._diff_pairs: set[tuple[str, str]] = set()
        self._candidate_by_connection: dict[tuple[str | None, str, str | None], str] = {}
        self.packet_id_context: str | None = None

    def set_packet_context(self, packet_id: str | None) -> None:
        self.packet_id_context = packet_id

    def secret_fingerprint(self, value: bytes) -> str:
        return "sk_" + hmac.new(self.fingerprint_key, value, hashlib.sha256).digest()[:16].hex()

    def __call__(self, observation: EngineObservation) -> None:
        details = observation.details
        error = None
        status = details.get("status", "ok")
        before_id = None
        after_id = None
        context = (self.packet_id_context, observation.actor, observation.contact)
        if observation.before_state_present:
            before_id = self._snapshot(
                observation.actor,
                observation.contact,
                observation.before_state,
                observation.before_scope,
            )
        if observation.after_state_present:
            after_scope = observation.state_scope
            if observation.event_type == "STATE_COMMITTED":
                after_scope = "committed"
            elif observation.event_type == "CANDIDATE_DISCARDED":
                after_scope = "committed"
            after_id = self._snapshot(
                observation.actor,
                observation.contact,
                observation.after_state,
                after_scope,
            )
            if before_id is None and after_scope == "candidate":
                before_id = self._candidate_by_connection.get(context)
            if after_scope == "candidate":
                self._candidate_by_connection[context] = after_id
            else:
                self._candidate_by_connection.pop(context, None)
        safe_details, error_code = self._engine_details(observation, before_id, after_id)
        if error_code is not None:
            error = NormalizedError("protocol", error_code)
            status = "rejected"
        if len(self.events) >= self.maximum_events:
            raise ValueError("Trace event limit exceeded")
        self.events.append(ProtocolEvent(
            schema_version=1,
            seq=len(self.events) + 1,
            sandbox_id=self.sandbox_id,
            action_id=self.action_id,
            packet_id=self.packet_id_context,
            actor=observation.actor,
            contact=observation.contact,
            origin="engine",
            event_type=observation.event_type,
            stage=observation.stage,
            source_function=observation.source_function,
            code_anchor=observation.code_anchor,
            state_scope=observation.state_scope,
            status=status,
            error=error,
            before_snapshot_id=before_id,
            after_snapshot_id=after_id,
            details=safe_details,
        ))
        if before_id and after_id and (before_id, after_id) not in self._diff_pairs:
            left = self._find_snapshot(before_id)
            right = self._find_snapshot(after_id)
            self.diffs.append(diff_snapshots(left, right))
            self._diff_pairs.add((before_id, after_id))

    def record(
        self,
        event_type: str,
        *,
        origin: str,
        stage: str,
        status: str = "ok",
        actor: str | None = None,
        contact: str | None = None,
        packet_id: str | None = None,
        details: Mapping[str, Any] | None = None,
        code: str | None = None,
        source_function: str | None = None,
        code_anchor: str | None = None,
    ) -> None:
        if len(self.events) >= self.maximum_events:
            raise ValueError("Trace event limit exceeded")
        err = NormalizedError("protocol", code) if code else None
        if source_function is None or code_anchor is None:
            module, function = RECORD_SOURCES[event_type]
            if event_type == "PACKET_ENQUEUED" and stage == "retry":
                function = "EngineAdapter.retry_original"
            source_function = source_function or function
            code_anchor = code_anchor or f"demo-monitor/backend/{module}.py#{function}"
        self.events.append(ProtocolEvent(
            schema_version=1,
            seq=len(self.events) + 1,
            sandbox_id=self.sandbox_id,
            action_id=self.action_id,
            packet_id=packet_id or self.packet_id_context,
            actor=actor,
            contact=contact,
            origin=origin,
            event_type=event_type,
            stage=stage,
            source_function=source_function,
            code_anchor=code_anchor,
            state_scope="none",
            status=status,
            error=err,
            before_snapshot_id=None,
            after_snapshot_id=None,
            details=dict(details or {}),
        ))

    def finish(self, *, status: str = "complete") -> TraceCollection:
        events = tuple(self.events)
        return TraceCollection(
            schema_version=2,
            sandbox_id=self.sandbox_id,
            action_id=self.action_id,
            status=status,
            first_seq=events[0].seq if events else None,
            last_seq=events[-1].seq if events else None,
            events=events,
            snapshots=tuple(self.snapshots),
            diffs=tuple(self.diffs),
        )

    def _snapshot(
        self,
        actor: str | None,
        contact: str | None,
        state: dict[str, Any] | None,
        scope: str,
    ) -> str:
        if actor is None:
            raise ValueError("Engine state snapshot is missing an actor")
        connection = None
        if state is not None:
            local_public = state["local"]["public"]
            skipped = tuple(
                SkippedKeyEntry(public_fingerprint(dh), str(number), self.secret_fingerprint(message_key))
                for (dh, number), message_key in state["skipped"].items()
            )
            connection = ConnectionSnapshot(
                root_fp=self.secret_fingerprint(state["root"]),
                local_public_fp=public_fingerprint(local_public),
                local_key_role="identity" if self.identity_public_keys.get(actor) == local_public else "ratchet",
                peer_public_fp=public_fingerprint(state["peer"]) if state["peer"] is not None else None,
                send_chain_fp=self.secret_fingerprint(state["send_chain"]) if state["send_chain"] is not None else None,
                recv_chain_fp=self.secret_fingerprint(state["recv_chain"]) if state["recv_chain"] is not None else None,
                ns=str(state["ns"]),
                nr=str(state["nr"]),
                pn=str(state["pn"]),
                skipped=skipped,
                skipped_capacity=32,
            )
        normalized_scope = scope if scope in {"candidate", "committed"} else "committed"
        cache_key = (actor, contact, normalized_scope, connection)
        cached_id = self._snapshot_cache.get(cache_key)
        if cached_id is not None:
            return cached_id
        if len(self.snapshots) >= self.maximum_events:
            raise ValueError("Trace snapshot limit exceeded")
        self._snapshot_seq += 1
        snapshot_id = f"snap_{self.action_id}_{self._snapshot_seq}"
        identity_fp = public_fingerprint(self.identity_public_keys[actor]) if actor in self.identity_public_keys else None
        contact_fp = None
        if contact is not None:
            contact_key = self.verified_contact_public_keys.get(actor, {}).get(contact)
            if contact_key is not None:
                contact_fp = public_fingerprint(contact_key)
        snapshot = StateSnapshot(
            schema_version=1,
            snapshot_id=snapshot_id,
            sandbox_id=self.sandbox_id,
            action_id=self.action_id,
            actor=actor,
            contact=contact,
            scope=normalized_scope,
            identity_public_fp=identity_fp,
            verified_contact_fp=contact_fp,
            connection=connection,
        )
        self.snapshots.append(snapshot)
        self._snapshots_by_id[snapshot_id] = snapshot
        self._snapshot_cache[cache_key] = snapshot_id
        return snapshot_id

    def _find_snapshot(self, snapshot_id: str) -> StateSnapshot:
        return self._snapshots_by_id[snapshot_id]

    def _engine_details(
        self,
        observation: EngineObservation,
        before_id: str | None,
        after_id: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        d = observation.details
        t = observation.event_type
        error_code = self._error_code(d.get("error_type"), d.get("error_message"))
        if t in {"IDENTITY_KEY_GENERATED", "DH_KEY_GENERATED"}:
            values = {"public_key_fp": public_fingerprint(d["public_key"])}
            if t == "DH_KEY_GENERATED":
                values["role"] = d["role"]
            return values, None
        if t == "CERTIFICATE_GENERATED":
            return {"public_key_fp": public_fingerprint(d["public_key"]), "newly_generated": bool(d["newly_generated"])}, None
        if t == "CERTIFICATE_VERIFICATION":
            cert = d["certificate"]
            return {
                "verified": bool(d["verified"]),
                "ca_public_key_fp": public_fingerprint(d["ca_public_key"]),
                "certificate_key_fp": public_fingerprint(cert["public"]) if isinstance(cert, dict) and isinstance(cert.get("public"), bytes) else None,
            }, None if d["verified"] else "CERT_INVALID_SIGNATURE"
        if t == "CERTIFICATE_REJECTED":
            return {"error_code": error_code or "CERT_INVALID_FIELD"}, error_code or "CERT_INVALID_FIELD"
        if t == "CONTACT_SAVED":
            self.verified_contact_public_keys.setdefault(observation.actor, {})[observation.contact] = d["public_key"]
            return {"public_key_fp": public_fingerprint(d["public_key"])}, None
        if t == "INITIAL_ROOT_DERIVED":
            return {"local_public_key_fp": public_fingerprint(d["local_public_key"]), "peer_public_key_fp": public_fingerprint(d["peer_public_key"]), "root_key_fp": self.secret_fingerprint(d["root_key"])}, None
        if t == "CANDIDATE_CREATED":
            return {"before_snapshot_id": before_id, "after_snapshot_id": after_id}, None
        if t == "DH_AGREEMENT_COMPLETED":
            return {"step": d["step"], "local_public_key_fp": public_fingerprint(d["local_public_key"]), "peer_public_key_fp": public_fingerprint(d["peer_public_key"]), "shared_secret_fp": self.secret_fingerprint(d["shared_secret"])}, None
        if t == "ROOT_KEY_UPDATED":
            return {"step": d["step"], "direction": d["direction"], "previous_root_fp": self.secret_fingerprint(d["previous_root"]), "new_root_fp": self.secret_fingerprint(d["new_root"]), "chain_key_fp": self.secret_fingerprint(d["chain_key"])}, None
        if t == "SESSION_INITIALIZED":
            return {"mode": d["mode"]}, None
        if t == "RATCHET_COUNTERS_RESET":
            return {"peer_public_key_fp": public_fingerprint(d["peer_public_key"]), "pn": str(d["pn"]), "ns": str(d["ns"]), "nr": str(d["nr"])}, None
        if t == "DH_RATCHET_EXECUTED":
            return {"peer_public_key_fp": public_fingerprint(d["peer_public_key"])}, None
        if t == "MESSAGE_KEY_DERIVED":
            return {"message_key_fp": self.secret_fingerprint(d["message_key"]), "previous_chain_fp": self.secret_fingerprint(d["previous_chain"]), "message_number": str(d["message_number"]), "sender_dh_fp": public_fingerprint(d["sender_dh"])}, None
        if t == "CHAIN_ADVANCED":
            return {"direction": d["direction"], "purpose": d["purpose"], "message_key_fp": self.secret_fingerprint(d["message_key"]), "previous_chain_fp": self.secret_fingerprint(d["previous_chain"]), "next_chain_fp": self.secret_fingerprint(d["next_chain"]), "message_number": str(d["message_number"]), "sender_dh_fp": public_fingerprint(d["sender_dh"]), "applied": bool(d["applied"])}, None
        if t in {"HEADER_CORE_BUILT", "HEADER_BUILT"}:
            return {"header_fields": self._header_fields(d["header"]), **({"field_order": list(d["field_order"])} if t == "HEADER_BUILT" else {})}, None
        if t == "GOVERNMENT_DH_AGREEMENT":
            return {"local_public_key_fp": public_fingerprint(d["local_public_key"]), "peer_public_key_fp": public_fingerprint(d["peer_public_key"]), "shared_secret_fp": self.secret_fingerprint(d["shared_secret"])}, None
        if t == "GOVERNMENT_WRAP_KEY_DERIVED":
            return {"wrap_key_fp": self.secret_fingerprint(d["wrap_key"])}, None
        if t == "GOVERNMENT_ENVELOPE_CREATED":
            return {"message_key_fp": self.secret_fingerprint(d["message_key"]), "wrap_key_fp": self.secret_fingerprint(d["wrap_key"]), "iv": BytesView.from_bytes(d["iv"]).to_dict(), "envelope": self._cipher_pair(d["envelope"])}, None
        if t == "MESSAGE_ENCRYPTED":
            aad = d["aad"].encode("utf-8")
            return {"message_key_fp": self.secret_fingerprint(d["message_key"]), "iv": BytesView.from_bytes(d["iv"]).to_dict(), "aad_sha256": hashlib.sha256(aad).hexdigest(), "ciphertext": self._cipher_pair(d["ciphertext"]), "plaintext_length": int(d["plaintext_length"])}, None
        if t in {"SEND_STATE_CANDIDATE", "RECEIVE_STATE_CANDIDATE"}:
            return {"before_snapshot_id": before_id, "after_snapshot_id": after_id}, None
        if t == "STATE_COMMITTED":
            return {"operation": d["operation"], "before_snapshot_id": before_id, "after_snapshot_id": after_id}, None
        if t in {"SKIP_RANGE_REJECTED", "SKIP_RANGE_CHECKED"}:
            keys = ("target", "current", "gap", "reason") if t == "SKIP_RANGE_REJECTED" else ("target", "current", "gap", "capacity")
            reason_codes = {
                "counter_behind": "COUNTER_BEHIND",
                "skip_limit_exceeded": "SKIP_LIMIT_EXCEEDED",
                "receiving_chain_missing": "RECEIVING_CHAIN_MISSING",
            }
            return {key: (str(d[key]) if key in {"target", "current", "gap"} else d[key]) for key in keys}, (reason_codes[d["reason"]] if t == "SKIP_RANGE_REJECTED" else None)
        if t in {"SKIPPED_KEY_EVICTED", "SKIPPED_KEY_STORED", "SKIPPED_KEY_CONSUMED"}:
            value = {"entry_dh_fp": public_fingerprint(d["entry_dh"]), "entry_n": str(d["entry_n"]), "message_key_fp": self.secret_fingerprint(d["message_key"]), "cache_count": len(d.get("skipped", {}))}
            return value, None
        if t == "HEADER_VALIDATION_REJECTED":
            code = "INVALID_COUNTER" if error_code == "INVALID_COUNTER" else "INVALID_HEADER"
            return {"error_code": code}, code
        if t == "HEADER_VALIDATION_PASSED":
            return {"field_order": list(d["field_order"]), "n": str(d["n"]), "pn": str(d["pn"])}, None
        if t == "RECEIVE_REJECTED":
            code = error_code or "INVALID_PACKET_SHAPE"
            return {"error_code": code, "candidate_created": bool(d.get("candidate_created", False))}, code
        if t == "SKIPPED_KEY_LOOKUP":
            return {"dh_public_key_fp": public_fingerprint(d["dh_public_key"]), "message_number": str(d["message_number"]), "cache_hit": bool(d["cache_hit"]), "cache_count": len(observation.after_state["skipped"]) if observation.after_state else 0}, None
        if t == "PEER_DH_CHECKED":
            return {"previous_peer_fp": public_fingerprint(d["previous_peer"]) if d["previous_peer"] else None, "incoming_peer_fp": public_fingerprint(d["incoming_peer"]), "changed": bool(d["changed"])}, None
        if t == "DECRYPT_ATTEMPTED":
            return {"message_key_fp": self.secret_fingerprint(d["message_key"]), "iv": BytesView.from_bytes(d["iv"]).to_dict(), "aad_sha256": hashlib.sha256(d["aad"].encode("utf-8")).hexdigest(), "ciphertext": self._cipher_pair(d["ciphertext"]), "key_source": d["key_source"]}, None
        if t == "MESSAGE_AUTHENTICATED":
            return {"plaintext_length": int(d["plaintext_length"]), "key_source": d["key_source"]}, None
        if t == "AUTHENTICATION_FAILED":
            return {"error_code": "AUTHENTICATION_FAILED"}, "AUTHENTICATION_FAILED"
        if t == "CANDIDATE_DISCARDED":
            return {"error_code": error_code or "INVALID_PACKET_SHAPE", "before_snapshot_id": before_id, "after_snapshot_id": after_id}, error_code or "INVALID_PACKET_SHAPE"
        raise ValueError(f"No public mapper for engine event {t}")

    @staticmethod
    def _error_code(error_type: Any, error_message: Any) -> str | None:
        message = error_message if isinstance(error_message, str) else ""
        if "MAC check failed" in message:
            return "AUTHENTICATION_FAILED"
        if error_type == "UnicodeDecodeError":
            return "PLAINTEXT_DECODE_FAILED"
        if "too far ahead" in message:
            return "SKIP_LIMIT_EXCEEDED"
        if "Out-of-order" in message or "replayed" in message:
            return "COUNTER_BEHIND"
        if "Missing receiving chain" in message:
            return "RECEIVING_CHAIN_MISSING"
        if "Tampering detected" in message:
            return "CERT_INVALID_SIGNATURE"
        if "Contact key changed" in message:
            return "CERT_CONTACT_KEY_CHANGED"
        if "certificate" in message.lower():
            return "CERT_INVALID_FIELD"
        if "counter" in message.lower():
            return "INVALID_COUNTER"
        if ("header" in message.lower() or "public key" in message.lower()
                or "message IV" in message or message.startswith("Invalid government")):
            return "INVALID_HEADER"
        if error_type:
            return "INVALID_PACKET_SHAPE"
        return None

    def _header_fields(self, header: dict[str, Any]) -> list[dict[str, Any]]:
        result = []
        for name, value in header.items():
            if isinstance(value, bytes):
                if name in {"dh", "v_gov"}:
                    view = PublicKeyView(BytesView.from_bytes(value), public_fingerprint(value)).to_dict()
                else:
                    view = BytesView.from_bytes(value).to_dict()
                    view = {"type": "bytes", **view}
                result.append({"name": name, "value": view})
            elif isinstance(value, int) and not isinstance(value, bool):
                result.append({"name": name, "value": value if abs(value) < 2**53 else str(value)})
            elif isinstance(value, tuple) and len(value) == 2 and all(isinstance(part, bytes) for part in value):
                result.append({"name": name, "value": CipherPairView(BytesView.from_bytes(value[0]), BytesView.from_bytes(value[1])).to_dict()})
            else:
                # Only controlled tamper operations may create a non-canonical
                # value; retaining its primitive type keeps the inspector honest.
                result.append({"name": name, "value": str(type(value).__name__)})
        return result

    @staticmethod
    def _cipher_pair(value: tuple[bytes, bytes]) -> dict[str, Any]:
        if not isinstance(value, tuple) or len(value) != 2 or not all(isinstance(part, bytes) for part in value):
            raise ValueError("Engine returned an invalid AES-GCM result")
        return CipherPairView(BytesView.from_bytes(value[0]), BytesView.from_bytes(value[1])).to_dict()


def make_packet_view(metadata: PacketMetadata, packet: tuple[dict, tuple[bytes, bytes]]) -> PacketView:
    header, body = packet
    aad_hash = hashlib.sha256(str(header).encode("utf-8")).hexdigest()
    from .schemas import HeaderField

    # Rebuild through explicit view classes so nested data remains validated.
    validated = []
    for name, value in header.items():
        if isinstance(value, bytes):
            if name in {"dh", "v_gov"}:
                validated.append(HeaderField(name, PublicKeyView(BytesView.from_bytes(value), public_fingerprint(value))))
            else:
                validated.append(HeaderField(name, BytesView.from_bytes(value)))
        elif isinstance(value, int) and not isinstance(value, bool):
            validated.append(HeaderField(name, value if abs(value) < 2**53 else str(value)))
        elif isinstance(value, tuple) and len(value) == 2 and all(isinstance(part, bytes) for part in value):
            validated.append(HeaderField(name, CipherPairView(BytesView.from_bytes(value[0]), BytesView.from_bytes(value[1]))))
    required = {"dh", "n", "pn", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
    return PacketView(
        schema_version=1,
        metadata=metadata,
        header_fields=tuple(validated),
        missing_fields=tuple(sorted(required - set(header))),
        body=CipherPairView(BytesView.from_bytes(body[0]), BytesView.from_bytes(body[1])),
        aad_sha256=aad_hash,
    )
