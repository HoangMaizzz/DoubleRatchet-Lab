"""Session ownership, transactional actions, and real guided scenarios."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
import time
import uuid
import re
from typing import Any, Callable

from .engine import (
    EngineAdapter,
    MonitorFailure,
    ProtocolRejected,
    Sandbox,
)
from .schemas import ActionResult, NormalizedError
from .storage import (
    SESSION_TTL_SECONDS,
    MAX_ACTIONS,
    SessionRecord,
    SessionStore,
)
from .trace import TraceCollector, make_packet_view, public_fingerprint


class SessionExpired(Exception):
    pass


class SessionOwnershipError(Exception):
    pass


class RevisionConflict(Exception):
    pass


class ActionIdConflict(Exception):
    pass


class RateLimited(Exception):
    pass


class StorageFailure(Exception):
    pass


class DemoController:
    ACTION_RESPONSE_LIMIT = 1024 * 1024
    STATE_RESPONSE_LIMIT = 2 * 1024 * 1024
    MESSAGE_VIEW_LIMIT = 64

    def __init__(self, store: SessionStore) -> None:
        self.store = store

    def create_session(self) -> tuple[str, dict[str, Any]]:
        try:
            admitted = self.store.reserve_creation()
        except Exception as error:
            raise StorageFailure from error
        if not admitted:
            raise RateLimited
        for _ in range(4):
            session_id = "ses_" + uuid.uuid4().hex
            sandbox_id = "sbx_" + uuid.uuid4().hex
            owner_token = secrets.token_urlsafe(32)
            owner_hash = hashlib.sha256(owner_token.encode("ascii")).hexdigest()
            action_id = "act_" + uuid.uuid4().hex
            try:
                sandbox, collector = EngineAdapter.create_sandbox(sandbox_id, action_id)
                trace = collector.finish()
                EngineAdapter.unbind(sandbox)
            except Exception as error:
                raise MonitorFailure("Sandbox setup failed") from error
            result = ActionResult(
                schema_version=1,
                sandbox_id=sandbox_id,
                action_id=action_id,
                action_type="sandbox_create",
                status="ok",
                error=None,
                state_effect="committed_change",
                revision_before=0,
                revision_after=1,
                packet_views=(),
                result={"participants": list(sandbox.participants)},
                committed_before=(),
                committed_after=(),
                trace=trace,
            ).to_dict()
            now = time.time()
            record = SessionRecord(
                session_id=session_id,
                owner_hash=owner_hash,
                created_at=now,
                expires_at=now + SESSION_TTL_SECONDS,
                revision=1,
                sandbox=sandbox,
                recent_actions=[{"action_id": action_id, "request_hash": "create", "response": result}],
                used_action_ids=[action_id],
            )
            payload = {
                "session": self.state_view(record),
                "action": result,
                "expires_in_seconds": SESSION_TTL_SECONDS,
            }
            self._check_response_size(payload, self.STATE_RESPONSE_LIMIT)
            try:
                created = self.store.create(record)
            except Exception as error:
                raise StorageFailure from error
            if created:
                return f"{session_id}.{owner_token}", payload
        raise RateLimited

    def session(self, cookie: str | None) -> SessionRecord:
        return self._owned_record(cookie)

    def state(self, cookie: str | None) -> dict[str, Any]:
        return self.state_view(self._owned_record(cookie))

    def execute(
        self,
        cookie: str | None,
        *,
        expected_revision: int,
        action_id: str,
        action_type: str,
        payload: dict[str, Any],
        operation: Callable[[Sandbox, TraceCollector], tuple[dict[str, Any], list[str], str, bool]],
    ) -> dict[str, Any]:
        current = self._owned_record(cookie)
        request_hash = hashlib.sha256(json.dumps(
            {"action_type": action_type, "payload": payload, "expected_revision": expected_revision},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("utf-8")).hexdigest()
        cached = self._cached_action(current, action_id)
        if cached:
            if cached["request_hash"] != request_hash:
                raise ActionIdConflict
            return copy.deepcopy(cached["response"])
        if action_id in current.used_action_ids:
            raise ActionIdConflict
        if expected_revision != current.revision:
            raise RevisionConflict
        if len(current.action_times) >= MAX_ACTIONS:
            raise RateLimited

        working = current.sandbox.clone()
        collector = self._collector(working, action_id, action_type)
        EngineAdapter.bind(working, collector)
        try:
            action_data, packet_ids, status, changed = operation(working, collector)
            for client in working.participants.values():
                if client.observation_failed:
                    raise MonitorFailure("The protocol trace collector failed")
            normalized_error = None
            if status == "rejected":
                normalized_error = NormalizedError("protocol", action_data["delivery_error"])
            # Every published action, including read-only escrow or a protocol
            # rejection, updates the retry ledger. All publications therefore
            # advance the CAS revision.
            next_revision = current.revision + 1
            trace = collector.finish()
            packet_views = []
            for packet_id in dict.fromkeys(packet_ids):
                packet = working.packets.get(packet_id)
                if packet:
                    packet_views.append(make_packet_view(packet.metadata, packet.packet))
            before_snapshots, after_snapshots = self._committed_boundaries(trace)
            action = ActionResult(
                schema_version=1,
                sandbox_id=working.sandbox_id,
                action_id=action_id,
                action_type=action_type,
                status=status,
                error=normalized_error,
                state_effect="committed_change" if changed else "unchanged",
                revision_before=current.revision,
                revision_after=next_revision,
                packet_views=tuple(packet_views),
                result=action_data,
                committed_before=before_snapshots,
                committed_after=after_snapshots,
                trace=trace,
            ).to_dict()
            new_record = SessionRecord(
                session_id=current.session_id,
                owner_hash=current.owner_hash,
                created_at=current.created_at,
                expires_at=current.expires_at,
                revision=next_revision,
                sandbox=working if changed else current.sandbox,
                recent_actions=(([] if action_type in {"reset", "scenario"} else current.recent_actions) + [{
                    "action_id": action_id,
                    "request_hash": request_hash,
                    "response": action,
                }])[-2:],
                action_times=current.action_times + [time.time()],
                used_action_ids=current.used_action_ids + [action_id],
            )
            EngineAdapter.unbind(working)
            self._check_response_size(action, self.ACTION_RESPONSE_LIMIT)
            self._check_response_size(self.state_view(new_record), self.STATE_RESPONSE_LIMIT)
        except (ProtocolRejected, MonitorFailure):
            raise
        except Exception as error:
            raise MonitorFailure("The Observatory could not complete this action") from error
        try:
            swapped = self.store.compare_and_swap(new_record, current.revision)
        except Exception as error:
            raise StorageFailure from error
        if not swapped:
            latest = self._owned_record(cookie)
            duplicate = self._cached_action(latest, action_id)
            if duplicate and duplicate["request_hash"] == request_hash:
                return copy.deepcopy(duplicate["response"])
            if action_id in latest.used_action_ids:
                raise ActionIdConflict
            raise RevisionConflict
        return copy.deepcopy(action)

    def reset(self, cookie: str | None, expected_revision: int, action_id: str) -> dict[str, Any]:
        def operation(old: Sandbox, collector: TraceCollector):
            self._fresh_sandbox(old, collector)
            return {"reset": True}, [], "ok", True

        return self.execute(
            cookie, expected_revision=expected_revision, action_id=action_id,
            action_type="reset", payload={}, operation=operation,
        )

    def send(
        self,
        cookie: str | None,
        *,
        expected_revision: int,
        action_id: str,
        sender: str,
        recipient: str,
        plaintext: str,
        automatic: bool,
    ) -> dict[str, Any]:
        payload = {"sender": sender, "recipient": recipient, "plaintext": plaintext, "automatic": automatic}

        def operation(sandbox: Sandbox, collector: TraceCollector):
            packet = EngineAdapter.send(sandbox, collector, sender, recipient, plaintext, action_id)
            delivered_text, rejection = (None, None)
            if automatic:
                delivered_text, rejection = EngineAdapter.deliver(sandbox, collector, packet.metadata.packet_id)
            data = {
                "packet_id": packet.metadata.packet_id,
                "sender": sender,
                "recipient": recipient,
                "plaintext": plaintext,
                "delivery_status": "authenticated" if automatic and rejection is None else ("rejected" if rejection else "queued"),
                "received_plaintext": delivered_text,
                "delivery_error": rejection,
            }
            return data, [packet.metadata.packet_id], "rejected" if rejection else "ok", True

        return self.execute(cookie, expected_revision=expected_revision, action_id=action_id,
                            action_type="send", payload=payload, operation=operation)

    def deliver(
        self, cookie: str | None, *, expected_revision: int, action_id: str,
        packet_id: str, recipient_override: str | None = None,
    ) -> dict[str, Any]:
        payload = {"packet_id": packet_id, "recipient_override": recipient_override}

        def operation(sandbox: Sandbox, collector: TraceCollector):
            plaintext, rejection = EngineAdapter.deliver(sandbox, collector, packet_id, recipient_override=recipient_override)
            record = sandbox.packets[packet_id]
            return {
                "packet_id": packet_id,
                "recipient": recipient_override or record.metadata.recipient,
                "delivery_status": "authenticated" if rejection is None else "rejected",
                "received_plaintext": plaintext,
                "delivery_error": rejection,
            }, [packet_id], "rejected" if rejection else "ok", True

        return self.execute(cookie, expected_revision=expected_revision, action_id=action_id,
                            action_type="deliver", payload=payload, operation=operation)

    def network_action(
        self, cookie: str | None, *, expected_revision: int, action_id: str,
        action: str, packet_id: str | None = None, held: bool | None = None,
        packet_ids: list[str] | None = None, field: str | None = None,
    ) -> dict[str, Any]:
        payload = {"action": action, "packet_id": packet_id, "held": held, "packet_ids": packet_ids, "field": field}

        def operation(sandbox: Sandbox, collector: TraceCollector):
            produced: list[str] = []
            result: dict[str, Any] = {"network_action": action}
            if action == "hold":
                if packet_id is None or held is None:
                    raise ProtocolRejected("INPUT_INVALID", "A packet and held state are required")
                EngineAdapter.hold(sandbox, collector, packet_id, held)
                produced = [packet_id]
            elif action == "drop":
                if packet_id is None:
                    raise ProtocolRejected("INPUT_INVALID", "A packet is required")
                EngineAdapter.drop(sandbox, collector, packet_id)
                produced = [packet_id]
            elif action == "reorder":
                if packet_ids is None:
                    raise ProtocolRejected("INPUT_INVALID", "Packet order is required")
                EngineAdapter.reorder(sandbox, collector, packet_ids)
            elif action == "tamper":
                if packet_id is None or field is None:
                    raise ProtocolRejected("INPUT_INVALID", "A packet and tamper field are required")
                damaged = EngineAdapter.tamper(sandbox, collector, packet_id, field, action_id)
                produced = [damaged.metadata.packet_id]
                result["packet_id"] = damaged.metadata.packet_id
            elif action == "replay":
                if packet_id is None:
                    raise ProtocolRejected("INPUT_INVALID", "A packet is required")
                EngineAdapter.replay(sandbox, collector, packet_id)
                produced = [packet_id]
            elif action == "retry_original":
                if packet_id is None:
                    raise ProtocolRejected("INPUT_INVALID", "A packet is required")
                original_id = EngineAdapter.retry_original(sandbox, collector, packet_id)
                produced = [original_id]
                result["packet_id"] = original_id
            else:
                raise ProtocolRejected("INPUT_INVALID", "Unknown network action")
            result["queue"] = list(sandbox.queue)
            return result, produced, "ok", True

        return self.execute(cookie, expected_revision=expected_revision, action_id=action_id,
                            action_type=f"network_{action}", payload=payload, operation=operation)

    def government_access(
        self, cookie: str | None, *, expected_revision: int, action_id: str, packet_id: str
    ) -> dict[str, Any]:
        def operation(sandbox: Sandbox, collector: TraceCollector):
            plaintext, key_fp, error = EngineAdapter.government_access(sandbox, collector, packet_id)
            return {"packet_id": packet_id, "message_key_fp": key_fp, "plaintext": plaintext,
                    "delivery_error": error}, [packet_id], "rejected" if error else "ok", False

        return self.execute(cookie, expected_revision=expected_revision, action_id=action_id,
                            action_type="government_access", payload={"packet_id": packet_id}, operation=operation)

    def run_scenario(
        self, cookie: str | None, *, expected_revision: int, action_id: str, scenario_id: str
    ) -> dict[str, Any]:
        title, explanation = SCENARIOS.get(scenario_id, (None, None))
        if title is None:
            raise ProtocolRejected("INPUT_INVALID", "Unknown guided scenario")

        def operation(sandbox: Sandbox, collector: TraceCollector):
            collector.record("SCENARIO_STARTED", origin="controller", stage="scenario",
                             details={"scenario_id": scenario_id, "title": title})
            self._fresh_sandbox(sandbox, collector)
            packet_ids: list[str] = []
            outcomes: list[str] = []
            observations: dict[str, Any] = {}
            if scenario_id == "S01":
                bad = copy.deepcopy(sandbox.certificates["Dave"])
                bad["public"] = self._flip(bad["public"])
                try:
                    sandbox.participants["Alice"].receive_certificate(bad, sandbox.signatures["Dave"])
                except ValueError:
                    outcomes.append("CERT_INVALID_SIGNATURE")
                else:
                    raise MonitorFailure("Tampered certificate was accepted")
                EngineAdapter._check_observer(sandbox.participants["Alice"])
            elif scenario_id == "S02":
                packet_ids.append(self._send_deliver(sandbox, collector, action_id, "Alice", "Bob", "First authenticated message"))
            elif scenario_id == "S03":
                first = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "Same text, new key", action_id)
                second = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "Same text, new key", action_id)
                packet_ids.extend([first.metadata.packet_id, second.metadata.packet_id])
                keys = [event.details["message_key_fp"] for event in collector.events
                        if event.event_type == "MESSAGE_KEY_DERIVED" and event.stage == "send"][-2:]
                if len(keys) != 2 or keys[0] == keys[1]:
                    raise MonitorFailure("Actual send chain did not produce distinct message keys")
                for packet in (first, second):
                    text, error = EngineAdapter.deliver(sandbox, collector, packet.metadata.packet_id)
                    if error or text != "Same text, new key":
                        raise MonitorFailure("Repeated plaintext did not authenticate")
                outcomes.extend(keys)
                observations["received_plaintext"] = text
            elif scenario_id == "S04":
                for sender, recipient, message in (
                    ("Alice", "Bob", "Alice starts"),
                    ("Alice", "Bob", "Alice continues"),
                    ("Bob", "Alice", "Bob responds"),
                    ("Alice", "Bob", "Alice ratchets"),
                    ("Bob", "Alice", "Bob ratchets"),
                ):
                    packet_ids.append(self._send_deliver(sandbox, collector, action_id, sender, recipient, message))
                outcomes.append(str(sum(event.event_type == "DH_RATCHET_EXECUTED" for event in collector.events)))
            elif scenario_id == "S05":
                for number in range(1, 4):
                    packet = EngineAdapter.send(sandbox, collector, "Alice", "Bob", f"Unanswered message {number}", action_id)
                    packet_ids.append(packet.metadata.packet_id)
            elif scenario_id == "S06":
                sent = [EngineAdapter.send(sandbox, collector, "Alice", "Bob", f"Out of order {n}", action_id) for n in (1, 2, 3)]
                packet_ids.extend(packet.metadata.packet_id for packet in sent)
                for index in (2, 0, 1):
                    text, error = EngineAdapter.deliver(sandbox, collector, sent[index].metadata.packet_id)
                    if error:
                        raise MonitorFailure(f"Out-of-order packet failed: {error}")
                    outcomes.append(text or "")
                outcomes.append(str(len(sandbox.participants["Bob"].conns["Alice"]["skipped"])))
            elif scenario_id == "S07":
                old_first = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "Old chain first", action_id)
                old_late = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "Old chain late", action_id)
                packet_ids.extend([old_first.metadata.packet_id, old_late.metadata.packet_id])
                self._deliver_ok(sandbox, collector, old_first.metadata.packet_id)
                reply = EngineAdapter.send(sandbox, collector, "Bob", "Alice", "Cross the DH boundary", action_id)
                packet_ids.append(reply.metadata.packet_id)
                self._deliver_ok(sandbox, collector, reply.metadata.packet_id)
                new_message = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "New chain message", action_id)
                packet_ids.append(new_message.metadata.packet_id)
                self._deliver_ok(sandbox, collector, new_message.metadata.packet_id)
                self._deliver_ok(sandbox, collector, old_late.metadata.packet_id)
                outcomes.append("cached_old_chain_key_consumed")
            elif scenario_id == "S08":
                original = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "Retry the original", action_id)
                damaged = EngineAdapter.tamper(sandbox, collector, original.metadata.packet_id, "ciphertext", action_id)
                packet_ids.extend([original.metadata.packet_id, damaged.metadata.packet_id])
                before = copy.deepcopy(sandbox.participants["Bob"].conns)
                _, rejection = EngineAdapter.deliver(sandbox, collector, damaged.metadata.packet_id)
                if rejection != "AUTHENTICATION_FAILED" or sandbox.participants["Bob"].conns != before:
                    raise MonitorFailure("Tampered packet did not roll back")
                EngineAdapter.retry_original(sandbox, collector, damaged.metadata.packet_id)
                self._deliver_ok(sandbox, collector, original.metadata.packet_id)
                if sandbox.participants["Bob"].conns == before:
                    raise MonitorFailure("Original retry unexpectedly left receiver state unchanged")
                outcomes.append(rejection or "unexpected_accept")
            elif scenario_id == "S09":
                packet = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "Deliver once", action_id)
                packet_ids.append(packet.metadata.packet_id)
                self._deliver_ok(sandbox, collector, packet.metadata.packet_id)
                before = copy.deepcopy(sandbox.participants["Bob"].conns)
                EngineAdapter.replay(sandbox, collector, packet.metadata.packet_id)
                _, rejection = EngineAdapter.deliver(sandbox, collector, packet.metadata.packet_id)
                if rejection != "COUNTER_BEHIND" or before != sandbox.participants["Bob"].conns:
                    raise MonitorFailure("Replay changed committed receiver state")
                outcomes.append(rejection or "unexpected_accept")
            elif scenario_id == "S10":
                sent = [EngineAdapter.send(sandbox, collector, "Alice", "Bob", f"Cached key {n}", action_id) for n in range(3)]
                packet_ids.extend(packet.metadata.packet_id for packet in sent)
                self._deliver_ok(sandbox, collector, sent[2].metadata.packet_id)
                damaged = EngineAdapter.tamper(sandbox, collector, sent[0].metadata.packet_id, "tag", action_id)
                packet_ids.append(damaged.metadata.packet_id)
                before = copy.deepcopy(sandbox.participants["Bob"].conns["Alice"])
                _, rejection = EngineAdapter.deliver(sandbox, collector, damaged.metadata.packet_id)
                if rejection != "AUTHENTICATION_FAILED" or sandbox.participants["Bob"].conns["Alice"] != before:
                    raise MonitorFailure("Bad tag consumed a committed skipped key")
                EngineAdapter.retry_original(sandbox, collector, damaged.metadata.packet_id)
                self._deliver_ok(sandbox, collector, sent[0].metadata.packet_id)
                outcomes.append(rejection or "unexpected_accept")
            elif scenario_id == "S11":
                too_far = [EngineAdapter.send(sandbox, collector, "Alice", "Bob", f"Budget {n}", action_id) for n in range(34)]
                _, rejected = EngineAdapter.deliver(sandbox, collector, too_far[-1].metadata.packet_id)
                if rejected != "SKIP_LIMIT_EXCEEDED":
                    raise MonitorFailure("The engine did not enforce its actual 32-key skip limit")
                outcomes.append(rejected)
                # Reuse the same chain after a rejected n=33 packet. The
                # receiver still has its original state, so n=32 creates the
                # full 32-key cache without replaying another 33 sends.
                full_cache_packet = too_far[-2]
                self._deliver_ok(sandbox, collector, full_cache_packet.metadata.packet_id)
                reply = EngineAdapter.send(sandbox, collector, "Bob", "Alice", "Start a new chain", action_id)
                packet_ids.extend([too_far[-1].metadata.packet_id, full_cache_packet.metadata.packet_id, reply.metadata.packet_id])
                self._deliver_ok(sandbox, collector, reply.metadata.packet_id)
                newer = [EngineAdapter.send(sandbox, collector, "Alice", "Bob", f"Capacity new {n}", action_id) for n in range(3)]
                packet_ids.extend(packet.metadata.packet_id for packet in newer)
                self._deliver_ok(sandbox, collector, newer[-1].metadata.packet_id)
                state = sandbox.participants["Bob"].conns["Alice"]
                outcomes.append(f"cache={len(state['skipped'])};evictions={sum(e.event_type == 'SKIPPED_KEY_EVICTED' for e in collector.events)}")
            elif scenario_id == "S12":
                wrong = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "Wrong destination", action_id)
                packet_ids.append(wrong.metadata.packet_id)
                _, rejection = EngineAdapter.deliver(sandbox, collector, wrong.metadata.packet_id, recipient_override="Claire")
                if not rejection:
                    raise MonitorFailure("A packet for Bob authenticated for Claire")
                packet_ids.append(self._send_deliver(sandbox, collector, action_id, "Alice", "Bob", "Bob session"))
                packet_ids.append(self._send_deliver(sandbox, collector, action_id, "Alice", "Claire", "Claire session"))
                if "Bob" not in sandbox.participants["Alice"].conns or "Claire" not in sandbox.participants["Alice"].conns:
                    raise MonitorFailure("Independent contact sessions were not established")
                outcomes.append(rejection)
            elif scenario_id == "S13":
                packet = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "Synthetic lab escrow", action_id)
                packet_ids.append(packet.metadata.packet_id)
                received = self._deliver_ok(sandbox, collector, packet.metadata.packet_id)
                text, key_fp, error = EngineAdapter.government_access(sandbox, collector, packet.metadata.packet_id)
                sender_key = next(event.details["message_key_fp"] for event in collector.events
                                  if event.event_type == "MESSAGE_KEY_DERIVED" and event.stage == "send")
                receiver_key = next(event.details["message_key_fp"] for event in collector.events
                                    if event.event_type == "DECRYPT_ATTEMPTED")
                if error or text != received or key_fp != sender_key or key_fp != receiver_key:
                    raise MonitorFailure("Government Access did not recover the actual packet plaintext")
                outcomes.append(key_fp)
                outcomes.append(text)
            elif scenario_id == "S14":
                ab = EngineAdapter.send(sandbox, collector, "Alice", "Bob", "Alice initiates", action_id)
                ba = EngineAdapter.send(sandbox, collector, "Bob", "Alice", "Bob initiates", action_id)
                packet_ids.extend([ab.metadata.packet_id, ba.metadata.packet_id])
                alice_before = copy.deepcopy(sandbox.participants["Alice"].conns["Bob"])
                bob_before = copy.deepcopy(sandbox.participants["Bob"].conns["Alice"])
                _, alice_rejection = EngineAdapter.deliver(sandbox, collector, ba.metadata.packet_id)
                _, bob_rejection = EngineAdapter.deliver(sandbox, collector, ab.metadata.packet_id)
                if not alice_rejection or not bob_rejection:
                    raise MonitorFailure("Simultaneous initiation unexpectedly authenticated")
                if sandbox.participants["Alice"].conns["Bob"] != alice_before or sandbox.participants["Bob"].conns["Alice"] != bob_before:
                    raise MonitorFailure("Rejected simultaneous initiation changed committed sender state")
                outcomes.extend([alice_rejection, bob_rejection])
            collector.record("SCENARIO_COMPLETED", origin="controller", stage="scenario",
                             details={"scenario_id": scenario_id, "step_count": len(packet_ids), "status": "complete"})
            return {
                "scenario_id": scenario_id,
                "title": title,
                "explanation": explanation,
                "packet_ids": packet_ids,
                "outcomes": outcomes,
                **observations,
            }, packet_ids, "ok", True

        return self.execute(cookie, expected_revision=expected_revision, action_id=action_id,
                            action_type="scenario", payload={"scenario_id": scenario_id}, operation=operation)

    def packet_view(self, cookie: str | None, packet_id: str) -> dict[str, Any]:
        record = self._owned_record(cookie)
        packet = record.sandbox.packets.get(packet_id)
        if packet is None:
            raise ProtocolRejected("INPUT_INVALID", "Packet does not exist")
        return {"packet": make_packet_view(packet.metadata, packet.packet).to_dict(),
                "status": packet.status, "held": packet.held, "attempts": packet.attempts,
                "ever_delivered": packet.ever_delivered}

    def action_view(self, cookie: str | None, action_id: str) -> dict[str, Any]:
        cached = self._cached_action(self._owned_record(cookie), action_id)
        if cached is None:
            raise ProtocolRejected("INPUT_INVALID", "Action trace is no longer retained")
        return copy.deepcopy(cached["response"])

    def state_view(self, record: SessionRecord) -> dict[str, Any]:
        sandbox = record.sandbox
        participants = []
        verified_contacts = {
            name: {contact: cert["public"] for contact, cert in client.certs.items()}
            for name, client in sandbox.participants.items()
        }
        fprinter = TraceCollector(
            sandbox.sandbox_id,
            f"view_{record.revision}",
            "view",
            sandbox.fingerprint_key,
            sandbox.identity_public_keys(),
            verified_contacts,
        )
        for name, client in sandbox.participants.items():
            contacts = [
                {"name": contact, "verified": True,
                 "public_key_fp": public_fingerprint(cert["public"])}
                for contact, cert in sorted(client.certs.items())
            ]
            connections = []
            for contact, state in sorted(client.conns.items()):
                # Reuse the public snapshot serializer to keep UI and traces
                # consistent, with all bytes converted to fingerprints.
                snapshot_id = fprinter._snapshot(name, contact, state, "committed")
                snapshot = fprinter._find_snapshot(snapshot_id)
                connections.append(snapshot.to_dict())
            participants.append({
                "name": name,
                "identity_public_fp": public_fingerprint(client._identity_keys["public"]),
                "contacts": contacts,
                "connections": connections,
            })
        queue = []
        for packet_id in sandbox.queue:
            packet = sandbox.packets[packet_id]
            queue.append({
                "packet_id": packet_id,
                "sender": packet.metadata.sender,
                "recipient": packet.metadata.recipient,
                "status": packet.status,
                "held": packet.held,
                "variant": packet.metadata.variant,
            })
        packet_history = []
        for packet_id, packet in sandbox.packets.items():
            packet_history.append({
                "packet_id": packet_id,
                "sender": packet.metadata.sender,
                "recipient": packet.metadata.recipient,
                "status": packet.status,
                "held": packet.held,
                "variant": packet.metadata.variant,
                "original_packet_id": packet.metadata.original_packet_id,
                "attempts": packet.attempts,
                "ever_delivered": packet.ever_delivered,
            })
        messages = []
        for message in sandbox.messages[-self.MESSAGE_VIEW_LIMIT:]:
            packet = sandbox.packets[message["packet_id"]]
            status = "authenticated" if message["direction"] == "incoming" or packet.ever_delivered else packet.status
            messages.append({**message, "status": status})
        return {
            "schema_version": 1,
            "sandbox_id": sandbox.sandbox_id,
            "revision": record.revision,
            "expires_at": int(record.expires_at),
            "participants": participants,
            "queue": queue,
            "packet_history": packet_history,
            "messages": messages,
            "message_count": len(sandbox.messages),
            "message_view_limit": self.MESSAGE_VIEW_LIMIT,
            "packet_count": len(sandbox.packets),
            "max_queue": 64,
            "authorities": {
                "ca_public_fp": public_fingerprint(sandbox.ca_keys["public"]),
                "government_public_fp": public_fingerprint(sandbox.gov_keys["public"]),
            },
            "recent_action_ids": [item["action_id"] for item in record.recent_actions],
            "government_access_label": "Lab-specific key escrow — not standard Signal Double Ratchet.",
        }

    def _owned_record(self, cookie: str | None) -> SessionRecord:
        if not cookie or not re.fullmatch(r"ses_[0-9a-f]{32}\.[A-Za-z0-9_-]{43}", cookie):
            raise SessionOwnershipError
        session_id, token = cookie.split(".", 1)
        try:
            record = self.store.get(session_id)
        except Exception as error:
            raise StorageFailure from error
        if record is None or record.expires_at <= time.time():
            raise SessionExpired
        supplied = hashlib.sha256(token.encode("ascii")).hexdigest()
        if not hmac.compare_digest(supplied, record.owner_hash):
            raise SessionOwnershipError
        return record

    @staticmethod
    def _cached_action(record: SessionRecord, action_id: str) -> dict[str, Any] | None:
        return next((item for item in reversed(record.recent_actions) if item["action_id"] == action_id), None)

    @staticmethod
    def _collector(sandbox: Sandbox, action_id: str, action_type: str) -> TraceCollector:
        contacts = {
            name: {contact: cert["public"] for contact, cert in client.certs.items()}
            for name, client in sandbox.participants.items()
        }
        return TraceCollector(
            sandbox.sandbox_id, action_id, action_type, sandbox.fingerprint_key,
            sandbox.identity_public_keys(), contacts,
        )

    @staticmethod
    def _fresh_sandbox(sandbox: Sandbox, collector: TraceCollector) -> None:
        fresh, _ = EngineAdapter.create_sandbox(sandbox.sandbox_id, collector.action_id, collector)
        sandbox.participants = fresh.participants
        sandbox.ca_keys = fresh.ca_keys
        sandbox.gov_keys = fresh.gov_keys
        sandbox.certificates = fresh.certificates
        sandbox.signatures = fresh.signatures
        sandbox.fingerprint_key = fresh.fingerprint_key
        sandbox.packets = fresh.packets
        sandbox.queue = fresh.queue
        sandbox.messages = fresh.messages
        sandbox.next_packet_number = fresh.next_packet_number
        collector.record("SANDBOX_RESET", origin="controller", stage="reset",
                         details={"sandbox_id": sandbox.sandbox_id})

    @staticmethod
    def _committed_boundaries(trace) -> tuple[tuple[str, ...], tuple[str, ...]]:
        snapshots = {snapshot.snapshot_id: snapshot for snapshot in trace.snapshots}
        initial = {}
        final = {}
        for event in trace.events:
            for ref in (event.before_snapshot_id, event.after_snapshot_id):
                snapshot = snapshots.get(ref)
                if snapshot is not None and snapshot.scope == "committed":
                    scope = (snapshot.actor, snapshot.contact)
                    initial.setdefault(scope, ref)
                    final[scope] = ref
        return tuple(initial.values()), tuple(final.values())

    @staticmethod
    def _check_response_size(value: dict[str, Any], maximum: int) -> None:
        if len(json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")) > maximum:
            raise MonitorFailure("Result exceeds the response size limit")

    @staticmethod
    def _send_deliver(sandbox: Sandbox, collector: TraceCollector, action_id: str,
                      sender: str, recipient: str, text: str) -> str:
        packet = EngineAdapter.send(sandbox, collector, sender, recipient, text, action_id)
        DemoController._deliver_ok(sandbox, collector, packet.metadata.packet_id)
        return packet.metadata.packet_id

    @staticmethod
    def _deliver_ok(sandbox: Sandbox, collector: TraceCollector, packet_id: str) -> str:
        text, error = EngineAdapter.deliver(sandbox, collector, packet_id)
        if error or text is None:
            raise MonitorFailure(f"Scenario expected authenticated delivery, got {error}")
        return text

    @staticmethod
    def _flip(value: bytes) -> bytes:
        return bytes([value[0] ^ 1]) + value[1:] if value else b"\x01"


SCENARIOS: dict[str, tuple[str, str]] = {
    "S01": ("Certificate verification", "The sandbox verifies CA signatures before saving contacts. Alice rejects a copied certificate after its public key is changed."),
    "S02": ("First message", "Alice initializes a real identity-based session, encrypts a packet, and Bob authenticates and decrypts it."),
    "S03": ("Same text, new keys", "Two identical plaintext messages use independently derived Message Keys and distinct IVs, then both authenticate."),
    "S04": ("Bidirectional ratchet", "A reply changes the peer DH key and runs the receive and send root updates before the next message."),
    "S05": ("Sending without a reply", "Alice advances her sending chain repeatedly while the packet queue holds all three messages."),
    "S06": ("Out-of-order 3 → 1 → 2", "Bob receives message 3 first, stores skipped keys, then consumes the keys for messages 1 and 2."),
    "S07": ("Late packet across a DH boundary", "Bob caches an old-chain key while receiving Alice’s new DH chain, then uses it for the late packet."),
    "S08": ("Tamper, rollback, retry", "A modified ciphertext fails authentication without committing Bob’s candidate state; the original packet then succeeds."),
    "S09": ("Replay rejection", "The receiver authenticates the packet once and rejects the second delivery using the actual replay counter path."),
    "S10": ("Bad tag on a cached key", "A tampered late packet fails while the cached key remains committed; retrying the original consumes it successfully."),
    "S11": ("Skip budget and eviction", "The engine rejects a gap beyond MAX_SKIPPED=32 and later evicts oldest cached keys when a new chain needs room."),
    "S12": ("Wrong recipient and isolation", "Claire cannot authenticate Alice’s packet addressed to Bob; Alice’s Bob and Claire sessions remain separate."),
    "S13": ("Government Access", "The sandbox Government key recovers the wrapped Message Key and authenticates the synthetic packet plaintext."),
    "S14": ("Simultaneous initiation", "Both peers send before receiving. The original lab engine rejects both incoming packets and preserves each post-send state."),
}
