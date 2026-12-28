"""Transactional adapter around the repository's canonical MessengerClient."""

from __future__ import annotations

import copy
import hashlib
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any

from lib import (
    compute_dh,
    decrypt_with_gcm,
    generate_ecdsa,
    generate_eg,
    hmac_to_aes_key,
    sign_with_ecdsa,
    gov_encryption_data_str,
)
from messenger import MessengerClient

from .schemas import BytesView, CipherPairView, PacketMetadata
from .trace import TraceCollector, public_fingerprint


PARTICIPANTS = ("Alice", "Bob", "Claire", "Dave")
MAX_QUEUE = 64
MAX_PACKETS = 128
MAX_MESSAGES = MAX_PACKETS * 2
MAX_PLAINTEXT_BYTES = 4096


class ProtocolRejected(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class MonitorFailure(RuntimeError):
    pass


@dataclass
class PacketRecord:
    metadata: PacketMetadata
    packet: tuple[dict[str, Any], tuple[bytes, bytes]]
    status: str = "queued"
    held: bool = False
    attempts: int = 0
    ever_delivered: bool = False

    def clone(self) -> "PacketRecord":
        return PacketRecord(
            metadata=self.metadata,
            packet=(dict(self.packet[0]), (bytes(self.packet[1][0]), bytes(self.packet[1][1]))),
            status=self.status,
            held=self.held,
            attempts=self.attempts,
            ever_delivered=self.ever_delivered,
        )


@dataclass
class Sandbox:
    sandbox_id: str
    fingerprint_key: bytes
    ca_keys: dict[str, bytes]
    gov_keys: dict[str, bytes]
    participants: dict[str, MessengerClient]
    certificates: dict[str, dict[str, Any]]
    signatures: dict[str, bytes]
    packets: dict[str, PacketRecord] = field(default_factory=dict)
    queue: list[str] = field(default_factory=list)
    messages: list[dict[str, Any]] = field(default_factory=list)
    next_packet_number: int = 1

    def clone(self) -> "Sandbox":
        participants: dict[str, MessengerClient] = {}
        for name, current in self.participants.items():
            cloned = MessengerClient(current.ca_public_key, current.gov_public_key)
            cloned._identity_keys = copy.deepcopy(current._identity_keys)
            cloned._username = current._username
            cloned.certs = copy.deepcopy(current.certs)
            cloned.conns = copy.deepcopy(current.conns)
            participants[name] = cloned
        return Sandbox(
            sandbox_id=self.sandbox_id,
            fingerprint_key=bytes(self.fingerprint_key),
            ca_keys=copy.deepcopy(self.ca_keys),
            gov_keys=copy.deepcopy(self.gov_keys),
            participants=participants,
            certificates=copy.deepcopy(self.certificates),
            signatures=copy.deepcopy(self.signatures),
            packets={key: item.clone() for key, item in self.packets.items()},
            queue=list(self.queue),
            messages=copy.deepcopy(self.messages),
            next_packet_number=self.next_packet_number,
        )

    def identity_public_keys(self) -> dict[str, bytes]:
        return {
            name: client._identity_keys["public"]
            for name, client in self.participants.items()
            if client._identity_keys is not None
        }

    def packet_metadata(self, packet_id: str) -> PacketMetadata:
        try:
            return self.packets[packet_id].metadata
        except KeyError as error:
            raise ProtocolRejected("INPUT_INVALID", "Packet does not exist") from error


class EngineAdapter:
    """Executes genuine crypto and lets the controller publish an atomic clone."""

    @staticmethod
    def create_sandbox(sandbox_id: str, action_id: str, collector: TraceCollector | None = None) -> tuple[Sandbox, TraceCollector]:
        fingerprint_key = secrets.token_bytes(32)
        if collector is None:
            collector = TraceCollector(sandbox_id, action_id, "create", fingerprint_key, {}, {})
        else:
            collector.fingerprint_key = fingerprint_key
            collector.identity_public_keys.clear()
            collector.verified_contact_public_keys.clear()
        ca_keys = generate_ecdsa()
        collector.record(
            "AUTHORITY_KEY_GENERATED", origin="controller", stage="setup",
            actor="CA",
            details={"role": "certificate_authority", "public_key_fp": public_fingerprint(ca_keys["public"])},
        )
        gov_keys = generate_eg()
        collector.record(
            "AUTHORITY_KEY_GENERATED", origin="controller", stage="setup",
            actor="Government",
            details={"role": "government", "public_key_fp": public_fingerprint(gov_keys["public"])},
        )
        participants = {
            name: MessengerClient(ca_keys["public"], gov_keys["public"], observer=collector)
            for name in PARTICIPANTS
        }
        certificates: dict[str, dict[str, Any]] = {}
        signatures: dict[str, bytes] = {}
        for name, client in participants.items():
            certificates[name] = client.generate_certificate(name)
            collector.identity_public_keys[name] = certificates[name]["public"]
            signatures[name] = sign_with_ecdsa(ca_keys["private"], str(certificates[name]))
            collector.record(
                "CERTIFICATE_SIGNED", origin="controller", stage="certificate",
                actor="CA", contact=name,
                details={"username": name, "public_key_fp": public_fingerprint(certificates[name]["public"]), "signature_length": len(signatures[name])},
            )
        for receiver, client in participants.items():
            for sender, certificate in certificates.items():
                if sender != receiver:
                    client.receive_certificate(certificate, signatures[sender])
                    if client.observation_failed:
                        raise MonitorFailure("Trace observer failed during certificate setup")
                    collector.verified_contact_public_keys.setdefault(receiver, {})[sender] = certificate["public"]
        sandbox = Sandbox(
            sandbox_id=sandbox_id,
            fingerprint_key=fingerprint_key,
            ca_keys=ca_keys,
            gov_keys=gov_keys,
            participants=participants,
            certificates=certificates,
            signatures=signatures,
        )
        collector.record(
            "SANDBOX_CREATED", origin="controller", stage="setup",
            details={"participants": list(PARTICIPANTS)},
        )
        for client in participants.values():
            EngineAdapter._check_observer(client)
        return sandbox, collector

    @staticmethod
    def bind(sandbox: Sandbox, collector: TraceCollector) -> None:
        for client in sandbox.participants.values():
            client.set_protocol_observer(collector)

    @staticmethod
    def unbind(sandbox: Sandbox) -> None:
        for client in sandbox.participants.values():
            client.set_protocol_observer(None)

    @staticmethod
    def send(
        sandbox: Sandbox,
        collector: TraceCollector,
        sender: str,
        recipient: str,
        plaintext: str,
        action_id: str,
    ) -> PacketRecord:
        EngineAdapter._participants(sandbox, sender, recipient)
        if not isinstance(plaintext, str) or not plaintext.strip():
            raise ProtocolRejected("INPUT_INVALID", "Message must contain text")
        try:
            size = len(plaintext.encode("utf-8"))
        except UnicodeError as error:
            raise ProtocolRejected("INPUT_INVALID", "Invalid message encoding") from error
        if size > MAX_PLAINTEXT_BYTES:
            raise ProtocolRejected("INPUT_INVALID", "Message is too large")
        if len(sandbox.queue) >= MAX_QUEUE or len(sandbox.packets) >= MAX_PACKETS:
            raise ProtocolRejected("RATE_LIMITED", "Packet retention limit reached")
        packet_id = f"pkt_{sandbox.next_packet_number:04d}_{uuid.uuid4().hex[:8]}"
        sandbox.next_packet_number += 1
        collector.set_packet_context(packet_id)
        try:
            packet = sandbox.participants[sender].send_message(recipient, plaintext)
            EngineAdapter._check_observer(sandbox.participants[sender])
        finally:
            collector.set_packet_context(None)
        metadata = PacketMetadata(
            packet_id=packet_id,
            sandbox_id=sandbox.sandbox_id,
            created_action_id=action_id,
            sender=sender,
            recipient=recipient,
        )
        record = PacketRecord(metadata, (dict(packet[0]), (bytes(packet[1][0]), bytes(packet[1][1]))))
        sandbox.packets[packet_id] = record
        sandbox.queue.append(packet_id)
        sandbox.messages.append({
            "packet_id": packet_id, "sender": sender, "recipient": recipient,
            "text": plaintext, "direction": "outgoing",
        })
        collector.record(
            "PACKET_ENQUEUED", origin="network", stage="enqueue", packet_id=packet_id,
            actor=sender, contact=recipient,
            details={"packet_id": packet_id, "sender": sender, "recipient": recipient, "queue_count": len(sandbox.queue)},
        )
        return record

    @staticmethod
    def deliver(
        sandbox: Sandbox,
        collector: TraceCollector,
        packet_id: str,
        *,
        recipient_override: str | None = None,
    ) -> tuple[str | None, str | None]:
        record = sandbox.packets.get(packet_id)
        if record is None or packet_id not in sandbox.queue:
            raise ProtocolRejected("INPUT_INVALID", "Packet is not queued")
        if record.held:
            raise ProtocolRejected("INPUT_INVALID", "Packet is held; release it before delivery")
        recipient = recipient_override or record.metadata.recipient
        if recipient not in sandbox.participants or recipient == record.metadata.sender:
            raise ProtocolRejected("INPUT_INVALID", "Unknown packet recipient")
        record.attempts += 1
        record.status = "delivering"
        client = sandbox.participants[recipient]
        collector.set_packet_context(packet_id)
        try:
            try:
                plaintext = client.receive_message(record.metadata.sender, copy.deepcopy(record.packet))
                EngineAdapter._check_observer(client)
            except (ValueError, TypeError, KeyError, IndexError) as error:
                EngineAdapter._check_observer(client)
                rejection = next((event for event in reversed(collector.events)
                                  if event.packet_id == packet_id and event.event_type == "RECEIVE_REJECTED"), None)
                if rejection is None or rejection.error is None:
                    raise MonitorFailure("Receiver rejected without a complete trace") from error
                code = rejection.error.code
                record.status = "rejected"
                sandbox.queue.remove(packet_id)
                collector.record(
                    "PACKET_DELIVERED", origin="network", stage="delivery", status="rejected",
                    actor=recipient, contact=record.metadata.sender, packet_id=packet_id,
                    code=code,
                    details={"packet_id": packet_id, "recipient": recipient, "delivery_status": "rejected"},
                )
                return None, code
        finally:
            collector.set_packet_context(None)
        record.status = "delivered"
        record.ever_delivered = True
        sandbox.queue.remove(packet_id)
        sandbox.messages.append({
            "packet_id": packet_id, "sender": record.metadata.sender,
            "recipient": recipient, "text": plaintext, "direction": "incoming",
        })
        if len(sandbox.messages) > MAX_MESSAGES:
            raise MonitorFailure("Message retention limit reached")
        collector.record(
            "PACKET_DELIVERED", origin="network", stage="delivery", actor=recipient,
            contact=record.metadata.sender, packet_id=packet_id,
            details={"packet_id": packet_id, "recipient": recipient, "delivery_status": "authenticated"},
        )
        return plaintext, None

    @staticmethod
    def hold(sandbox: Sandbox, collector: TraceCollector, packet_id: str, held: bool) -> None:
        record = sandbox.packets.get(packet_id)
        if record is None or packet_id not in sandbox.queue:
            raise ProtocolRejected("INPUT_INVALID", "Packet is not queued")
        record.held = held
        record.status = "held" if held else "queued"
        collector.record(
            "PACKET_HELD", origin="network", stage="queue", packet_id=packet_id,
            details={"packet_id": packet_id, "queue_count": len(sandbox.queue), "held": held},
        )

    @staticmethod
    def drop(sandbox: Sandbox, collector: TraceCollector, packet_id: str) -> None:
        if packet_id not in sandbox.queue or packet_id not in sandbox.packets:
            raise ProtocolRejected("INPUT_INVALID", "Packet is not queued")
        sandbox.queue.remove(packet_id)
        sandbox.packets[packet_id].status = "dropped"
        sandbox.packets[packet_id].held = False
        collector.record(
            "PACKET_DROPPED", origin="network", stage="queue", packet_id=packet_id,
            details={"packet_id": packet_id, "queue_count": len(sandbox.queue)},
        )

    @staticmethod
    def reorder(sandbox: Sandbox, collector: TraceCollector, packet_ids: list[str]) -> None:
        if len(packet_ids) != len(sandbox.queue) or set(packet_ids) != set(sandbox.queue):
            raise ProtocolRejected("INPUT_INVALID", "Order must contain each queued packet once")
        sandbox.queue = list(packet_ids)
        collector.record(
            "PACKET_REORDERED", origin="network", stage="queue",
            details={"packet_ids": packet_ids, "queue_count": len(sandbox.queue)},
        )

    @staticmethod
    def tamper(
        sandbox: Sandbox,
        collector: TraceCollector,
        packet_id: str,
        field_name: str,
        action_id: str,
    ) -> PacketRecord:
        original = sandbox.packets.get(packet_id)
        if original is None:
            raise ProtocolRejected("INPUT_INVALID", "Packet does not exist")
        if (len(sandbox.queue) >= MAX_QUEUE and packet_id not in sandbox.queue) or len(sandbox.packets) >= MAX_PACKETS:
            raise ProtocolRejected("RATE_LIMITED", "Packet retention limit reached")
        header, body = copy.deepcopy(original.packet)
        ct, tag = body
        if field_name == "ciphertext":
            ct = EngineAdapter._flip(ct)
            body = (ct, tag)
        elif field_name == "tag":
            body = (ct, EngineAdapter._flip(tag))
        elif field_name in {"header.dh", "header.receiver_iv", "header.v_gov", "header.iv_gov"}:
            name = field_name.split(".", 1)[1]
            header[name] = EngineAdapter._flip(header[name])
        elif field_name in {"header.n", "header.pn"}:
            name = field_name.split(".", 1)[1]
            header[name] += 1
        elif field_name in {"header.c_gov.ciphertext", "header.c_gov.tag"}:
            left, right = header["c_gov"]
            header["c_gov"] = (EngineAdapter._flip(left), right) if field_name.endswith("ciphertext") else (left, EngineAdapter._flip(right))
        else:
            raise ProtocolRejected("INPUT_INVALID", "Unsupported tamper target")
        new_id = f"pkt_{sandbox.next_packet_number:04d}_{uuid.uuid4().hex[:8]}"
        sandbox.next_packet_number += 1
        metadata = PacketMetadata(
            packet_id=new_id,
            sandbox_id=sandbox.sandbox_id,
            created_action_id=action_id,
            sender=original.metadata.sender,
            recipient=original.metadata.recipient,
            variant="tampered",
            original_packet_id=original.metadata.original_packet_id or packet_id,
        )
        damaged = PacketRecord(metadata, (header, body), held=original.held)
        sandbox.packets[new_id] = damaged
        if packet_id in sandbox.queue:
            sandbox.queue[sandbox.queue.index(packet_id)] = new_id
            damaged.status = "held" if damaged.held else "queued"
            original.status = "superseded"
            original.held = False
        else:
            sandbox.queue.append(new_id)
        collector.record(
            "PACKET_TAMPERED", origin="network", stage="mutation", packet_id=new_id,
            details={"packet_id": new_id, "original_packet_id": metadata.original_packet_id, "field": field_name},
        )
        return damaged

    @staticmethod
    def replay(sandbox: Sandbox, collector: TraceCollector, packet_id: str) -> None:
        record = sandbox.packets.get(packet_id)
        if record is None or not record.ever_delivered or packet_id in sandbox.queue:
            raise ProtocolRejected("INPUT_INVALID", "Only a delivered packet can be replayed")
        if len(sandbox.queue) >= MAX_QUEUE:
            raise ProtocolRejected("RATE_LIMITED", "Packet queue is full")
        record.status = "queued"
        record.held = False
        sandbox.queue.append(packet_id)
        collector.record(
            "PACKET_REPLAYED", origin="network", stage="replay", packet_id=packet_id,
            details={"packet_id": packet_id, "attempt": record.attempts + 1},
        )

    @staticmethod
    def retry_original(sandbox: Sandbox, collector: TraceCollector, packet_id: str) -> str:
        record = sandbox.packets.get(packet_id)
        if record is None:
            raise ProtocolRejected("INPUT_INVALID", "Packet does not exist")
        target = record.metadata.original_packet_id or record.metadata.packet_id
        original = sandbox.packets.get(target)
        if original is None:
            raise ProtocolRejected("INPUT_INVALID", "Original packet does not exist")
        if target in sandbox.queue:
            raise ProtocolRejected("INPUT_INVALID", "Original packet is already queued")
        if len(sandbox.queue) >= MAX_QUEUE:
            raise ProtocolRejected("RATE_LIMITED", "Packet queue is full")
        original.status = "queued"
        original.held = False
        sandbox.queue.append(target)
        collector.record(
            "PACKET_ENQUEUED", origin="network", stage="retry", packet_id=target,
            details={"packet_id": target, "sender": original.metadata.sender,
                     "recipient": original.metadata.recipient, "queue_count": len(sandbox.queue)},
        )
        return target

    @staticmethod
    def government_access(
        sandbox: Sandbox, collector: TraceCollector, packet_id: str
    ) -> tuple[str | None, str | None, str | None]:
        record = sandbox.packets.get(packet_id)
        if record is None:
            raise ProtocolRejected("INPUT_INVALID", "Packet does not exist")
        header, body = record.packet
        try:
            shared = compute_dh(sandbox.gov_keys["private"], header["v_gov"])
        except (ValueError, TypeError, IndexError) as error:
            return EngineAdapter._government_rejection(collector, record, "agreement", error)
        collector.record(
            "GOVERNMENT_DH_AGREEMENT", origin="controller", stage="government", packet_id=packet_id,
            actor="Government", contact=record.metadata.sender,
            details={"local_public_key_fp": public_fingerprint(sandbox.gov_keys["public"]),
                     "peer_public_key_fp": public_fingerprint(header["v_gov"]),
                     "shared_secret_fp": collector.secret_fingerprint(shared)},
        )
        wrapping_key = hmac_to_aes_key(shared, gov_encryption_data_str)
        collector.record(
            "GOVERNMENT_WRAP_KEY_DERIVED", origin="controller", stage="government", packet_id=packet_id,
            actor="Government", contact=record.metadata.sender,
            details={"wrap_key_fp": collector.secret_fingerprint(wrapping_key)},
        )
        try:
            message_key = decrypt_with_gcm(wrapping_key, header["c_gov"], header["iv_gov"], decode_bytes=False)
        except (ValueError, TypeError, IndexError) as error:
            return EngineAdapter._government_rejection(collector, record, "envelope", error)
        key_fp = collector.secret_fingerprint(message_key)
        collector.record(
            "GOVERNMENT_KEY_RECOVERED", origin="controller", stage="government", packet_id=packet_id,
            actor="Government", contact=record.metadata.sender,
            details={"message_key_fp": key_fp},
        )
        collector.record(
            "GOVERNMENT_DECRYPT_ATTEMPTED", origin="controller", stage="government", packet_id=packet_id,
            actor="Government", contact=record.metadata.sender,
            details={"message_key_fp": key_fp, "iv": BytesView.from_bytes(header["receiver_iv"]).to_dict(),
                     "aad_sha256": hashlib.sha256(str(header).encode("utf-8")).hexdigest(),
                     "ciphertext": CipherPairView(BytesView.from_bytes(body[0]), BytesView.from_bytes(body[1])).to_dict()},
        )
        try:
            plaintext = decrypt_with_gcm(message_key, body, header["receiver_iv"], str(header))
        except (ValueError, TypeError, IndexError) as error:
            return EngineAdapter._government_rejection(collector, record, "body", error, key_fp)
        collector.record(
            "GOVERNMENT_DECRYPTED", origin="controller", stage="government", packet_id=packet_id,
            actor="Government", contact=record.metadata.sender,
            details={"message_key_fp": key_fp, "plaintext_length": len(plaintext.encode("utf-8"))},
        )
        return plaintext, key_fp, None

    @staticmethod
    def _government_rejection(collector: TraceCollector, record: PacketRecord, step: str,
                              error: Exception, key_fp: str | None = None) -> tuple[None, str | None, str]:
        code = TraceCollector._error_code(type(error).__name__, str(error)) or "INVALID_PACKET_SHAPE"
        collector.record(
            "GOVERNMENT_ACCESS_REJECTED", origin="controller", stage="government",
            packet_id=record.metadata.packet_id, actor="Government", contact=record.metadata.sender,
            status="rejected", code=code, details={"error_code": code, "step": step},
        )
        return None, key_fp, code

    @staticmethod
    def _participants(sandbox: Sandbox, sender: str, recipient: str) -> None:
        if sender not in sandbox.participants or recipient not in sandbox.participants or sender == recipient:
            raise ProtocolRejected("INPUT_INVALID", "Select two distinct sandbox participants")

    @staticmethod
    def _check_observer(client: MessengerClient) -> None:
        if client.observation_failed:
            raise MonitorFailure("The protocol trace collector failed")

    @staticmethod
    def _flip(value: bytes) -> bytes:
        if not value:
            return b"\x01"
        return bytes([value[0] ^ 1]) + value[1:]
