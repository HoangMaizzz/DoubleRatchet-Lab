"""Bounded local storage and encrypted Redis REST storage for sessions."""

from __future__ import annotations

import base64
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

from Crypto.Cipher import AES

from messenger import MessengerClient

from .engine import MAX_MESSAGES, MAX_PACKETS, MAX_PLAINTEXT_BYTES, MAX_QUEUE, PARTICIPANTS, PacketRecord, Sandbox
from .schemas import PacketMetadata


SESSION_TTL_SECONDS = 60 * 60
MAX_LOCAL_SESSIONS = 128
MAX_SESSION_BYTES = 4 * 1024 * 1024
MAX_ACTIONS = 200
MAX_PUBLIC_CREATIONS_PER_HOUR = 20


@dataclass
class SessionRecord:
    session_id: str
    owner_hash: str
    created_at: float
    expires_at: float
    revision: int
    sandbox: Sandbox
    recent_actions: list[dict[str, Any]] = field(default_factory=list)
    action_times: list[float] = field(default_factory=list)
    used_action_ids: list[str] = field(default_factory=list)


class SessionStore(Protocol):
    def reserve_creation(self) -> bool: ...
    def create(self, record: SessionRecord) -> bool: ...
    def get(self, session_id: str) -> SessionRecord | None: ...
    def compare_and_swap(self, record: SessionRecord, expected_revision: int) -> bool: ...
    def delete(self, session_id: str) -> None: ...


class InMemorySessionStore:
    """Process-local development store with a hard session-count bound."""

    def __init__(self, maximum: int = MAX_LOCAL_SESSIONS) -> None:
        self.maximum = maximum
        self._records: dict[str, SessionRecord] = {}
        self._lock = threading.RLock()

    def reserve_creation(self) -> bool:
        with self._lock:
            self._prune()
            return len(self._records) < self.maximum

    def create(self, record: SessionRecord) -> bool:
        with self._lock:
            self._prune()
            if record.session_id in self._records or len(self._records) >= self.maximum:
                return False
            encode_session(record)
            self._records[record.session_id] = record
            return True

    def get(self, session_id: str) -> SessionRecord | None:
        with self._lock:
            record = self._records.get(session_id)
            if record and record.expires_at <= time.time():
                self._records.pop(session_id, None)
                return None
            return record

    def compare_and_swap(self, record: SessionRecord, expected_revision: int) -> bool:
        with self._lock:
            current = self._records.get(record.session_id)
            if (current is None or current.expires_at <= time.time()
                    or current.revision != expected_revision or record.revision != expected_revision + 1
                    or record.expires_at != current.expires_at or record.owner_hash != current.owner_hash):
                return False
            encode_session(record)
            self._records[record.session_id] = record
            return True

    def delete(self, session_id: str) -> None:
        with self._lock:
            self._records.pop(session_id, None)

    def _prune(self) -> None:
        now = time.time()
        for key in [key for key, record in self._records.items() if record.expires_at <= now]:
            self._records.pop(key, None)


def _pack(value: Any, depth: int = 0) -> Any:
    if depth > 32:
        raise ValueError("Session state is too deeply nested")
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, bytes):
        return {"$type": "bytes", "value": base64.b64encode(value).decode("ascii")}
    if isinstance(value, tuple):
        return {"$type": "tuple", "value": [_pack(item, depth + 1) for item in value]}
    if isinstance(value, list):
        return [_pack(item, depth + 1) for item in value]
    if isinstance(value, dict):
        if len(value) > 1024:
            raise ValueError("Session mapping is too large")
        return {
            "$type": "dict",
            "value": [[_pack(key, depth + 1), _pack(item, depth + 1)] for key, item in value.items()],
        }
    raise TypeError(f"Unsupported internal session type: {type(value).__name__}")


def _unpack(value: Any, depth: int = 0) -> Any:
    if depth > 32:
        raise ValueError("Stored state is too deeply nested")
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, list):
        if len(value) > 4096:
            raise ValueError("Stored list is too large")
        return [_unpack(item, depth + 1) for item in value]
    if not isinstance(value, dict) or set(value) != {"$type", "value"}:
        raise ValueError("Invalid stored state object")
    kind = value["$type"]
    items = value["value"]
    if kind == "bytes" and isinstance(items, str):
        decoded = base64.b64decode(items, validate=True)
        if len(decoded) > MAX_SESSION_BYTES:
            raise ValueError("Stored byte value is too large")
        return decoded
    if kind == "tuple" and isinstance(items, list):
        if len(items) > 4096:
            raise ValueError("Stored tuple is too large")
        return tuple(_unpack(item, depth + 1) for item in items)
    if kind == "dict" and isinstance(items, list):
        if len(items) > 1024:
            raise ValueError("Stored mapping is too large")
        result = {}
        for pair in items:
            if not isinstance(pair, list) or len(pair) != 2:
                raise ValueError("Invalid stored mapping entry")
            key, item = _unpack(pair[0], depth + 1), _unpack(pair[1], depth + 1)
            if not isinstance(key, (str, int, tuple)) or key in result:
                raise ValueError("Invalid or duplicate stored mapping key")
            result[key] = item
        return result
    raise ValueError("Unsupported stored state type")


def encode_session(record: SessionRecord) -> bytes:
    sandbox = record.sandbox
    data = {
        "version": 2,
        "session_id": record.session_id,
        "owner_hash": record.owner_hash,
        "created_at": record.created_at,
        "expires_at": record.expires_at,
        "revision": record.revision,
        "recent_actions": record.recent_actions,
        "action_times": record.action_times,
        "used_action_ids": record.used_action_ids,
        # Only the actual engine representation needs tagged JSON. Public
        # action results already contain JSON primitives and can be kept
        # compact without wrapping every trace dictionary in a pair list.
        "sandbox": _pack({
            "sandbox_id": sandbox.sandbox_id,
            "fingerprint_key": sandbox.fingerprint_key,
            "ca_keys": sandbox.ca_keys,
            "gov_keys": sandbox.gov_keys,
            "certificates": sandbox.certificates,
            "signatures": sandbox.signatures,
            "participants": {
                name: {
                    "ca_public_key": client.ca_public_key,
                    "gov_public_key": client.gov_public_key,
                    "identity_keys": client._identity_keys,
                    "username": client._username,
                    "certs": client.certs,
                    "conns": client.conns,
                }
                for name, client in sandbox.participants.items()
            },
            "packets": {
                packet_id: {
                    "metadata": packet.metadata.to_dict(),
                    "packet": packet.packet,
                    "status": packet.status,
                    "held": packet.held,
                    "attempts": packet.attempts,
                    "ever_delivered": packet.ever_delivered,
                }
                for packet_id, packet in sandbox.packets.items()
            },
            "queue": sandbox.queue,
            # Encode text as UTF-8 bytes inside the tagged codec. This avoids
            # sixfold JSON escaping of control characters in retained text.
            "messages": [{**message, "text": message["text"].encode("utf-8")} for message in sandbox.messages],
            "next_packet_number": sandbox.next_packet_number,
        }),
    }
    _validate_record(record)
    encoded = json.dumps(data, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_SESSION_BYTES:
        raise ValueError("Session exceeds storage size limit")
    return encoded


def decode_session(data: bytes) -> SessionRecord:
    if not isinstance(data, bytes) or len(data) > MAX_SESSION_BYTES:
        raise ValueError("Invalid stored session size")
    decoded = json.loads(data.decode("utf-8"))
    if not isinstance(decoded, dict) or decoded.get("version") != 2:
        raise ValueError("Unsupported stored session version")
    raw = _unpack(decoded["sandbox"])
    participants = {}
    for name, row in raw["participants"].items():
        client = MessengerClient(row["ca_public_key"], row["gov_public_key"])
        client._identity_keys = row["identity_keys"]
        client._username = row["username"]
        client.certs = row["certs"]
        client.conns = row["conns"]
        participants[name] = client
    packets = {}
    for packet_id, row in raw["packets"].items():
        md = row["metadata"]
        metadata = PacketMetadata(
            packet_id=md["packet_id"], sandbox_id=md["sandbox_id"],
            created_action_id=md["created_action_id"], sender=md["sender"],
            recipient=md["recipient"], variant=md["variant"],
            original_packet_id=md["original_packet_id"],
        )
        packet = row["packet"]
        if not isinstance(packet, tuple) or len(packet) != 2 or not isinstance(packet[0], dict):
            raise ValueError("Invalid stored packet structure")
        packets[packet_id] = PacketRecord(metadata, packet, row["status"], row["held"], row["attempts"], row["ever_delivered"])
    sandbox = Sandbox(
        sandbox_id=raw["sandbox_id"], fingerprint_key=raw["fingerprint_key"],
        ca_keys=raw["ca_keys"], gov_keys=raw["gov_keys"], participants=participants,
        certificates=raw["certificates"], signatures=raw["signatures"], packets=packets,
        queue=raw["queue"],
        messages=[{**message, "text": message["text"].decode("utf-8")} for message in raw["messages"]],
        next_packet_number=raw["next_packet_number"],
    )
    record = SessionRecord(
        session_id=decoded["session_id"], owner_hash=decoded["owner_hash"],
        created_at=decoded["created_at"], expires_at=decoded["expires_at"],
        revision=decoded["revision"], sandbox=sandbox, recent_actions=decoded["recent_actions"],
        action_times=decoded["action_times"],
        used_action_ids=decoded["used_action_ids"],
    )
    _validate_record(record)
    return record


def _validate_record(record: SessionRecord) -> None:
    """Check structural and resource invariants before publishing or using state."""
    if (not re.fullmatch(r"ses_[0-9a-f]{32}", record.session_id)
            or not re.fullmatch(r"[0-9a-f]{64}", record.owner_hash)
            or type(record.revision) is not int or record.revision < 1
            or not math.isfinite(record.created_at) or not math.isfinite(record.expires_at)
            or not record.created_at < record.expires_at <= record.created_at + SESSION_TTL_SECONDS):
        raise ValueError("Invalid session record")
    if (len(record.recent_actions) > 2 or len(record.action_times) > MAX_ACTIONS
            or len(record.used_action_ids) > MAX_ACTIONS + 1
            or len(set(record.used_action_ids)) != len(record.used_action_ids)
            or any(not re.fullmatch(r"act_[0-9a-f]{32}", key) for key in record.used_action_ids)
            or any(not math.isfinite(stamp) for stamp in record.action_times)):
        raise ValueError("Invalid action history")
    for item in record.recent_actions:
        if (set(item) != {"action_id", "request_hash", "response"}
                or item["action_id"] not in record.used_action_ids
                or item["response"]["action_id"] != item["action_id"]
                or item["response"]["sandbox_id"] != record.sandbox.sandbox_id
                or item["response"]["revision_after"] > record.revision
                or item["response"]["trace"]["status"] != "complete"):
            raise ValueError("Invalid retained action")
    sandbox = record.sandbox
    if (not re.fullmatch(r"sbx_[0-9a-f]{32}", sandbox.sandbox_id)
            or not isinstance(sandbox.fingerprint_key, bytes) or len(sandbox.fingerprint_key) != 32
            or set(sandbox.participants) != set(PARTICIPANTS)
            or set(sandbox.certificates) != set(PARTICIPANTS)
            or set(sandbox.signatures) != set(PARTICIPANTS)
            or len(sandbox.packets) > MAX_PACKETS or len(sandbox.queue) > MAX_QUEUE
            or len(set(sandbox.queue)) != len(sandbox.queue)
            or len(sandbox.messages) > MAX_MESSAGES):
        raise ValueError("Invalid sandbox record")
    for pair in (sandbox.ca_keys, sandbox.gov_keys):
        _validate_key_pair(pair)
    for name, client in sandbox.participants.items():
        _validate_key_pair(client._identity_keys)
        if (client._username != name or client.ca_public_key != sandbox.ca_keys["public"]
                or client.gov_public_key != sandbox.gov_keys["public"]
                or sandbox.certificates[name] != {"username": name, "public": client._identity_keys["public"]}
                or set(client.certs) != set(PARTICIPANTS) - {name}
                or any(cert != sandbox.certificates[contact] for contact, cert in client.certs.items())
                or not isinstance(sandbox.signatures[name], bytes)
                or not set(client.conns) <= set(client.certs)):
            raise ValueError("Invalid participant record")
        for state in client.conns.values():
            _validate_connection(state)
    queued = set(sandbox.queue)
    if not queued <= set(sandbox.packets):
        raise ValueError("Unknown packet in stored queue")
    for packet_id, record_packet in sandbox.packets.items():
        md = record_packet.metadata
        if (md.packet_id != packet_id or md.sandbox_id != sandbox.sandbox_id
                or md.sender not in PARTICIPANTS or md.recipient not in PARTICIPANTS or md.sender == md.recipient
                or record_packet.status not in {"queued", "held", "delivered", "rejected", "dropped", "superseded"}
                or type(record_packet.held) is not bool or type(record_packet.ever_delivered) is not bool
                or type(record_packet.attempts) is not int or not 0 <= record_packet.attempts <= MAX_ACTIONS
                or (packet_id in queued) != (record_packet.status in {"queued", "held"})
                or record_packet.held != (record_packet.status == "held")
                or (md.variant == "original") != (md.original_packet_id is None)):
            raise ValueError("Invalid stored packet metadata")
        if md.original_packet_id:
            original = sandbox.packets.get(md.original_packet_id)
            if original is None or original.metadata.variant != "original":
                raise ValueError("Missing canonical original packet")
        header, body = record_packet.packet
        MessengerClient._validate_header(header)
        if (list(header) != ["dh", "n", "pn", "receiver_iv", "v_gov", "c_gov", "iv_gov"]
                or not isinstance(body, tuple) or len(body) != 2
                or any(not isinstance(part, bytes) for part in body)
                or len(body[0]) > MAX_PLAINTEXT_BYTES or len(body[1]) != 16):
            raise ValueError("Invalid stored packet body")
    for message in sandbox.messages:
        if (set(message) != {"packet_id", "sender", "recipient", "text", "direction"}
                or message["packet_id"] not in sandbox.packets or message["sender"] not in PARTICIPANTS
                or message["recipient"] not in PARTICIPANTS or message["direction"] not in {"outgoing", "incoming"}
                or not isinstance(message["text"], str) or len(message["text"].encode("utf-8")) > MAX_PLAINTEXT_BYTES):
            raise ValueError("Invalid stored message")


def _validate_key_pair(pair: dict[str, bytes]) -> None:
    if (not isinstance(pair, dict) or set(pair) != {"public", "private"}
            or any(not isinstance(value, bytes) or not 1 <= len(value) <= 512 for value in pair.values())):
        raise ValueError("Invalid stored key pair")


def _validate_connection(state: dict) -> None:
    if set(state) != {"root", "local", "peer", "send_chain", "recv_chain", "ns", "nr", "pn", "skipped"}:
        raise ValueError("Invalid stored connection")
    _validate_key_pair(state["local"])
    for key in ("root", "send_chain", "recv_chain"):
        value = state[key]
        if (value is not None or key == "root") and (not isinstance(value, bytes) or len(value) != 32):
            raise ValueError("Invalid stored chain or root")
    if state["peer"] is not None and (not isinstance(state["peer"], bytes) or not 1 <= len(state["peer"]) <= 256):
        raise ValueError("Invalid stored peer")
    if any(type(state[key]) is not int or not 0 <= state[key] <= 2**64 for key in ("ns", "nr", "pn")):
        raise ValueError("Invalid stored counter")
    if not isinstance(state["skipped"], dict) or len(state["skipped"]) > MessengerClient.MAX_SKIPPED:
        raise ValueError("Invalid stored skipped-key cache")
    for (dh, n), key in state["skipped"].items():
        if (not isinstance(dh, bytes) or not 1 <= len(dh) <= 256 or type(n) is not int or not 0 <= n < 2**64
                or not isinstance(key, bytes) or len(key) != 32):
            raise ValueError("Invalid stored skipped key")


class RedisRestSessionStore:
    """Upstash/Redis REST adapter storing AES-GCM encrypted session records."""

    def __init__(self, endpoint: str, token: str, encryption_key: bytes, namespace: str = "preview") -> None:
        if len(encryption_key) != 32:
            raise ValueError("Hosted session encryption key must be 32 bytes")
        if namespace not in {"preview", "production"}:
            raise ValueError("Invalid hosted session storage namespace")
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment):
            raise ValueError("Hosted session store must use an HTTPS URL without embedded credentials")
        self.endpoint = endpoint.rstrip("/")
        self.token = token
        self.encryption_key = encryption_key
        self.session_prefix = "dro:production:session:" if namespace == "production" else "dro:session:"

    def reserve_creation(self) -> bool:
        # A shared fixed-window admission limit keeps unauthenticated session
        # creation bounded across independent instances and both environments. With fixed one-hour
        # session expiry, at most two adjacent windows can have live records.
        hour = int(time.time()) // SESSION_TTL_SECONDS
        script = (
            "local n=tonumber(redis.call('GET',KEYS[1]) or '0'); "
            "if n>=tonumber(ARGV[1]) then return 0 end; "
            "redis.call('INCR',KEYS[1]); redis.call('EXPIRE',KEYS[1],ARGV[2]); return 1"
        )
        return self._command(["EVAL", script, "1", f"dro:creation:{hour}",
                              str(MAX_PUBLIC_CREATIONS_PER_HOUR), str(SESSION_TTL_SECONDS * 2)]) == 1

    @classmethod
    def from_environment(cls) -> "RedisRestSessionStore":
        endpoint = os.environ.get("UPSTASH_REDIS_REST_URL", "")
        token = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "")
        key_text = os.environ.get("SESSION_ENCRYPTION_KEY", "")
        namespace = os.environ.get("SESSION_STORAGE_NAMESPACE", "preview")
        environment = os.environ.get("VERCEL_ENV")
        if environment in {"production", "preview"} and namespace != environment:
            raise RuntimeError("Session storage namespace must match the deployment environment")
        if not endpoint or not token or not key_text:
            raise RuntimeError("Public mode requires Redis REST credentials and SESSION_ENCRYPTION_KEY")
        try:
            key = base64.b64decode(key_text, validate=True)
        except Exception as error:
            raise RuntimeError("SESSION_ENCRYPTION_KEY must be Base64 for exactly 32 bytes") from error
        return cls(endpoint, token, key, namespace)

    def create(self, record: SessionRecord) -> bool:
        payload = self._seal(record)
        ttl = math.ceil(record.expires_at - time.time())
        if ttl <= 0:
            return False
        response = self._command(["SET", self._key(record.session_id), payload, "NX", "EX", str(ttl)])
        return response == "OK"

    def get(self, session_id: str) -> SessionRecord | None:
        response = self._command(["GET", self._key(session_id)])
        if response is None:
            return None
        if not isinstance(response, str):
            raise RuntimeError("Hosted store returned an invalid record")
        record = self._open(session_id, response)
        return record if record.expires_at > time.time() else None

    def compare_and_swap(self, record: SessionRecord, expected_revision: int) -> bool:
        if record.revision != expected_revision + 1:
            return False
        ttl = math.ceil(record.expires_at - time.time())
        if ttl <= 0:
            return False
        payload = self._seal(record)
        script = (
            "local v=redis.call('GET',KEYS[1]); if not v then return 0 end; "
            "local d=cjson.decode(v); if tonumber(d.revision)~=tonumber(ARGV[1]) then return -1 end; "
            "local new=cjson.decode(ARGV[2]); if new.revision~=d.revision+1 or new.expires_at~=d.expires_at then return -1 end; "
            "redis.call('SET',KEYS[1],ARGV[2],'EX',ARGV[3]); return 1"
        )
        result = self._command(["EVAL", script, "1", self._key(record.session_id), str(expected_revision), payload, str(ttl)])
        return result == 1

    def delete(self, session_id: str) -> None:
        self._command(["DEL", self._key(session_id)])

    def _seal(self, record: SessionRecord) -> str:
        plaintext = encode_session(record)
        cipher = AES.new(self.encryption_key, AES.MODE_GCM)
        expiry = int(record.expires_at)
        aad = f"double-ratchet-observatory:v2:{record.session_id}:{record.revision}:{expiry}".encode("ascii")
        cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return json.dumps({
            "version": 2,
            "revision": record.revision,
            "expires_at": expiry,
            "nonce": base64.b64encode(cipher.nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "tag": base64.b64encode(tag).decode("ascii"),
        }, separators=(",", ":"))

    def _open(self, session_id: str, value: str) -> SessionRecord:
        envelope = json.loads(value)
        if (set(envelope) != {"version", "revision", "expires_at", "nonce", "ciphertext", "tag"}
                or envelope["version"] != 2 or type(envelope["revision"]) is not int
                or type(envelope["expires_at"]) is not int):
            raise RuntimeError("Invalid hosted session envelope")
        nonce = base64.b64decode(envelope["nonce"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
        tag = base64.b64decode(envelope["tag"], validate=True)
        if len(ciphertext) > MAX_SESSION_BYTES or len(nonce) != 16 or len(tag) != 16:
            raise RuntimeError("Hosted session record exceeds its bound")
        cipher = AES.new(self.encryption_key, AES.MODE_GCM, nonce=nonce)
        aad = f"double-ratchet-observatory:v2:{session_id}:{envelope['revision']}:{envelope['expires_at']}".encode("ascii")
        cipher.update(aad)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        record = decode_session(plaintext)
        if (record.session_id != session_id or record.revision != envelope["revision"]
                or int(record.expires_at) != envelope["expires_at"]):
            raise RuntimeError("Hosted session identity or revision mismatch")
        return record

    def _command(self, command: list[str]) -> Any:
        req = urllib.request.Request(
            self.endpoint,
            data=json.dumps(command, separators=(",", ":")).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            opener = urllib.request.build_opener(_NoRedirect())
            with opener.open(req, timeout=10) as response:
                # A JSON string containing a Base64 envelope expands beyond
                # the encrypted session cap; bound the full HTTP response
                # without cutting off a valid record.
                limit = MAX_SESSION_BYTES * 2
                raw = response.read(limit + 1)
                if len(raw) > limit:
                    raise RuntimeError("Hosted store response exceeds its bound")
                envelope = json.loads(raw.decode("utf-8"))
        except (urllib.error.URLError, TimeoutError) as error:
            raise RuntimeError("Hosted session store is unavailable") from error
        if not isinstance(envelope, dict) or "error" in envelope or "result" not in envelope:
            raise RuntimeError("Hosted session store rejected an operation")
        return envelope.get("result")

    def _key(self, session_id: str) -> str:
        return f"{self.session_prefix}{session_id}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
