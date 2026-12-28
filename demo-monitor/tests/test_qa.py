"""QA01 acceptance, security, concurrency and worst-case size regressions."""

from __future__ import annotations

import base64
import copy
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import fakeredis
from fastapi.testclient import TestClient

from backend import api
from backend.controller import ActionIdConflict, DemoController, RateLimited, RevisionConflict, SessionExpired, StorageFailure
from backend.engine import MonitorFailure, ProtocolRejected
from backend.storage import (
    InMemorySessionStore, MAX_ACTIONS, MAX_PUBLIC_CREATIONS_PER_HOUR, MAX_SESSION_BYTES,
    RedisRestSessionStore, decode_session, encode_session,
)
from backend.trace import TraceCollector


def aid():
    return "act_" + uuid.uuid4().hex


def events(action, event_type):
    return [event for event in action["trace"]["events"] if event["type"] == event_type]


def snapshot(action, ref):
    row = next(item for item in action["trace"]["snapshots"] if item["snapshot_id"] == ref)
    row = copy.deepcopy(row)
    if row["connection"] is not None:
        connection = row["connection"]
        connection["skipped"] = [action["trace"]["skipped_entries"][index] for index in connection.pop("skipped_refs")]
    return row


def connection(action, event, side="after"):
    return snapshot(action, event[f"{side}_snapshot_id"])["connection"]


def header(packet, name):
    return next(field["value"] for field in packet["header_fields"] if field["name"] == name)


def compact_size(value):
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


class ScenarioAcceptanceTests(unittest.TestCase):
    def test_all_scenario_invariants_over_http(self):
        with patch.object(api, "controller", DemoController(InMemorySessionStore())):
            client = TestClient(api.app)
            created = client.post("/api/sessions", json={}).json()
            revision = created["session"]["revision"]
            last_authority = created["session"]["authorities"]["ca_public_fp"]
            for number in range(1, 15):
                scenario_id = f"S{number:02d}"
                with self.subTest(scenario=scenario_id):
                    response = client.post(f"/api/scenarios/{scenario_id}/run", json={"expected_revision": revision, "action_id": aid()})
                    self.assertEqual(response.status_code, 200)
                    action = response.json()
                    self.assertEqual(action["status"], "ok")
                    self.assertEqual(action["trace"]["status"], "complete")
                    self.assertEqual(len(response.content), compact_size(action))
                    self.assertLessEqual(len(response.content), DemoController.ACTION_RESPONSE_LIMIT)
                    print(f"QA01 {scenario_id}: {len(action['trace']['events'])} events, {len(response.content)} response bytes")
                    revision = action["revision_after"]
                    view = client.get("/api/session").json()
                    self.assertNotEqual(last_authority, view["authorities"]["ca_public_fp"])
                    last_authority = view["authorities"]["ca_public_fp"]
                    self.assertEqual([event["seq"] for event in action["trace"]["events"]], list(range(1, len(action["trace"]["events"]) + 1)))
                    self.assertTrue(all("network.py" not in event["source"]["anchor"] for event in action["trace"]["events"]))
                    for event in action["trace"]["events"]:
                        for ref in (event["before_snapshot_id"], event["after_snapshot_id"]):
                            if ref:
                                row = snapshot(action, ref)
                                self.assertEqual((row["actor"], row["contact"]), (event["actor"], event["contact"]))
                    packets = action["packet_views"]
                    outcomes = action["result"]["outcomes"]
                    if number == 1:
                        self.assertEqual(len(events(action, "CONTACT_SAVED")), 12)
                        verifies = events(action, "CERTIFICATE_VERIFICATION")
                        self.assertEqual(sum(bool(item["details"]["verified"]) for item in verifies), 12)
                        self.assertEqual(verifies[-1]["error"]["code"], "CERT_INVALID_SIGNATURE")
                        self.assertEqual(outcomes, ["CERT_INVALID_SIGNATURE"])
                    elif number == 2:
                        self.assertEqual(len(events(action, "INITIAL_ROOT_DERIVED")), 2)
                        roots = events(action, "INITIAL_ROOT_DERIVED")
                        self.assertEqual(roots[0]["details"]["root_key_fp"], roots[1]["details"]["root_key_fp"])
                        self.assertEqual(view["messages"][-1]["text"], "First authenticated message")
                    elif number == 3:
                        self.assertNotEqual(outcomes[0], outcomes[1])
                        self.assertNotEqual(header(packets[0], "receiver_iv"), header(packets[1], "receiver_iv"))
                        self.assertNotEqual(packets[0]["body"]["ciphertext"], packets[1]["body"]["ciphertext"])
                        self.assertEqual([row["text"] for row in view["messages"] if row["direction"] == "incoming"], ["Same text, new key"] * 2)
                    elif number == 4:
                        self.assertEqual([(header(p, "n"), header(p, "pn")) for p in packets], [(0, 0), (1, 0), (0, 0), (0, 2), (0, 1)])
                        for ratchet in events(action, "DH_RATCHET_EXECUTED"):
                            root_steps = [item for item in events(action, "ROOT_KEY_UPDATED")
                                          if item["packet_id"] == ratchet["packet_id"] and item["actor"] == ratchet["actor"] and item["stage"] == "receive"]
                            self.assertEqual([item["details"]["step"] for item in root_steps], ["receive", "new_send"])
                            self.assertEqual(root_steps[0]["details"]["new_root_fp"], root_steps[1]["details"]["previous_root_fp"])
                            self.assertNotEqual(connection(action, root_steps[0])["local_public_fp"], connection(action, root_steps[1])["local_public_fp"])
                    elif number == 5:
                        self.assertEqual([header(p, "n") for p in packets], [0, 1, 2])
                        self.assertTrue(all(header(p, "dh") == header(packets[0], "dh") for p in packets))
                        self.assertEqual(len(view["queue"]), 3)
                        self.assertEqual(len(events(action, "STATE_COMMITTED")), 3)
                    elif number == 6:
                        commits = [item for item in events(action, "STATE_COMMITTED") if item["actor"] == "Bob"]
                        self.assertEqual([item["packet_id"] for item in commits], [packets[i]["metadata"]["packet_id"] for i in (2, 0, 1)])
                        self.assertEqual([len(connection(action, item)["skipped"]) for item in commits], [2, 1, 0])
                        self.assertEqual([connection(action, item)["nr"] for item in commits], ["3"] * 3)
                    elif number == 7:
                        late = packets[1]["metadata"]["packet_id"]
                        cached = [item for item in events(action, "SKIPPED_KEY_CONSUMED") if item["packet_id"] == late]
                        self.assertEqual(len(cached), 1)
                        store = next(item for item in events(action, "SKIPPED_KEY_STORED") if item["details"]["message_key_fp"] == cached[0]["details"]["message_key_fp"])
                        self.assertEqual(store["details"]["entry_dh_fp"], cached[0]["details"]["entry_dh_fp"])
                        self.assertTrue(any(item["packet_id"] == late and item["details"]["key_source"] == "cached" for item in events(action, "DECRYPT_ATTEMPTED")))
                    elif number == 8:
                        self.assertEqual(outcomes, ["AUTHENTICATION_FAILED"])
                        discarded = events(action, "CANDIDATE_DISCARDED")[0]
                        self.assertIsNone(connection(action, discarded))
                        self.assertEqual(snapshot(action, discarded["after_snapshot_id"])["scope"], "committed")
                        self.assertEqual(view["messages"][-1]["text"], "Retry the original")
                    elif number == 9:
                        self.assertEqual(outcomes, ["COUNTER_BEHIND"])
                        self.assertEqual(events(action, "SKIP_RANGE_REJECTED")[0]["error"]["code"], "COUNTER_BEHIND")
                        self.assertEqual(len(events(action, "AUTHENTICATION_FAILED")), 0)
                        discarded = events(action, "CANDIDATE_DISCARDED")[0]
                        original = next(item for item in events(action, "STATE_COMMITTED") if item["actor"] == "Bob")
                        self.assertEqual(connection(action, discarded), connection(action, original))
                    elif number == 10:
                        discarded = events(action, "CANDIDATE_DISCARDED")[0]
                        before, after = connection(action, discarded, "before"), connection(action, discarded)
                        self.assertEqual(len(before["skipped"]), 1)
                        self.assertEqual(len(after["skipped"]), 2)
                        consumes = events(action, "SKIPPED_KEY_CONSUMED")
                        self.assertEqual(consumes[0]["details"]["message_key_fp"], consumes[1]["details"]["message_key_fp"])
                        for item in consumes:
                            self.assertEqual(connection(action, item, "before")["nr"], connection(action, item)["nr"])
                    elif number == 11:
                        rejected = events(action, "SKIP_RANGE_REJECTED")[0]
                        self.assertEqual(rejected["status"], "rejected")
                        self.assertEqual(rejected["error"]["code"], "SKIP_LIMIT_EXCEEDED")
                        self.assertEqual(rejected["details"]["gap"], "33")
                        for row in action["trace"]["snapshots"]:
                            if row["connection"]:
                                self.assertLessEqual(len(row["connection"]["skipped_refs"]), 32)
                        for eviction in events(action, "SKIPPED_KEY_EVICTED"):
                            previous = connection(action, eviction, "before")["skipped"]
                            self.assertEqual(previous[0]["message_key_fp"], eviction["details"]["message_key_fp"])
                            self.assertEqual(len(connection(action, eviction)["skipped"]), 31)
                    elif number == 12:
                        alice = next(item for item in view["participants"] if item["name"] == "Alice")
                        by_contact = {item["contact"]: item["connection"] for item in alice["connections"]}
                        self.assertEqual(set(by_contact), {"Bob", "Claire"})
                        self.assertNotEqual(by_contact["Bob"]["root_fp"], by_contact["Claire"]["root_fp"])
                        self.assertEqual(len(events(action, "CANDIDATE_DISCARDED")), 1)
                        self.assertEqual(events(action, "CANDIDATE_DISCARDED")[0]["actor"], "Claire")
                        self.assertIsNone(connection(action, events(action, "CANDIDATE_DISCARDED")[0]))
                    elif number == 13:
                        sent = next(item["details"]["message_key_fp"] for item in events(action, "MESSAGE_KEY_DERIVED") if item["stage"] == "send")
                        self.assertEqual(sent, events(action, "DECRYPT_ATTEMPTED")[0]["details"]["message_key_fp"])
                        self.assertEqual(sent, events(action, "GOVERNMENT_KEY_RECOVERED")[0]["details"]["message_key_fp"])
                        self.assertEqual(outcomes, [sent, "Synthetic lab escrow"])
                        self.assertEqual(events(action, "GOVERNMENT_DECRYPTED")[0]["actor"], "Government")
                    elif number == 14:
                        commits = {item["actor"]: connection(action, item) for item in events(action, "STATE_COMMITTED")}
                        self.assertEqual(len(events(action, "RECEIVE_REJECTED")), 2)
                        for discarded in events(action, "CANDIDATE_DISCARDED"):
                            self.assertEqual(connection(action, discarded), commits[discarded["actor"]])


class TransactionAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.store = InMemorySessionStore()
        self.controller = DemoController(self.store)
        self.cookie, self.created = self.controller.create_session()
        self.revision = 1

    def call(self, method, **kwargs):
        result = method(self.cookie, expected_revision=self.revision, action_id=aid(), **kwargs)
        self.revision = result["revision_after"]
        return result

    def send(self, text="synthetic message", sender="Alice", recipient="Bob", automatic=False):
        return self.call(self.controller.send, sender=sender, recipient=recipient, plaintext=text, automatic=automatic)

    def test_every_published_action_cas_and_reset_invalidation(self):
        sent_id = aid()
        first = self.controller.send(self.cookie, expected_revision=1, action_id=sent_id, sender="Alice", recipient="Bob", plaintext="one", automatic=False)
        self.revision = first["revision_after"]
        packet_id = first["result"]["packet_id"]
        gov_id = aid()
        before = self.controller.session(self.cookie)
        escrow = self.controller.government_access(self.cookie, expected_revision=self.revision, action_id=gov_id, packet_id=packet_id)
        self.assertEqual(escrow["state_effect"], "unchanged")
        self.assertEqual(escrow["revision_after"], self.revision + 1)
        self.assertEqual(escrow, self.controller.government_access(self.cookie, expected_revision=self.revision, action_id=gov_id, packet_id=packet_id))
        self.revision = escrow["revision_after"]
        self.assertEqual(self.controller.session(self.cookie).expires_at, before.expires_at)
        reset_id = aid()
        reset = self.controller.reset(self.cookie, self.revision, reset_id)
        self.assertEqual(reset, self.controller.reset(self.cookie, self.revision, reset_id))
        with self.assertRaises(ActionIdConflict):
            self.controller.send(self.cookie, expected_revision=reset["revision_after"], action_id=sent_id, sender="Alice", recipient="Bob", plaintext="one", automatic=False)
        with self.assertRaises(ProtocolRejected):
            self.controller.action_view(self.cookie, gov_id)
        with self.assertRaises(ProtocolRejected):
            self.controller.packet_view(self.cookie, packet_id)
        self.assertNotEqual(before.sandbox.fingerprint_key, self.controller.session(self.cookie).sandbox.fingerprint_key)

    def test_concurrent_same_revision_compare_and_swap(self):
        second = DemoController(self.store)
        barrier = threading.Barrier(2)
        original = self.store.compare_and_swap

        def concurrent(record, expected):
            barrier.wait(timeout=3)
            return original(record, expected)

        def send(controller, text):
            try:
                return controller.send(self.cookie, expected_revision=1, action_id=aid(),
                                       sender="Alice", recipient="Bob", plaintext=text, automatic=False)
            except RevisionConflict:
                return "conflict"

        with patch.object(self.store, "compare_and_swap", side_effect=concurrent):
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [future.result(timeout=10) for future in (pool.submit(send, self.controller, "one"), pool.submit(send, second, "two"))]
        self.assertEqual(sum(result == "conflict" for result in results), 1)
        self.assertEqual(self.controller.state(self.cookie)["packet_count"], 1)
        self.assertEqual(self.controller.state(self.cookie)["revision"], 2)

    def test_serialization_and_oversize_failures_do_not_publish(self):
        before = encode_session(self.controller.session(self.cookie))
        with patch("backend.storage.encode_session", side_effect=ValueError("synthetic codec failure")):
            with self.assertRaises(StorageFailure):
                self.send()
        self.assertTrue(encode_session(self.controller.session(self.cookie)) == before)
        with patch.object(TraceCollector, "finish", side_effect=ValueError("synthetic trace failure")):
            with self.assertRaises(MonitorFailure):
                self.send()
        self.assertTrue(encode_session(self.controller.session(self.cookie)) == before)
        with patch.object(self.controller, "ACTION_RESPONSE_LIMIT", 100):
            with self.assertRaises(MonitorFailure):
                self.send()
        self.assertTrue(encode_session(self.controller.session(self.cookie)) == before)

    def test_tamper_a_copy_retry_canonical_original_and_repeat_replay(self):
        packet = self.send()
        origin = packet["result"]["packet_id"]
        damaged = self.call(self.controller.network_action, action="tamper", packet_id=origin, field="tag")["result"]["packet_id"]
        changed = self.call(self.controller.network_action, action="tamper", packet_id=damaged, field="ciphertext")["result"]["packet_id"]
        self.assertEqual(self.controller.packet_view(self.cookie, changed)["packet"]["metadata"]["original_packet_id"], origin)
        rejected = self.call(self.controller.deliver, packet_id=changed)
        self.assertEqual(rejected["error"]["code"], "AUTHENTICATION_FAILED")
        self.assertEqual(self.call(self.controller.network_action, action="retry_original", packet_id=changed)["result"]["packet_id"], origin)
        self.assertEqual(self.call(self.controller.deliver, packet_id=origin)["status"], "ok")
        for _ in range(2):
            self.call(self.controller.network_action, action="replay", packet_id=origin)
            self.assertEqual(self.call(self.controller.deliver, packet_id=origin)["error"]["code"], "COUNTER_BEHIND")
        self.assertEqual(packet["packet_views"][0], self.controller.packet_view(self.cookie, origin)["packet"])

    def test_maximum_queue_and_worst_case_two_chain_skip_trace(self):
        def enqueue(text="queued"):
            return self.send(text)["result"]["packet_id"]

        def drop(ids):
            for packet_id in ids:
                self.call(self.controller.network_action, action="drop", packet_id=packet_id)

        first = [enqueue() for _ in range(33)]
        self.call(self.controller.deliver, packet_id=first[-1])
        # Retain 32 queued old packets, then add another 32 before crossing
        # the DH boundary. This reaches the configured queue bound.
        second = [enqueue() for _ in range(32)]
        self.assertEqual(len(self.controller.state(self.cookie)["queue"]), 64)
        before = encode_session(self.controller.session(self.cookie))
        with self.assertRaises(ProtocolRejected):
            enqueue()
        self.assertTrue(encode_session(self.controller.session(self.cookie)) == before)
        # All 64 originals are still retained when removed from transport.
        drop(first[:-1] + second)
        self.send("reply", sender="Bob", recipient="Alice", automatic=True)
        third = [enqueue("💬" * 1024 if index == 32 else "new") for index in range(33)]
        result = self.call(self.controller.deliver, packet_id=third[-1])
        self.assertEqual(len(events(result, "SKIPPED_KEY_STORED")), 64)
        self.assertEqual(len(events(result, "SKIPPED_KEY_EVICTED")), 64)
        self.assertEqual(result["result"]["received_plaintext"], "💬" * 1024)
        self.assertLessEqual(compact_size(result), self.controller.ACTION_RESPONSE_LIMIT)
        final = self.controller.session(self.cookie)
        self.assertEqual(len(final.sandbox.participants["Bob"].conns["Alice"]["skipped"]), 32)
        self.assertLessEqual(len(encode_session(final)), MAX_SESSION_BYTES)
        print(f"QA01 two-chain skip: {len(result['trace']['events'])} events, {compact_size(result)} action bytes, {len(encode_session(final))} record bytes")

    def test_full_retained_packet_count_and_action_ledger_with_escaped_text(self):
        # C0 control characters have up to sixfold JSON overhead. Verify that
        # the allowed UTF-8 byte bound works even in this worst case.
        text = "\x01" * 4096
        pairs = (("Alice", "Bob"), ("Alice", "Claire"), ("Dave", "Bob"), ("Dave", "Claire"))
        packets = []
        for index in range(128):
            sender, recipient = pairs[index % len(pairs)]
            result = self.send(text, sender, recipient, automatic=True)
            packets.append(result["result"]["packet_id"])
        view = self.controller.state(self.cookie)
        self.assertEqual(view["packet_count"], 128)
        self.assertEqual(len(view["packet_history"]), 128)
        self.assertEqual(view["message_count"], 256)
        self.assertEqual(len(view["messages"]), self.controller.MESSAGE_VIEW_LIMIT)
        self.assertLessEqual(compact_size(view), self.controller.STATE_RESPONSE_LIMIT)
        before = encode_session(self.controller.session(self.cookie))
        with self.assertRaises(ProtocolRejected):
            self.send()
        self.assertTrue(encode_session(self.controller.session(self.cookie)) == before)
        for _ in range(MAX_ACTIONS - 128):
            self.call(self.controller.government_access, packet_id=packets[-1])
        record = self.controller.session(self.cookie)
        self.assertEqual(len(record.used_action_ids), MAX_ACTIONS + 1)
        self.assertEqual(len(record.recent_actions), 2)
        encoded = encode_session(record)
        self.assertLessEqual(len(encoded), MAX_SESSION_BYTES)
        restored = decode_session(encoded)
        self.assertTrue(restored.sandbox.messages == record.sandbox.messages)
        remote = RedisRestSessionStore("https://redis.invalid", "test-token", secrets.token_bytes(32))
        envelope = remote._seal(record)
        self.assertLess(len(envelope.encode()), MAX_SESSION_BYTES * 2)
        self.assertTrue(remote._open(record.session_id, envelope).sandbox.packets.keys() == record.sandbox.packets.keys())
        print(f"QA01 retention: {len(view['packet_history'])} packets, {view['message_count']} transcript entries, "
              f"{compact_size(view)} state bytes, {len(encoded)} record bytes, {len(envelope.encode())} encrypted envelope bytes")
        with self.assertRaises(RateLimited):
            self.call(self.controller.government_access, packet_id=packets[0])

    def test_public_responses_do_not_contain_actual_secret_material(self):
        observed = set()
        fingerprint = TraceCollector.secret_fingerprint

        def capture(collector, value):
            observed.add(value)
            return fingerprint(collector, value)

        with patch.object(TraceCollector, "secret_fingerprint", capture):
            action = self.send("secret-correlation fixture", automatic=True)
            view = self.controller.state(self.cookie)
            gov = self.call(self.controller.government_access, packet_id=action["result"]["packet_id"])
        sandbox = self.controller.session(self.cookie).sandbox
        observed.update([sandbox.ca_keys["private"], sandbox.gov_keys["private"], sandbox.fingerprint_key])
        for client in sandbox.participants.values():
            observed.add(client._identity_keys["private"])
            for state in client.conns.values():
                observed.add(state["local"]["private"])
        public = json.dumps([self.created, action, view, gov])
        for secret in observed:
            for encoding in (secret.hex(), base64.b64encode(secret).decode("ascii"), str(secret), repr(secret)):
                self.assertTrue(encoding not in public, "A secret encoding was exposed")

    def test_stream_request_limit_normalized_error_origin_and_cookie_ownership(self):
        with patch.object(api, "controller", self.controller):
            client = TestClient(api.app)
            created = client.post("/api/sessions", json={})
            cookie = created.headers["set-cookie"].lower()
            self.assertIn("httponly", cookie)
            self.assertIn("samesite=strict", cookie)
            self.assertEqual(created.headers["cache-control"], "private, no-store")
            invalid = client.post("/api/actions/send", json={
                "expected_revision": "1", "action_id": aid(), "sender": "Alice", "recipient": "Bob",
                "plaintext": "do-not-echo-this-input", "automatic": False,
            })
            self.assertEqual(invalid.status_code, 422)
            self.assertNotIn("do-not-echo-this-input", invalid.text)
            cross_scheme = client.post("/api/session/reset", json={"expected_revision": 1, "action_id": aid()}, headers={"Origin": "https://testserver"})
            self.assertEqual(cross_scheme.status_code, 403)
            oversized = client.post("/api/sessions", content=(b"x" * 16000 for _ in range(4)))
            self.assertEqual(oversized.status_code, 413)
            other = TestClient(api.app)
            self.assertEqual(other.get("/api/session").status_code, 401)
            other.cookies.set(api.COOKIE_NAME, "ses_" + "a" * 32 + "." + "b" * 43)
            self.assertEqual(other.get("/api/session").status_code, 410)
            self.assertEqual(client.get("/api/session").json()["revision"], 1)
        for env in ({"APP_MODE": "typo"}, {"APP_MODE": "local", "VERCEL": "1"}, {"VERCEL": "1"}):
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaises(RuntimeError):
                    api._make_controller()

    def test_root_entrypoint_without_hosted_configuration_fails_closed(self):
        env = dict(os.environ)
        for name in ("APP_MODE", "VERCEL", "UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN", "SESSION_ENCRYPTION_KEY"):
            env.pop(name, None)
        result = subprocess.run([sys.executable, "-B", "-c", "import app"], env=env,
                                cwd=Path(__file__).resolve().parents[2], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Public mode requires Redis REST credentials", result.stderr)

    def test_redis_lua_contract_fixed_expiry_and_global_creation_admission(self):
        # Execute the adapter's actual Lua in an isolated Redis command
        # emulator, including cjson, TTL, NX, CAS and the creation limiter.
        server = fakeredis.FakeRedis(decode_responses=True)
        remote = RedisRestSessionStore("https://redis.invalid", "test-token", secrets.token_bytes(32))

        def gateway(command):
            result = server.execute_command(*command)
            return "OK" if command[0] == "SET" and result is True else result

        remote._command = gateway
        controller = DemoController(remote)
        cookie, _ = controller.create_session()
        initial = controller.session(cookie)
        sent = controller.send(cookie, expected_revision=1, action_id=aid(),
                               sender="Alice", recipient="Bob", plaintext="hosted synthetic", automatic=True)
        self.assertEqual(sent["status"], "ok")
        self.assertEqual(controller.session(cookie).expires_at, initial.expires_at)
        revision = sent["revision_after"]
        packet_id = sent["result"]["packet_id"]
        barrier = threading.Barrier(2)
        cas = remote.compare_and_swap

        def concurrent(record, expected):
            barrier.wait(timeout=3)
            return cas(record, expected)

        def read_escrow():
            try:
                return DemoController(remote).government_access(cookie, expected_revision=revision, action_id=aid(), packet_id=packet_id)
            except RevisionConflict:
                return None

        with patch.object(remote, "compare_and_swap", side_effect=concurrent):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(read_escrow), pool.submit(read_escrow)]
                competing = [future.result(timeout=10) for future in futures]
        self.assertEqual(sum(result is not None for result in competing), 1)
        self.assertEqual(controller.state(cookie)["revision"], revision + 1)
        stored = server.get(remote._key(initial.session_id))
        self.assertNotIn("hosted synthetic", stored)
        self.assertGreater(server.ttl(remote._key(initial.session_id)), 0)
        stale = copy.copy(initial)
        stale.revision = 2
        self.assertFalse(remote.compare_and_swap(stale, 1))
        envelope = json.loads(stored)
        envelope["expires_at"] += 1
        with self.assertRaises(ValueError):
            remote._open(initial.session_id, json.dumps(envelope))
        for _ in range(MAX_PUBLIC_CREATIONS_PER_HOUR - 1):
            self.assertTrue(remote.reserve_creation())
        self.assertFalse(remote.reserve_creation())
        server.delete(remote._key(initial.session_id))
        with self.assertRaises(SessionExpired):
            controller.state(cookie)

    def test_production_redis_namespace_and_shared_admission(self):
        server = fakeredis.FakeRedis(decode_responses=True)
        preview = RedisRestSessionStore("https://redis.invalid", "preview-token", secrets.token_bytes(32))
        production = RedisRestSessionStore("https://redis.invalid", "production-token", secrets.token_bytes(32), "production")

        def gateway(command):
            result = server.execute_command(*command)
            return "OK" if command[0] == "SET" and result is True else result

        preview._command = production._command = gateway
        controller = DemoController(preview)
        cookie, _ = controller.create_session()
        old = controller.session(cookie)
        self.assertIsNone(production.get(old.session_id))
        self.assertTrue(production.create(old))
        self.assertNotEqual(preview._key(old.session_id), production._key(old.session_id))
        self.assertNotEqual(server.get(preview._key(old.session_id)), server.get(production._key(old.session_id)))
        with self.assertRaises(ValueError):
            production._open(old.session_id, server.get(preview._key(old.session_id)))
        production.delete(old.session_id)
        self.assertIsNotNone(preview.get(old.session_id))
        for _ in range(MAX_PUBLIC_CREATIONS_PER_HOUR - 1):
            self.assertTrue(production.reserve_creation())
        self.assertFalse(preview.reserve_creation())
        self.assertFalse(production.reserve_creation())

        settings = {"UPSTASH_REDIS_REST_URL": "https://redis.invalid", "UPSTASH_REDIS_REST_TOKEN": "token",
                    "SESSION_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
                    "VERCEL_ENV": "production"}
        with patch.dict(os.environ, settings, clear=True):
            with self.assertRaises(RuntimeError):
                RedisRestSessionStore.from_environment()
            os.environ["SESSION_STORAGE_NAMESPACE"] = "production"
            self.assertTrue(RedisRestSessionStore.from_environment()._key("id").startswith("dro:production:session:"))
            os.environ["VERCEL_ENV"] = "preview"
            with self.assertRaises(RuntimeError):
                RedisRestSessionStore.from_environment()

    def test_expired_local_session_is_pruned_before_new_admission(self):
        store = InMemorySessionStore(maximum=1)
        controller = DemoController(store)
        cookie, _ = controller.create_session()
        self.assertFalse(store.reserve_creation())
        controller.session(cookie).expires_at = time.time() - 1
        self.assertTrue(store.reserve_creation())
        with self.assertRaises(SessionExpired):
            controller.state(cookie)
        another, _ = controller.create_session()
        self.assertNotEqual(cookie, another)

    def test_redis_rest_response_limit_and_no_redirect(self):
        from backend.storage import _NoRedirect
        remote = RedisRestSessionStore("https://redis.invalid", "test-token", secrets.token_bytes(32))

        class Response:
            def __init__(self, value):
                self.value = value

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, amount):
                self.asserted_amount = amount
                return self.value[:amount]

        legitimate = Response(b'{"result":"OK"}')
        with patch("urllib.request.build_opener") as opener:
            opener.return_value.open.return_value = legitimate
            self.assertEqual(remote._command(["SET", "synthetic-key", "synthetic-value"]), "OK")
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"), "Bearer test-token")
            self.assertEqual(json.loads(request.data), ["SET", "synthetic-key", "synthetic-value"])
            self.assertIsInstance(opener.call_args.args[0], _NoRedirect)
            opener.return_value.open.return_value = Response(b"x" * (MAX_SESSION_BYTES * 2 + 1))
            with self.assertRaisesRegex(RuntimeError, "response exceeds"):
                remote._command(["GET", "synthetic-key"])


if __name__ == "__main__":
    unittest.main()
