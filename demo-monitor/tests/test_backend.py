from __future__ import annotations

import copy
import json
import os
import secrets
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.controller import DemoController, RevisionConflict, SessionExpired
from backend.engine import MonitorFailure
from backend.storage import (
    InMemorySessionStore,
    MAX_SESSION_BYTES,
    RedisRestSessionStore,
    decode_session,
    encode_session,
)


def action_id(number: int) -> str:
    return f"act_{number:032x}"


class ObservatoryBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemorySessionStore()
        self.controller = DemoController(self.store)
        self.cookie, self.created = self.controller.create_session()
        self.revision = 1

    def test_real_send_receive_trace_and_packet_view(self) -> None:
        result = self.controller.send(
            self.cookie, expected_revision=1, action_id=action_id(1),
            sender="Alice", recipient="Bob", plaintext="actual engine output", automatic=True,
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["result"]["received_plaintext"], "actual engine output")
        self.assertEqual(result["result"]["delivery_status"], "authenticated")
        packet = result["packet_views"][0]
        self.assertEqual(
            [field["name"] for field in packet["header_fields"]],
            ["dh", "n", "pn", "receiver_iv", "v_gov", "c_gov", "iv_gov"],
        )
        self.assertEqual(packet["header_fields"][1]["value"], 0)
        events = result["trace"]["events"]
        types = [event["type"] for event in events]
        self.assertLess(types.index("MESSAGE_KEY_DERIVED"), types.index("HEADER_CORE_BUILT"))
        self.assertLess(types.index("MESSAGE_ENCRYPTED"), types.index("STATE_COMMITTED"))
        self.assertIn("MESSAGE_AUTHENTICATED", types)
        send_keys = [event["details"]["message_key_fp"] for event in events
                     if event["type"] == "MESSAGE_KEY_DERIVED" and event["stage"] == "send"]
        receive_keys = [event["details"]["message_key_fp"] for event in events
                        if event["type"] == "MESSAGE_KEY_DERIVED" and event["stage"] == "receive"]
        self.assertEqual(send_keys[-1], receive_keys[-1])
        public = json.dumps(result)
        self.assertNotIn('"root":', public)
        self.assertNotIn('"private":', public)
        self.assertNotIn('"send_chain":', public)
        self.assertNotIn('"message_key":', public)

    def test_idempotent_action_and_revision_conflict(self) -> None:
        payload = dict(sender="Alice", recipient="Bob", plaintext="once", automatic=False)
        first = self.controller.send(self.cookie, expected_revision=1, action_id=action_id(2), **payload)
        retry = self.controller.send(self.cookie, expected_revision=1, action_id=action_id(2), **payload)
        self.assertEqual(first, retry)
        with self.assertRaises(RevisionConflict):
            self.controller.send(self.cookie, expected_revision=1, action_id=action_id(3), **payload)

    def test_tamper_rolls_back_and_original_retry_authenticates(self) -> None:
        sent = self.controller.send(
            self.cookie, expected_revision=1, action_id=action_id(10),
            sender="Alice", recipient="Bob", plaintext="keep the original", automatic=False,
        )
        original = sent["result"]["packet_id"]
        tampered = self.controller.network_action(
            self.cookie, expected_revision=2, action_id=action_id(11), action="tamper",
            packet_id=original, field="ciphertext",
        )
        damaged = tampered["result"]["packet_id"]
        rejected = self.controller.deliver(
            self.cookie, expected_revision=3, action_id=action_id(12), packet_id=damaged,
        )
        self.assertEqual(rejected["status"], "rejected")
        self.assertEqual(rejected["error"]["code"], "AUTHENTICATION_FAILED")
        state_after_rejection = self.controller.state(self.cookie)
        bob = next(item for item in state_after_rejection["participants"] if item["name"] == "Bob")
        self.assertEqual(bob["connections"], [])
        retry = self.controller.network_action(
            self.cookie, expected_revision=4, action_id=action_id(13), action="retry_original",
            packet_id=damaged,
        )
        accepted = self.controller.deliver(
            self.cookie, expected_revision=5, action_id=action_id(14), packet_id=original,
        )
        self.assertEqual(accepted["result"]["received_plaintext"], "keep the original")
        self.assertEqual(retry["result"]["packet_id"], original)

    def test_all_guided_scenarios_use_real_engine(self) -> None:
        expected = 1
        for number in range(1, 15):
            scenario_id = f"S{number:02d}"
            result = self.controller.run_scenario(
                self.cookie,
                expected_revision=expected,
                action_id=action_id(100 + number),
                scenario_id=scenario_id,
            )
            self.assertEqual(result["status"], "ok", scenario_id)
            self.assertEqual(result["result"]["scenario_id"], scenario_id)
            self.assertGreater(len(result["trace"]["events"]), 1, scenario_id)
            self.assertEqual(result["trace"]["status"], "complete", scenario_id)
            self.assertLessEqual(
                len(json.dumps(result, separators=(",", ":"), ensure_ascii=False).encode("utf-8")),
                self.controller.ACTION_RESPONSE_LIMIT,
                scenario_id,
            )
            expected = result["revision_after"]
        self.assertEqual(expected, 15)

    def test_snapshot_references_dh_order_and_skip_cache_events(self) -> None:
        dh = self.controller.run_scenario(
            self.cookie, expected_revision=1, action_id=action_id(201), scenario_id="S04",
        )
        snapshots = {snapshot["snapshot_id"] for snapshot in dh["trace"]["snapshots"]}
        for event in dh["trace"]["events"]:
            for ref in (event["before_snapshot_id"], event["after_snapshot_id"]):
                if ref is not None:
                    self.assertIn(ref, snapshots)
        state_snapshots = [
            connection for participant in self.controller.state(self.cookie)["participants"]
            for connection in participant["connections"]
        ]
        state_ids = [snapshot["snapshot_id"] for snapshot in state_snapshots]
        self.assertEqual(len(state_ids), len(set(state_ids)))
        events = dh["trace"]["events"]
        root_steps = [event["details"].get("step") for event in events if event["type"] == "ROOT_KEY_UPDATED"]
        self.assertIn("receive", root_steps)
        self.assertIn("new_send", root_steps)
        self.assertLess(root_steps.index("receive"), root_steps.index("new_send"))
        self.assertTrue(any(event["type"] == "DH_RATCHET_EXECUTED" for event in events))

        skipped = self.controller.run_scenario(
            self.cookie, expected_revision=dh["revision_after"], action_id=action_id(202), scenario_id="S06",
        )
        event_types = [event["type"] for event in skipped["trace"]["events"]]
        self.assertIn("SKIPPED_KEY_STORED", event_types)
        self.assertIn("SKIPPED_KEY_CONSUMED", event_types)
        self.assertGreaterEqual(event_types.count("SKIPPED_KEY_CONSUMED"), 2)

    def test_large_scenario_retry_and_hosted_record_stay_bounded(self) -> None:
        first = self.controller.run_scenario(
            self.cookie, expected_revision=1, action_id=action_id(207), scenario_id="S11",
        )
        retry = self.controller.run_scenario(
            self.cookie, expected_revision=1, action_id=action_id(207), scenario_id="S11",
        )
        self.assertEqual(retry, first)
        second = self.controller.run_scenario(
            self.cookie, expected_revision=first["revision_after"],
            action_id=action_id(208), scenario_id="S11",
        )
        stored = encode_session(self.controller.session(self.cookie))
        self.assertLessEqual(len(stored), MAX_SESSION_BYTES)
        self.assertEqual(second["trace"]["status"], "complete")

    def test_government_message_key_fingerprint_matches_sender_key(self) -> None:
        result = self.controller.run_scenario(
            self.cookie, expected_revision=1, action_id=action_id(203), scenario_id="S13",
        )
        send_fingerprint = next(
            event["details"]["message_key_fp"]
            for event in result["trace"]["events"]
            if event["type"] == "MESSAGE_KEY_DERIVED" and event["stage"] == "send"
        )
        recovered_fingerprint = next(
            event["details"]["message_key_fp"]
            for event in result["trace"]["events"]
            if event["type"] == "GOVERNMENT_KEY_RECOVERED"
        )
        self.assertEqual(send_fingerprint, recovered_fingerprint)
        self.assertTrue(send_fingerprint.startswith("sk_"))

    def test_tampering_does_not_modify_original_packet(self) -> None:
        sent = self.controller.send(
            self.cookie, expected_revision=1, action_id=action_id(204),
            sender="Alice", recipient="Bob", plaintext="immutable original", automatic=False,
        )
        packet_id = sent["result"]["packet_id"]
        original = copy.deepcopy(self.controller.session(self.cookie).sandbox.packets[packet_id].packet)
        changed = self.controller.network_action(
            self.cookie, expected_revision=2, action_id=action_id(205), action="tamper",
            packet_id=packet_id, field="tag",
        )
        damaged_id = changed["result"]["packet_id"]
        record = self.controller.session(self.cookie).sandbox
        self.assertEqual(record.packets[packet_id].packet, original)
        self.assertNotEqual(record.packets[damaged_id].packet, original)
        self.assertEqual(record.packets[damaged_id].metadata.original_packet_id, packet_id)

    def test_sessions_are_isolated_and_expire(self) -> None:
        other_cookie, other_created = self.controller.create_session()
        self.assertNotEqual(self.created["session"]["sandbox_id"], other_created["session"]["sandbox_id"])
        self.controller.send(
            self.cookie, expected_revision=1, action_id=action_id(206),
            sender="Alice", recipient="Bob", plaintext="private to this sandbox", automatic=True,
        )
        self.assertEqual(self.controller.state(other_cookie)["packet_count"], 0)
        record = self.controller.session(other_cookie)
        record.expires_at = 0
        with self.assertRaises(SessionExpired):
            self.controller.state(other_cookie)

    def test_redis_rest_encrypted_cas_contract(self) -> None:
        remote = RedisRestSessionStore("https://redis.invalid", "token", secrets.token_bytes(32))
        values: dict[str, str] = {}
        commands: list[list[str]] = []

        def fake_command(command: list[str]):
            commands.append(command)
            if command[0] == "SET":
                key, payload = command[1], command[2]
                if "NX" in command and key in values:
                    return None
                values[key] = payload
                return "OK"
            if command[0] == "GET":
                return values.get(command[1])
            if command[0] == "EVAL":
                key, expected, payload = command[3], int(command[4]), command[5]
                current = json.loads(values[key]) if key in values else None
                if current is None or current["revision"] != expected:
                    return -1
                values[key] = payload
                return 1
            if command[0] == "DEL":
                values.pop(command[1], None)
                return 1
            raise AssertionError(command[0])

        remote._command = fake_command  # type: ignore[method-assign]
        initial = self.controller.session(self.cookie)
        self.assertTrue(remote.create(initial))
        restored = remote.get(initial.session_id)
        self.assertIsNotNone(restored)
        self.assertEqual(restored.revision, initial.revision)
        self.assertNotIn(initial.owner_hash, values[f"dro:session:{initial.session_id}"])
        restored.revision += 1
        self.assertTrue(remote.compare_and_swap(restored, initial.revision))
        self.assertFalse(remote.compare_and_swap(initial, initial.revision))
        self.assertIn("EVAL", [command[0] for command in commands])
        remote.delete(initial.session_id)
        self.assertIsNone(remote.get(initial.session_id))

    def test_public_mode_store_configuration_fails_closed(self) -> None:
        with patch.dict(os.environ, {"APP_MODE": "public"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "requires Redis REST credentials"):
                RedisRestSessionStore.from_environment()
        with self.assertRaisesRegex(ValueError, "HTTPS URL"):
            RedisRestSessionStore("http://redis.invalid", "token", secrets.token_bytes(32))

    def test_collector_failure_discards_staged_packet_and_state(self) -> None:
        from backend.engine import EngineAdapter

        def fail(_: object) -> None:
            raise RuntimeError("collector unavailable")

        def operation(sandbox, collector):
            sandbox.participants["Alice"].set_protocol_observer(fail)
            packet = sandbox.participants["Alice"].send_message("Bob", "staged only")
            return {"packet_id": "should-not-publish"}, [], "ok", True

        with self.assertRaises(MonitorFailure):
            self.controller.execute(
                self.cookie, expected_revision=1, action_id=action_id(20),
                action_type="failure_test", payload={}, operation=operation,
            )
        state = self.controller.state(self.cookie)
        self.assertEqual(state["revision"], 1)
        self.assertEqual(state["packet_count"], 0)
        alice = next(item for item in state["participants"] if item["name"] == "Alice")
        self.assertEqual(alice["connections"], [])

    def test_explicit_session_codec_and_encrypted_record(self) -> None:
        record = self.controller.session(self.cookie)
        encoded = encode_session(record)
        restored = decode_session(encoded)
        self.assertEqual(restored.revision, record.revision)
        self.assertEqual(restored.sandbox.sandbox_id, record.sandbox.sandbox_id)
        self.assertEqual(set(restored.sandbox.participants), {"Alice", "Bob", "Claire", "Dave"})
        store = RedisRestSessionStore("https://redis.invalid", "token", secrets.token_bytes(32))
        envelope = store._seal(record)
        opened = store._open(record.session_id, envelope)
        self.assertEqual(opened.owner_hash, record.owner_hash)
        self.assertEqual(opened.sandbox.gov_keys, record.sandbox.gov_keys)

    def test_fastapi_validation_ownership_delivery_and_reset(self) -> None:
        from fastapi.testclient import TestClient
        from backend import api as api_module

        api_module.controller = DemoController(InMemorySessionStore())
        client = TestClient(api_module.app)
        created = client.post("/api/sessions", json={})
        self.assertEqual(created.status_code, 201)
        self.assertIn("dro_session", client.cookies)
        self.assertEqual(client.get("/api/session").status_code, 200)
        invalid = client.post("/api/actions/send", json={
            "expected_revision": 1,
            "action_id": action_id(400),
            "sender": "Mallory",
            "recipient": "Bob",
            "plaintext": "not allowed",
        })
        self.assertEqual(invalid.status_code, 422)
        cross_site = client.post("/api/session/reset", json={
            "expected_revision": 1,
            "action_id": action_id(401),
        }, headers={"Origin": "https://foreign.example"})
        self.assertEqual(cross_site.status_code, 403)
        sent = client.post("/api/actions/send", json={
            "expected_revision": 1,
            "action_id": action_id(402),
            "sender": "Alice",
            "recipient": "Bob",
            "plaintext": "API-level cryptographic message",
            "automatic": True,
        })
        self.assertEqual(sent.status_code, 200)
        self.assertEqual(sent.json()["result"]["received_plaintext"], "API-level cryptographic message")
        conflict = client.post("/api/actions/send", json={
            "expected_revision": 1,
            "action_id": action_id(403),
            "sender": "Alice",
            "recipient": "Bob",
            "plaintext": "stale revision",
        })
        self.assertEqual(conflict.status_code, 409)
        reset = client.post("/api/session/reset", json={
            "expected_revision": 2,
            "action_id": action_id(404),
        })
        self.assertEqual(reset.status_code, 200)
        state = client.get("/api/session").json()
        self.assertEqual(state["revision"], 3)
        self.assertEqual(state["packet_count"], 0)
        extra = client.post("/api/actions/send", json={
            "expected_revision": 3,
            "action_id": action_id(405),
            "sender": "Alice",
            "recipient": "Bob",
            "plaintext": "valid fields",
            "unexpected": True,
        })
        self.assertEqual(extra.status_code, 422)

    def test_root_vercel_entrypoint_imports_and_serves_when_built(self) -> None:
        from fastapi.testclient import TestClient
        with patch.dict(os.environ, {"APP_MODE": "local"}):
            from app import app as root_app

        client = TestClient(root_app)
        self.assertEqual(client.get("/api/healthz").status_code, 200)
        root = client.get("/")
        built_index = Path("demo-monitor/frontend/dist/index.html")
        if built_index.is_file():
            self.assertEqual(root.status_code, 200)
            self.assertIn("Double Ratchet Observatory", root.text)
        else:
            self.assertEqual(root.status_code, 404)


if __name__ == "__main__":
    unittest.main()
