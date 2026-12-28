"""Differential verification of protocol calls, packets, exceptions and state."""

from __future__ import annotations

import copy
import subprocess
import types
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import lib
import messenger


BASELINE = "7507985e669ba149a3e2707fcc4d5e0c042c4d9c"
ROOT = Path(__file__).resolve().parents[2]
PRIMITIVES = (
    "generate_eg", "gen_random_salt", "compute_dh", "verify_with_ecdsa",
    "hmac_to_aes_key", "hmac_to_hmac_key", "hkdf", "encrypt_with_gcm",
    "decrypt_with_gcm",
)


def baseline_module():
    # The private coordinator review bundle has the exact baseline source
    # alongside a manifest; the repository and CI use the original Git blob.
    bundled = ROOT / "review" / "baseline-messenger.py"
    if bundled.is_file():
        source = bundled.read_bytes()
    else:
        source = subprocess.check_output(
            ["git", "show", f"{BASELINE}:project2/src/messenger.py"], cwd=ROOT,
        )
    module = types.ModuleType("baseline_messenger")
    exec(compile(source, "baseline-messenger.py", "exec"), module.__dict__)
    return module


class ProtocolPreservationTests(unittest.TestCase):
    def test_identical_primitive_sequence_and_actual_packet_bytes(self):
        baseline = baseline_module()
        # Generate actual P-384 keys and IVs once for the differential fixture.
        # Both engines get the same input randomness. Every other primitive
        # still executes the real lib.py implementation, with its real args.
        keys = [lib.generate_eg() for _ in range(25)]
        salts = [lib.gen_random_salt() for _ in range(40)]
        authority = lib.generate_ecdsa()
        government = lib.generate_eg()
        names = ("Alice", "Bob", "Claire")
        certificates = {name: {"username": name, "public": keys[i]["public"]} for i, name in enumerate(names)}
        signatures = {name: lib.sign_with_ecdsa(authority["private"], str(cert)) for name, cert in certificates.items()}

        def exercise(module, observer=None):
            calls = []
            results = []
            key_stream, salt_stream = iter(keys), iter(salts)

            def instrument(name):
                actual = getattr(lib, name)

                def invoke(*args, **kwargs):
                    calls.append((name, copy.deepcopy(args), copy.deepcopy(kwargs)))
                    if name == "generate_eg":
                        return copy.deepcopy(next(key_stream))
                    if name == "gen_random_salt":
                        return next(salt_stream)
                    return actual(*args, **kwargs)
                return invoke

            def attempt(callback):
                try:
                    results.append(("returned", copy.deepcopy(callback())))
                except Exception as error:
                    results.append(("raised", type(error).__name__, error.args))

            with ExitStack() as stack:
                for primitive in PRIMITIVES:
                    stack.enter_context(patch.object(module, primitive, instrument(primitive)))
                clients = {name: module.MessengerClient(authority["public"], government["public"]) for name in names}
                if observer:
                    for client in clients.values():
                        client.set_protocol_observer(observer)
                for name, client in clients.items():
                    results.append(client.generate_certificate(name))
                    for contact in names:
                        if contact != name:
                            client.receive_certificate(certificates[contact], signatures[contact])
                a, b, c = (clients[name] for name in names)
                attempt(lambda: a.generate_certificate("Alice"))
                bad_cert = dict(certificates["Bob"], public=b"changed")
                attempt(lambda: a.receive_certificate(bad_cert, signatures["Bob"]))
                p0 = a.send_message("Bob", "first")
                p1 = a.send_message("Bob", b"bytes-compatible plaintext")
                results.extend([p0, p1])
                attempt(lambda: b.receive_message("Alice", p1))
                bad = (p0[0], (p0[1][0], bytes([p0[1][1][0] ^ 1]) + p0[1][1][1:]))
                attempt(lambda: b.receive_message("Alice", bad))
                attempt(lambda: b.receive_message("Alice", p0))
                attempt(lambda: b.receive_message("Alice", p0))
                reply = b.send_message("Alice", "reply")
                results.append(reply)
                attempt(lambda: a.receive_message("Bob", reply))
                next_packet = a.send_message("Bob", "new DH chain")
                results.append(next_packet)
                malformed = dict(next_packet[0])
                del malformed["receiver_iv"]
                attempt(lambda: b.receive_message("Alice", (malformed, next_packet[1])))
                attempt(lambda: b.receive_message("Alice", next_packet))
                ac = a.send_message("Claire", "simultaneous A")
                ca = c.send_message("Alice", "simultaneous C")
                attempt(lambda: a.receive_message("Claire", ca))
                attempt(lambda: c.receive_message("Alice", ac))
                states = {name: (client.certs, client.conns) for name, client in clients.items()}
                return calls, results, states

        expected = exercise(baseline)
        disabled = exercise(messenger)
        observed_types = []

        def observer(observation):
            observed_types.append(observation.event_type)
            # These are detached observations: malicious mutation of a
            # trusted test callback's copies cannot alter the engine state.
            observation.details.clear()
            if isinstance(observation.after_state, dict):
                observation.after_state.clear()

        enabled = exercise(messenger, observer)
        self.assertTrue(disabled == expected, "Tracing disabled changed primitive calls, output, exception or state")
        self.assertTrue(enabled == expected, "Tracing enabled changed primitive calls, output, exception or state")
        self.assertIn("DH_RATCHET_EXECUTED", observed_types)
        self.assertIn("AUTHENTICATION_FAILED", observed_types)
        self.assertIn("SKIPPED_KEY_CONSUMED", observed_types)
        print(f"QA01 differential: {len(expected[0])} identical primitive calls in baseline, disabled and enabled runs")


if __name__ == "__main__":
    unittest.main()
