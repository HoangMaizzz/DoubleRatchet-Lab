"""Participant-side behavior checks using freshly generated local sessions."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "project2" / "src"))
from lib import (
    compute_dh,
    decrypt_with_gcm,
    generate_ecdsa,
    generate_eg,
    gov_encryption_data_str,
    hmac_to_aes_key,
    sign_with_ecdsa,
)
from messenger import MessengerClient


class ParticipantCases(unittest.TestCase):
    def setUp(self):
        ca = generate_ecdsa()
        government = generate_eg()
        self.government_private = government["private"]
        self.alice = MessengerClient(ca["public"], government["public"])
        self.bob = MessengerClient(ca["public"], government["public"])
        alice_cert = self.alice.generate_certificate("alice")
        bob_cert = self.bob.generate_certificate("bob")
        for client, cert in ((self.alice, bob_cert), (self.bob, alice_cert)):
            signature = sign_with_ecdsa(ca["private"], str(cert))
            client.receive_certificate(cert, signature)

    def test_locker_timeline(self):
        observed = []
        for number, sender in enumerate("AABAB", start=1):
            if sender == "A":
                source, target = self.alice, self.bob
                source_name, target_name = "alice", "bob"
            else:
                source, target = self.bob, self.alice
                source_name, target_name = "bob", "alice"
            text = f"Tin {number}"
            packet = source.send_message(target_name, text)
            self.assertEqual(target.receive_message(source_name, packet), text)
            header = packet[0]
            observed.append((sender, header["n"], header["pn"]))
        print("sender, n, pn =", observed)
        self.assertEqual(
            observed, [("A", 0, 0), ("A", 1, 0), ("B", 0, 0), ("A", 0, 2), ("B", 0, 1)]
        )

    def test_authentication_before_state_update(self):
        packet = self.alice.send_message("bob", "Tiếng Việt")
        header, (ciphertext, tag) = packet
        iv = header["receiver_iv"]
        bad_header = dict(header, receiver_iv=bytes([iv[0] ^ 1]) + iv[1:])
        bad_packets = [
            (bad_header, (ciphertext, tag)),
            (header, (ciphertext[1:], tag)),
            (header, (ciphertext, tag[:-1])),
        ]
        for bad_packet in bad_packets:
            with self.assertRaises(ValueError):
                self.bob.receive_message("alice", bad_packet)
            self.assertNotIn("alice", self.bob.conns)
        self.assertEqual(self.bob.receive_message("alice", packet), "Tiếng Việt")
        current = self.bob.conns["alice"].copy()
        with self.assertRaises(ValueError):
            self.bob.receive_message("alice", packet)
        self.assertEqual(self.bob.conns["alice"], current)
        print("Invalid packet -> unchanged; valid retry -> read; replay -> rejected.")


    def test_equal_plaintext_advances_message_key(self):
        # Observe only equality in a local test. Never log key material.
        from unittest.mock import patch
        import messenger

        original_encrypt = messenger.encrypt_with_gcm
        used = []

        def observe(key, plaintext, iv, authenticated_data=""):
            if isinstance(plaintext, str):
                used.append(key)
            return original_encrypt(key, plaintext, iv, authenticated_data)

        with patch.object(messenger, "encrypt_with_gcm", side_effect=observe):
            packets = [self.alice.send_message("bob", "READY") for _ in range(2)]
        self.assertEqual(len(used), 2)
        self.assertNotEqual(used[0], used[1])
        self.assertNotEqual(packets[0][0]["receiver_iv"], packets[1][0]["receiver_iv"])
        self.assertEqual([self.bob.receive_message("alice", packet) for packet in packets],
                         ["READY", "READY"])
        print("Same plaintext; independently observed distinct message keys and IVs.", flush=True)

    def test_bad_packet_at_ratchet_boundary(self):
        initial = self.alice.send_message("bob", "Start")
        self.assertEqual(self.bob.receive_message("alice", initial), "Start")
        reply = self.bob.send_message("alice", "Reply")
        self.assertEqual(self.alice.receive_message("bob", reply), "Reply")
        packet = self.alice.send_message("bob", "New chain")
        self.assertNotEqual(initial[0]["dh"], packet[0]["dh"])
        header, (body, tag) = packet
        from copy import deepcopy
        before = deepcopy(self.bob.conns["alice"])
        invalid_tag = bytes([tag[0] ^ 1]) + tag[1:]
        with self.assertRaises(ValueError):
            self.bob.receive_message("alice", (header, (body, invalid_tag)))
        self.assertEqual(self.bob.conns["alice"], before)
        self.assertEqual(self.bob.receive_message("alice", packet), "New chain")
        print("Bad tag at a genuine DH change: old state retained; authentic retry read.", flush=True)

    def test_same_ready_separate_contact_contexts(self):
        # Fresh local fixtures, with the same trusted CA for all three clients.
        ca = generate_ecdsa()
        government = generate_eg()
        alice, bob, claire = (
            MessengerClient(ca["public"], government["public"]) for _ in range(3)
        )
        clients = {"alice": alice, "bob": bob, "claire": claire}
        certs = {name: client.generate_certificate(name) for name, client in clients.items()}
        for me, client in clients.items():
            for name, cert in certs.items():
                if name != me:
                    signature = sign_with_ecdsa(ca["private"], str(cert))
                    client.receive_certificate(cert, signature)
        packet_from_bob = bob.send_message("alice", "READY")
        packet_from_claire = claire.send_message("alice", "READY")
        with self.assertRaises(ValueError):
            alice.receive_message("claire", packet_from_bob)
        self.assertEqual(alice.conns, {})
        self.assertEqual(alice.receive_message("claire", packet_from_claire), "READY")
        self.assertEqual(alice.receive_message("bob", packet_from_bob), "READY")
        self.assertIsNot(alice.conns["bob"], alice.conns["claire"])
        print("Both READY packets read in their own contact context.", flush=True)

    def test_government_envelope_decrypts_message_key(self):
        packet = self.alice.send_message("bob", "Lab-scope check")
        header, ciphertext = packet
        gov_dh = compute_dh(self.government_private, header["v_gov"])
        gov_key = hmac_to_aes_key(gov_dh, gov_encryption_data_str)
        message_key = decrypt_with_gcm(
            gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False
        )
        self.assertEqual(
            decrypt_with_gcm(
                message_key, ciphertext, header["receiver_iv"], str(header)
            ),
            "Lab-scope check",
        )


    def test_delivery_312(self):
        packets = [self.alice.send_message("bob", f"Tin {i}") for i in (1, 2, 3)]
        for i in (3, 1, 2):
            self.assertEqual(self.bob.receive_message("alice", packets[i - 1]), f"Tin {i}")
            print(f"Received {i}", flush=True)
        with self.assertRaises(ValueError):
            self.bob.receive_message("alice", packets[0])

    def test_late_across_ratchet(self):
        first = self.alice.send_message("bob", "Tin 1")
        second = self.alice.send_message("bob", "Tin 2")
        self.assertEqual(self.bob.receive_message("alice", first), "Tin 1")
        reply = self.bob.send_message("alice", "Đã nhận")
        self.assertEqual(self.alice.receive_message("bob", reply), "Đã nhận")
        third = self.alice.send_message("bob", "Tin 3")
        self.assertNotEqual(first[0]["dh"], third[0]["dh"])
        self.assertEqual(self.bob.receive_message("alice", third), "Tin 3")
        self.assertEqual(self.bob.receive_message("alice", second), "Tin 2")
        print("Old chain -> 1; new chain -> 3; old chain -> late packet 2.", flush=True)


    def test_late_key_survives_bad_tag(self):
        first = self.alice.send_message("bob", "Tin 1")
        second = self.alice.send_message("bob", "Tin 2")
        self.assertEqual(self.bob.receive_message("alice", second), "Tin 2")
        header, (ciphertext, tag) = first
        with self.assertRaises(ValueError):
            self.bob.receive_message("alice", (header, (ciphertext, tag[:-1])))
        self.assertEqual(len(self.bob.conns["alice"]["skipped"]), 1)
        self.assertEqual(self.bob.receive_message("alice", first), "Tin 1")
        self.assertEqual(len(self.bob.conns["alice"]["skipped"]), 0)

    def test_skip_budget_and_retry(self):
        next_packet = self.alice.send_message("bob", "Tin đầu")
        header, ciphertext = next_packet
        distant = dict(header, n=MessengerClient.MAX_SKIPPED + 1)
        with self.assertRaises(ValueError):
            self.bob.receive_message("alice", (distant, ciphertext))
        self.assertNotIn("alice", self.bob.conns)
        self.assertEqual(self.bob.receive_message("alice", next_packet), "Tin đầu")

    def test_cache_capacity(self):
        limit = MessengerClient.MAX_SKIPPED
        packets = [self.alice.send_message("bob", f"Tin {i}") for i in range(limit + 4)]
        self.assertEqual(self.bob.receive_message("alice", packets[limit]), f"Tin {limit}")
        self.assertEqual(len(self.bob.conns["alice"]["skipped"]), limit)
        self.assertEqual(
            self.bob.receive_message("alice", packets[limit + 3]), f"Tin {limit + 3}"
        )
        self.assertEqual(len(self.bob.conns["alice"]["skipped"]), limit)
        with self.assertRaises(ValueError):
            self.bob.receive_message("alice", packets[0])
        self.assertEqual(self.bob.receive_message("alice", packets[2]), "Tin 2")
        print(f"Cache stays at {limit} entries; oldest skipped keys are evicted.", flush=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
