"""Participant-side behavior checks using freshly generated local sessions."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "project2" / "src"))
from lib import generate_ecdsa, sign_with_ecdsa
from messenger import MessengerClient


class ParticipantCases(unittest.TestCase):
    def setUp(self):
        ca = generate_ecdsa()
        self.alice = MessengerClient(ca["public"], b"")
        self.bob = MessengerClient(ca["public"], b"")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
