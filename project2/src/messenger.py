###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# Please implement the functions below according to the assignment spec
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str,
)

class MessengerClient:
    MAX_SKIPPED = 32

    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        # Feel free to store data as needed in the objects below
        # and modify their structure as you see fit.
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # data for each active connection
        self.certs = {}  # certificates of other users
        self._identity_keys: dict[str, bytes] | None = None
        self._username: str | None = None


    def generate_certificate(self, username: str) -> dict:
        """Create or return the public certificate for this client's identity."""
        if not isinstance(username, str) or not username:
            raise ValueError("Username must be a nonempty string")
        if self._identity_keys is None:
            self._identity_keys = generate_eg()
            self._username = username
        elif username != self._username:
            raise ValueError("Client already has a different identity")
        return {"username": username, "public": self._identity_keys["public"]}

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """Verify the CA signature before saving a contact's public key."""
        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")
        username = certificate.get("username")
        public_key = certificate.get("public")
        if not isinstance(username, str) or not username:
            raise ValueError("Invalid certificate username")
        if not isinstance(public_key, bytes):
            raise ValueError("Invalid certificate public key")
        previous = self.certs.get(username)
        if previous is not None and previous["public"] != public_key:
            raise ValueError("Contact key changed; create a new session explicitly")
        self.certs[username] = {"username": username, "public": public_key}

    @staticmethod
    def _advance_chain(chain_key: bytes) -> tuple[bytes, bytes]:
        """Return the message key and the next chain key, in that order."""
        message_key = hmac_to_aes_key(chain_key, "IT4010E/message-key")
        next_chain_key = hmac_to_hmac_key(chain_key, "IT4010E/chain-key")
        return message_key, next_chain_key

    @staticmethod
    def _advance_root(
        root_key: bytes, local_private: bytes, peer_public: bytes
    ) -> tuple[bytes, bytes]:
        """Return a new root key and a chain key from a DH step."""
        shared = compute_dh(local_private, peer_public)
        return hkdf(shared, root_key, "IT4010E/root-key")

    def _start_session(self, name: str, *, sending: bool) -> dict:
        """Build an initial state from the two certified identity keys."""
        if self._identity_keys is None or name not in self.certs:
            raise ValueError("Both identity and verified contact certificate are required")
        peer_identity = self.certs[name]["public"]
        root_key = compute_dh(self._identity_keys["private"], peer_identity)
        state = {
            "root": root_key,
            "local": self._identity_keys,
            "peer": None,
            "send_chain": None,
            "recv_chain": None,
            "ns": 0,
            "nr": 0,
            "pn": 0,
            "skipped": {},
        }
        if sending:
            state["local"] = generate_eg()
            state["peer"] = peer_identity
            state["root"], state["send_chain"] = self._advance_root(
                root_key, state["local"]["private"], peer_identity
            )
        return state

    def _receive_ratchet(self, state: dict, peer_ratchet: bytes) -> None:
        """Derive both chains in a candidate state after a peer DH change."""
        state["pn"] = state["ns"]
        state["ns"] = 0
        state["nr"] = 0
        state["peer"] = peer_ratchet
        state["root"], state["recv_chain"] = self._advance_root(
            state["root"], state["local"]["private"], peer_ratchet
        )
        state["local"] = generate_eg()
        state["root"], state["send_chain"] = self._advance_root(
            state["root"], state["local"]["private"], peer_ratchet
        )

    @staticmethod
    def _header_data(header: dict) -> str:
        """Return the lab's authenticated header representation.

        The official government-decryption helper authenticates ``str(header)``.
        Keeping the insertion order from packet construction makes both sides
        authenticate the same bytes.
        """
        return str(header)

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """Build an authenticated message for one verified contact."""
        state = self.conns.get(name)
        if state is None:
            state = self._start_session(name, sending=True)
        message_key, next_chain = self._advance_chain(state["send_chain"])
        header = {
            "dh": state["local"]["public"],
            "n": state["ns"],
            "pn": state["pn"],
            "receiver_iv": gen_random_salt(),
        }
        gov_ephemeral = generate_eg()
        gov_shared = compute_dh(gov_ephemeral["private"], self.gov_public_key)
        gov_key = hmac_to_aes_key(gov_shared, gov_encryption_data_str)
        gov_iv = gen_random_salt()
        header.update({
            "v_gov": gov_ephemeral["public"],
            "c_gov": encrypt_with_gcm(gov_key, message_key, gov_iv),
            "iv_gov": gov_iv,
        })
        ciphertext = encrypt_with_gcm(
            message_key, plaintext, header["receiver_iv"], self._header_data(header)
        )
        self.conns[name] = dict(state, send_chain=next_chain, ns=state["ns"] + 1)
        return header, ciphertext

    @staticmethod
    def _validate_header(header: dict) -> None:
        """Reject malformed headers before using them to derive keys."""
        required = {"dh", "n", "pn", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
        if type(header) is not dict or set(header) != required:
            raise ValueError("Invalid message header")
        if not isinstance(header["dh"], bytes) or not (1 <= len(header["dh"]) <= 256):
            raise ValueError("Invalid ratchet public key")
        if not isinstance(header["receiver_iv"], bytes) or len(header["receiver_iv"]) != 16:
            raise ValueError("Invalid message IV")
        if not isinstance(header["v_gov"], bytes) or not (1 <= len(header["v_gov"]) <= 256):
            raise ValueError("Invalid government ephemeral key")
        if not isinstance(header["iv_gov"], bytes) or len(header["iv_gov"]) != 16:
            raise ValueError("Invalid government IV")
        if (type(header["c_gov"]) is not tuple or len(header["c_gov"]) != 2
                or not all(isinstance(part, bytes) for part in header["c_gov"])):
            raise ValueError("Invalid government key envelope")
        for field in ("n", "pn"):
            value = header[field]
            if type(value) is not int or not (0 <= value < 2**64):
                raise ValueError("Invalid message counter")

    def _buffer_skipped(self, state: dict, until: int) -> None:
        """Save individual skipped keys without keeping old chain keys."""
        gap = until - state["nr"]
        if gap < 0:
            raise ValueError("Out-of-order or replayed message")
        if gap > self.MAX_SKIPPED:
            raise ValueError("Message is too far ahead")
        if gap and state["recv_chain"] is None:
            raise ValueError("Missing receiving chain")
        pending = state["skipped"]
        while state["nr"] < until:
            if len(pending) == self.MAX_SKIPPED:
                del pending[next(iter(pending))]
            message_key, state["recv_chain"] = self._advance_chain(state["recv_chain"])
            pending[(state["peer"], state["nr"])] = message_key
            state["nr"] += 1

    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """Authenticate a message before updating chains or the skipped-key cache."""
        header, ciphertext = message
        self._validate_header(header)
        previous = self.conns.get(name)
        if previous is None:
            state = self._start_session(name, sending=False)
        else:
            state = dict(previous, skipped=previous["skipped"].copy())

        key_id = (header["dh"], header["n"])
        pending = state["skipped"]
        if key_id in pending:
            message_key = pending.pop(key_id)
        else:
            if header["dh"] != state["peer"]:
                self._buffer_skipped(state, header["pn"])
                self._receive_ratchet(state, header["dh"])
            self._buffer_skipped(state, header["n"])
            if state["recv_chain"] is None:
                raise ValueError("Missing receiving chain")
            message_key, state["recv_chain"] = self._advance_chain(state["recv_chain"])
            state["nr"] += 1

        plaintext = decrypt_with_gcm(
            message_key, ciphertext, header["receiver_iv"], self._header_data(header)
        )
        self.conns[name] = state
        return plaintext
