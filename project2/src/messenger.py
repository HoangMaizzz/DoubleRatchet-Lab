###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# Please implement the functions below according to the assignment spec
###############################################################################
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Callable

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


@dataclass(frozen=True)
class EngineObservation:
    """A private, per-call view of an operation performed by the engine.

    ``details`` may contain secret bytes. Observers are trusted backend code and
    must synchronously convert these values to approved fingerprints. The
    mapping and state objects are detached copies, so observers cannot mutate
    the protocol state or packet that the engine is using.
    """

    event_type: str
    source_function: str
    code_anchor: str
    stage: str
    state_scope: str
    actor: str | None
    contact: str | None
    details: dict[str, Any]
    before_state: Any = None
    after_state: Any = None
    before_state_present: bool = False
    after_state_present: bool = False
    before_scope: str = "none"


_NO_STATE = object()


class MessengerClient:
    MAX_SKIPPED = 32

    def __init__(
        self,
        cert_authority_public_key: bytes,
        gov_public_key: bytes,
        *,
        observer: Callable[[EngineObservation], None] | None = None,
    ):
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
        self._protocol_observer = observer
        self._observation_failed = False

    @property
    def observation_failed(self) -> bool:
        """Whether the current observer failed during this client invocation."""
        return self._observation_failed

    def set_protocol_observer(
        self, observer: Callable[[EngineObservation], None] | None
    ) -> None:
        """Bind an observer to this client and reset its invocation status."""
        if observer is not None and not callable(observer):
            raise TypeError("Protocol observer must be callable")
        self._protocol_observer = observer
        self._observation_failed = False

    def _observe(
        self,
        event_type: str,
        source_function: str,
        code_anchor: str,
        stage: str,
        state_scope: str = "none",
        *,
        contact: str | None = None,
        before_state: Any = _NO_STATE,
        after_state: Any = _NO_STATE,
        before_scope: str = "none",
        **details: Any,
    ) -> None:
        """Report detached facts without changing the engine's outcome."""
        observer = self._protocol_observer
        if observer is None or self._observation_failed:
            return
        try:
            # Function anchors stay valid as observation hooks move lines.
            # Call sites still carry the baseline line hint for trace review,
            # but the public anchor uses the actual function identifier.
            function_anchor = f"project2/src/messenger.py#{source_function}"
            observation = EngineObservation(
                event_type=event_type,
                source_function=source_function,
                code_anchor=function_anchor,
                stage=stage,
                state_scope=state_scope,
                actor=self._username,
                contact=contact,
                details=deepcopy(details),
                before_state=(
                    deepcopy(before_state) if before_state is not _NO_STATE else None
                ),
                after_state=(
                    deepcopy(after_state) if after_state is not _NO_STATE else None
                ),
                before_state_present=before_state is not _NO_STATE,
                after_state_present=after_state is not _NO_STATE,
                before_scope=before_scope,
            )
            observer(observation)
        except Exception:
            # Continue the original cryptographic operation. The adapter checks
            # this flag and discards the staged sandbox state and trace.
            self._observation_failed = True


    def generate_certificate(self, username: str) -> dict:
        """Create or return the public certificate for this client's identity."""
        if not isinstance(username, str) or not username:
            raise ValueError("Username must be a nonempty string")
        newly_generated = self._identity_keys is None
        if newly_generated:
            self._identity_keys = generate_eg()
            self._username = username
            self._observe(
                "IDENTITY_KEY_GENERATED",
                "MessengerClient.generate_certificate",
                "messenger.py:45-47",
                "certificate",
                public_key=self._identity_keys["public"],
            )
        elif username != self._username:
            raise ValueError("Client already has a different identity")
        certificate = {"username": username, "public": self._identity_keys["public"]}
        self._observe(
            "CERTIFICATE_GENERATED",
            "MessengerClient.generate_certificate",
            "messenger.py:41-50",
            "certificate",
            public_key=certificate["public"],
            newly_generated=newly_generated,
        )
        return certificate

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """Verify the CA signature before saving a contact's public key."""
        try:
            verified = verify_with_ecdsa(
                self.ca_public_key, str(certificate), signature
            )
        except Exception as error:
            self._observe(
                "CERTIFICATE_REJECTED",
                "MessengerClient.receive_certificate",
                "messenger.py:54",
                "certificate",
                status="error",
                error_type=type(error).__name__,
            )
            raise
        self._observe(
            "CERTIFICATE_VERIFICATION",
            "MessengerClient.receive_certificate",
            "messenger.py:54-55",
            "certificate",
            contact=(certificate.get("username") if isinstance(certificate, dict)
                     and isinstance(certificate.get("username"), str) else None),
            status="ok" if verified else "rejected",
            verified=verified,
            ca_public_key=self.ca_public_key,
            certificate=certificate,
            signature=signature,
        )
        if not verified:
            self._observe(
                "CERTIFICATE_REJECTED",
                "MessengerClient.receive_certificate",
                "messenger.py:55",
                "certificate",
                contact=(certificate.get("username") if isinstance(certificate, dict)
                         and isinstance(certificate.get("username"), str) else None),
                status="rejected",
                error_type="ValueError",
                error_message="Tampering detected!",
            )
            raise ValueError("Tampering detected!")
        username = certificate.get("username")
        public_key = certificate.get("public")
        if not isinstance(username, str) or not username:
            self._observe(
                "CERTIFICATE_REJECTED",
                "MessengerClient.receive_certificate",
                "messenger.py:56-59",
                "certificate",
                status="rejected",
                error_type="ValueError",
                error_message="Invalid certificate username",
            )
            raise ValueError("Invalid certificate username")
        if not isinstance(public_key, bytes):
            self._observe(
                "CERTIFICATE_REJECTED",
                "MessengerClient.receive_certificate",
                "messenger.py:57-61",
                "certificate",
                status="rejected",
                error_type="ValueError",
                error_message="Invalid certificate public key",
            )
            raise ValueError("Invalid certificate public key")
        previous = self.certs.get(username)
        if previous is not None and previous["public"] != public_key:
            self._observe(
                "CERTIFICATE_REJECTED",
                "MessengerClient.receive_certificate",
                "messenger.py:62-64",
                "certificate",
                contact=username,
                status="rejected",
                error_type="ValueError",
                error_message="Contact key changed",
                previous_public_key=previous["public"],
                public_key=public_key,
            )
            raise ValueError("Contact key changed; create a new session explicitly")
        self.certs[username] = {"username": username, "public": public_key}
        self._observe(
            "CONTACT_SAVED",
            "MessengerClient.receive_certificate",
            "messenger.py:65",
            "certificate",
            "committed",
            contact=username,
            public_key=public_key,
        )

    @staticmethod
    def _advance_chain(chain_key: bytes) -> tuple[bytes, bytes]:
        """Return the message key and the next chain key, in that order."""
        message_key = hmac_to_aes_key(chain_key, "IT4010E/message-key")
        next_chain_key = hmac_to_hmac_key(chain_key, "IT4010E/chain-key")
        return message_key, next_chain_key

    @staticmethod
    def _advance_root(
        root_key: bytes,
        local_private: bytes,
        peer_public: bytes,
        *,
        observe_shared: Callable[[bytes], None] | None = None,
    ) -> tuple[bytes, bytes]:
        """Return a new root key and a chain key from a DH step."""
        shared = compute_dh(local_private, peer_public)
        if observe_shared is not None:
            try:
                observe_shared(shared)
            except Exception:
                # Diagnostic callbacks never interrupt the existing DH/HKDF
                # sequence. Client-bound observers record their own failure.
                pass
        return hkdf(shared, root_key, "IT4010E/root-key")

    def _start_session(self, name: str, *, sending: bool) -> dict:
        """Build an initial state from the two certified identity keys."""
        if self._identity_keys is None or name not in self.certs:
            raise ValueError("Both identity and verified contact certificate are required")
        peer_identity = self.certs[name]["public"]
        root_key = compute_dh(self._identity_keys["private"], peer_identity)
        self._observe(
            "INITIAL_ROOT_DERIVED",
            "MessengerClient._start_session",
            "messenger.py:86-87",
            "setup",
            "candidate",
            contact=name,
            local_public_key=self._identity_keys["public"],
            peer_public_key=peer_identity,
            root_key=root_key,
        )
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
        self._observe(
            "CANDIDATE_CREATED",
            "MessengerClient._start_session",
            "messenger.py:88-98",
            "setup",
            "candidate",
            contact=name,
            before_state=None,
            after_state=state,
            before_scope="committed",
        )
        if sending:
            state["local"] = generate_eg()
            state["peer"] = peer_identity
            self._observe(
                "DH_KEY_GENERATED",
                "MessengerClient._start_session",
                "messenger.py:100",
                "setup",
                "candidate",
                contact=name,
                role="sender_initial_ratchet",
                public_key=state["local"]["public"],
                after_state=state,
            )
            previous_root = state["root"]
            new_root, send_chain = self._advance_root(
                root_key,
                state["local"]["private"],
                peer_identity,
                observe_shared=lambda shared: self._observe(
                    "DH_AGREEMENT_COMPLETED",
                    "MessengerClient._advance_root",
                    "messenger.py:79",
                    "setup",
                    "candidate",
                    contact=name,
                    step="initial_send",
                    local_public_key=state["local"]["public"],
                    peer_public_key=peer_identity,
                    shared_secret=shared,
                ),
            )
            state["root"], state["send_chain"] = new_root, send_chain
            self._observe(
                "ROOT_KEY_UPDATED",
                "MessengerClient._start_session",
                "messenger.py:102-104",
                "setup",
                "candidate",
                contact=name,
                step="initial_send",
                direction="send",
                previous_root=previous_root,
                new_root=new_root,
                chain_key=send_chain,
                after_state=state,
            )
        self._observe(
            "SESSION_INITIALIZED",
            "MessengerClient._start_session",
            "messenger.py:82-105",
            "setup",
            "candidate",
            contact=name,
            mode="send" if sending else "receive",
            after_state=state,
        )
        return state

    def _receive_ratchet(self, state: dict, peer_ratchet: bytes, *, contact: str | None = None) -> None:
        """Derive both chains in a candidate state after a peer DH change."""
        state["pn"] = state["ns"]
        state["ns"] = 0
        state["nr"] = 0
        state["peer"] = peer_ratchet
        self._observe(
            "RATCHET_COUNTERS_RESET",
            "MessengerClient._receive_ratchet",
            "messenger.py:109-112",
            "receive",
            "candidate",
            contact=contact,
            peer_public_key=peer_ratchet,
            pn=state["pn"],
            ns=state["ns"],
            nr=state["nr"],
            after_state=state,
        )
        previous_root = state["root"]
        new_root, recv_chain = self._advance_root(
            state["root"],
            state["local"]["private"],
            peer_ratchet,
            observe_shared=lambda shared: self._observe(
                "DH_AGREEMENT_COMPLETED",
                "MessengerClient._advance_root",
                "messenger.py:79",
                "receive",
                "candidate",
                contact=contact,
                step="receive",
                local_public_key=state["local"]["public"],
                peer_public_key=peer_ratchet,
                shared_secret=shared,
            ),
        )
        state["root"], state["recv_chain"] = new_root, recv_chain
        self._observe(
            "ROOT_KEY_UPDATED",
            "MessengerClient._receive_ratchet",
            "messenger.py:113-115",
            "receive",
            "candidate",
            contact=contact,
            step="receive",
            direction="receive",
            previous_root=previous_root,
            new_root=new_root,
            chain_key=recv_chain,
            after_state=state,
        )
        state["local"] = generate_eg()
        self._observe(
            "DH_KEY_GENERATED",
            "MessengerClient._receive_ratchet",
            "messenger.py:116",
            "receive",
            "candidate",
            contact=contact,
            role="receiver_new_ratchet",
            public_key=state["local"]["public"],
            after_state=state,
        )
        previous_root = state["root"]
        new_root, send_chain = self._advance_root(
            state["root"],
            state["local"]["private"],
            peer_ratchet,
            observe_shared=lambda shared: self._observe(
                "DH_AGREEMENT_COMPLETED",
                "MessengerClient._advance_root",
                "messenger.py:79",
                "receive",
                "candidate",
                contact=contact,
                step="new_send",
                local_public_key=state["local"]["public"],
                peer_public_key=peer_ratchet,
                shared_secret=shared,
            ),
        )
        state["root"], state["send_chain"] = new_root, send_chain
        self._observe(
            "ROOT_KEY_UPDATED",
            "MessengerClient._receive_ratchet",
            "messenger.py:117-119",
            "receive",
            "candidate",
            contact=contact,
            step="new_send",
            direction="send",
            previous_root=previous_root,
            new_root=new_root,
            chain_key=send_chain,
            after_state=state,
        )
        self._observe(
            "DH_RATCHET_EXECUTED",
            "MessengerClient._receive_ratchet",
            "messenger.py:107-119",
            "receive",
            "candidate",
            contact=contact,
            peer_public_key=peer_ratchet,
            after_state=state,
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
        committed_before = self.conns.get(name)
        state = self.conns.get(name)
        if state is None:
            state = self._start_session(name, sending=True)
        message_key, next_chain = self._advance_chain(state["send_chain"])
        self._observe(
            "MESSAGE_KEY_DERIVED",
            "MessengerClient._advance_chain",
            "messenger.py:68-72",
            "send",
            "candidate",
            contact=name,
            message_key=message_key,
            previous_chain=state["send_chain"],
            message_number=state["ns"],
            sender_dh=state["local"]["public"],
        )
        self._observe(
            "CHAIN_ADVANCED",
            "MessengerClient.send_message",
            "messenger.py:136",
            "send",
            "candidate",
            contact=name,
            direction="send",
            purpose="send",
            message_key=message_key,
            previous_chain=state["send_chain"],
            next_chain=next_chain,
            message_number=state["ns"],
            sender_dh=state["local"]["public"],
            applied=False,
            after_state=state,
        )
        header = {
            "dh": state["local"]["public"],
            "n": state["ns"],
            "pn": state["pn"],
            "receiver_iv": gen_random_salt(),
        }
        self._observe(
            "HEADER_CORE_BUILT",
            "MessengerClient.send_message",
            "messenger.py:137-142",
            "send",
            contact=name,
            header=header,
        )
        gov_ephemeral = generate_eg()
        self._observe(
            "DH_KEY_GENERATED",
            "MessengerClient.send_message",
            "messenger.py:143",
            "government",
            contact=name,
            role="government_ephemeral",
            public_key=gov_ephemeral["public"],
        )
        gov_shared = compute_dh(gov_ephemeral["private"], self.gov_public_key)
        self._observe(
            "GOVERNMENT_DH_AGREEMENT",
            "MessengerClient.send_message",
            "messenger.py:144",
            "government",
            contact=name,
            local_public_key=gov_ephemeral["public"],
            peer_public_key=self.gov_public_key,
            shared_secret=gov_shared,
        )
        gov_key = hmac_to_aes_key(gov_shared, gov_encryption_data_str)
        self._observe(
            "GOVERNMENT_WRAP_KEY_DERIVED",
            "MessengerClient.send_message",
            "messenger.py:145",
            "government",
            contact=name,
            wrap_key=gov_key,
        )
        gov_iv = gen_random_salt()
        c_gov = encrypt_with_gcm(gov_key, message_key, gov_iv)
        header.update({
            "v_gov": gov_ephemeral["public"],
            "c_gov": c_gov,
            "iv_gov": gov_iv,
        })
        self._observe(
            "GOVERNMENT_ENVELOPE_CREATED",
            "MessengerClient.send_message",
            "messenger.py:146-151",
            "government",
            contact=name,
            message_key=message_key,
            wrap_key=gov_key,
            iv=gov_iv,
            envelope=c_gov,
        )
        self._observe(
            "HEADER_BUILT",
            "MessengerClient.send_message",
            "messenger.py:137-151",
            "send",
            contact=name,
            header=header,
            field_order=tuple(header.keys()),
        )
        aad = self._header_data(header)
        ciphertext = encrypt_with_gcm(
            message_key, plaintext, header["receiver_iv"], aad
        )
        self._observe(
            "MESSAGE_ENCRYPTED",
            "MessengerClient.send_message",
            "messenger.py:152-154",
            "send",
            contact=name,
            message_key=message_key,
            iv=header["receiver_iv"],
            aad=aad,
            ciphertext=ciphertext,
            plaintext_length=len(ciphertext[0]),
        )
        candidate = dict(state, send_chain=next_chain, ns=state["ns"] + 1)
        self._observe(
            "SEND_STATE_CANDIDATE",
            "MessengerClient.send_message",
            "messenger.py:155",
            "send",
            "candidate",
            contact=name,
            before_state=committed_before,
            after_state=candidate,
            before_scope="committed" if committed_before is not None else "none",
        )
        self.conns[name] = candidate
        self._observe(
            "STATE_COMMITTED",
            "MessengerClient.send_message",
            "messenger.py:155",
            "send",
            "committed",
            contact=name,
            operation="send",
            before_state=committed_before,
            after_state=candidate,
            before_scope="committed" if committed_before is not None else "none",
        )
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

    def _buffer_skipped(self, state: dict, until: int, *, contact: str | None = None) -> None:
        """Save individual skipped keys without keeping old chain keys."""
        gap = until - state["nr"]
        if gap < 0:
            self._observe(
                "SKIP_RANGE_REJECTED",
                "MessengerClient._buffer_skipped",
                "messenger.py:182-184",
                "receive",
                "candidate",
                contact=contact,
                status="rejected",
                target=until,
                current=state["nr"],
                gap=gap,
                reason="counter_behind",
                after_state=state,
            )
            raise ValueError("Out-of-order or replayed message")
        if gap > self.MAX_SKIPPED:
            self._observe(
                "SKIP_RANGE_REJECTED",
                "MessengerClient._buffer_skipped",
                "messenger.py:185-186",
                "receive",
                "candidate",
                contact=contact,
                status="rejected",
                target=until,
                current=state["nr"],
                gap=gap,
                reason="skip_limit_exceeded",
                after_state=state,
            )
            raise ValueError("Message is too far ahead")
        if gap and state["recv_chain"] is None:
            self._observe(
                "SKIP_RANGE_REJECTED",
                "MessengerClient._buffer_skipped",
                "messenger.py:187-188",
                "receive",
                "candidate",
                contact=contact,
                status="rejected",
                target=until,
                current=state["nr"],
                gap=gap,
                reason="receiving_chain_missing",
                after_state=state,
            )
            raise ValueError("Missing receiving chain")
        pending = state["skipped"]
        self._observe(
            "SKIP_RANGE_CHECKED",
            "MessengerClient._buffer_skipped",
            "messenger.py:182-188",
            "receive",
            "candidate",
            contact=contact,
            target=until,
            current=state["nr"],
            gap=gap,
            capacity=self.MAX_SKIPPED,
            after_state=state,
        )
        while state["nr"] < until:
            if len(pending) == self.MAX_SKIPPED:
                evicted_id = next(iter(pending))
                evicted_key = pending.pop(evicted_id)
                self._observe(
                    "SKIPPED_KEY_EVICTED",
                    "MessengerClient._buffer_skipped",
                    "messenger.py:191-192",
                    "receive",
                    "candidate",
                    contact=contact,
                    entry_dh=evicted_id[0],
                    entry_n=evicted_id[1],
                    message_key=evicted_key,
                    skipped=pending,
                    after_state=state,
                )
            previous_chain = state["recv_chain"]
            message_key, state["recv_chain"] = self._advance_chain(state["recv_chain"])
            self._observe(
                "MESSAGE_KEY_DERIVED",
                "MessengerClient._advance_chain",
                "messenger.py:68-72",
                "receive",
                "candidate",
                contact=contact,
                message_key=message_key,
                previous_chain=previous_chain,
                message_number=state["nr"],
                sender_dh=state["peer"],
            )
            self._observe(
                "CHAIN_ADVANCED",
                "MessengerClient._buffer_skipped",
                "messenger.py:193-195",
                "receive",
                "candidate",
                contact=contact,
                direction="receive",
                purpose="skip",
                message_key=message_key,
                previous_chain=previous_chain,
                next_chain=state["recv_chain"],
                message_number=state["nr"],
                sender_dh=state["peer"],
                applied=True,
                after_state=state,
            )
            pending[(state["peer"], state["nr"])] = message_key
            key_n = state["nr"]
            state["nr"] += 1
            self._observe(
                "SKIPPED_KEY_STORED",
                "MessengerClient._buffer_skipped",
                "messenger.py:194-195",
                "receive",
                "candidate",
                contact=contact,
                entry_dh=state["peer"],
                entry_n=key_n,
                message_key=message_key,
                skipped=pending,
                after_state=state,
            )

    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """Authenticate a message before updating chains or the skipped-key cache."""
        try:
            header, ciphertext = message
        except Exception as error:
            self._observe(
                "RECEIVE_REJECTED",
                "MessengerClient.receive_message",
                "messenger.py:199",
                "receive",
                "committed",
                contact=name,
                status="rejected",
                error_type=type(error).__name__,
                error_message=str(error),
                before_state=self.conns.get(name) if isinstance(name, str) else _NO_STATE,
                after_state=self.conns.get(name) if isinstance(name, str) else _NO_STATE,
                before_scope="committed",
            )
            raise
        try:
            self._validate_header(header)
        except Exception as error:
            self._observe(
                "HEADER_VALIDATION_REJECTED",
                "MessengerClient._validate_header",
                "messenger.py:159-178",
                "receive",
                contact=name,
                status="rejected",
                error_type=type(error).__name__,
                error_message=str(error),
            )
            self._observe(
                "RECEIVE_REJECTED",
                "MessengerClient.receive_message",
                "messenger.py:200",
                "receive",
                "committed",
                contact=name,
                status="rejected",
                error_type=type(error).__name__,
                error_message=str(error),
                candidate_created=False,
                before_state=self.conns.get(name) if isinstance(name, str) else _NO_STATE,
                after_state=self.conns.get(name) if isinstance(name, str) else _NO_STATE,
                before_scope="committed",
            )
            raise
        self._observe(
            "HEADER_VALIDATION_PASSED",
            "MessengerClient._validate_header",
            "messenger.py:159-178",
            "receive",
            contact=name,
            status="ok",
            field_order=tuple(header.keys()),
            n=header["n"],
            pn=header["pn"],
        )
        previous = self.conns.get(name)
        if previous is None:
            try:
                state = self._start_session(name, sending=False)
            except Exception as error:
                self._observe(
                    "RECEIVE_REJECTED",
                    "MessengerClient.receive_message",
                    "messenger.py:201-203",
                    "receive",
                    status="rejected",
                    contact=name,
                    error_type=type(error).__name__,
                    error_message=str(error),
                    candidate_created=False,
                )
                raise
        else:
            state = dict(previous, skipped=previous["skipped"].copy())
            self._observe(
                "CANDIDATE_CREATED",
                "MessengerClient.receive_message",
                "messenger.py:204-205",
                "receive",
                "candidate",
                contact=name,
                before_state=previous,
                after_state=state,
                before_scope="committed",
            )

        key_id = (header["dh"], header["n"])
        pending = state["skipped"]
        try:
            cache_hit = key_id in pending
            self._observe(
                "SKIPPED_KEY_LOOKUP",
                "MessengerClient.receive_message",
                "messenger.py:207-209",
                "receive",
                "candidate",
                contact=name,
                dh_public_key=header["dh"],
                message_number=header["n"],
                cache_hit=cache_hit,
                after_state=state,
            )
            if cache_hit:
                message_key = pending.pop(key_id)
                self._observe(
                    "SKIPPED_KEY_CONSUMED",
                    "MessengerClient.receive_message",
                    "messenger.py:209-210",
                    "receive",
                    "candidate",
                    contact=name,
                    entry_dh=key_id[0],
                    entry_n=key_id[1],
                    message_key=message_key,
                    skipped=pending,
                    after_state=state,
                )
            else:
                dh_changed = header["dh"] != state["peer"]
                self._observe(
                    "PEER_DH_CHECKED",
                    "MessengerClient.receive_message",
                    "messenger.py:212",
                    "receive",
                    "candidate",
                    previous_peer=state["peer"],
                    incoming_peer=header["dh"],
                    changed=dh_changed,
                    after_state=state,
                )
                if dh_changed:
                    self._buffer_skipped(state, header["pn"], contact=name)
                    self._receive_ratchet(state, header["dh"], contact=name)
                self._buffer_skipped(state, header["n"], contact=name)
                if state["recv_chain"] is None:
                    raise ValueError("Missing receiving chain")
                previous_chain = state["recv_chain"]
                message_key, state["recv_chain"] = self._advance_chain(
                    state["recv_chain"]
                )
                self._observe(
                    "MESSAGE_KEY_DERIVED",
                    "MessengerClient._advance_chain",
                    "messenger.py:68-72",
                    "receive",
                    "candidate",
                    contact=name,
                    message_key=message_key,
                    previous_chain=previous_chain,
                    message_number=header["n"],
                    sender_dh=header["dh"],
                )
                state["nr"] += 1
                self._observe(
                    "CHAIN_ADVANCED",
                    "MessengerClient.receive_message",
                    "messenger.py:218-219",
                    "receive",
                    "candidate",
                    contact=name,
                    direction="receive",
                    purpose="receive",
                    message_key=message_key,
                    previous_chain=previous_chain,
                    next_chain=state["recv_chain"],
                    message_number=header["n"],
                    sender_dh=header["dh"],
                    applied=True,
                    after_state=state,
                )

            aad = self._header_data(header)
            self._observe(
                "DECRYPT_ATTEMPTED",
                "MessengerClient.receive_message",
                "messenger.py:221-223",
                "receive",
                "candidate",
                contact=name,
                message_key=message_key,
                iv=header["receiver_iv"],
                aad=aad,
                ciphertext=ciphertext,
                key_source="cached" if cache_hit else "derived",
                after_state=state,
            )
            plaintext = decrypt_with_gcm(
                message_key, ciphertext, header["receiver_iv"], aad
            )
            self._observe(
                "MESSAGE_AUTHENTICATED",
                "MessengerClient.receive_message",
                "messenger.py:221-223",
                "receive",
                "candidate",
                contact=name,
                plaintext_length=len(ciphertext[0]),
                key_source="cached" if cache_hit else "derived",
                after_state=state,
            )
        except Exception as error:
            normalized_type = type(error).__name__
            normalized_message = str(error)
            if normalized_type == "ValueError" and normalized_message == "MAC check failed":
                self._observe(
                    "AUTHENTICATION_FAILED",
                    "MessengerClient.receive_message",
                    "messenger.py:221-223",
                    "receive",
                    "candidate",
                    contact=name,
                    error_type=normalized_type,
                    error_message=normalized_message,
                )
            self._observe(
                "RECEIVE_REJECTED",
                "MessengerClient.receive_message",
                "messenger.py:197-224",
                "receive",
                status="rejected",
                contact=name,
                error_type=normalized_type,
                error_message=normalized_message,
                candidate_created=True,
            )
            self._observe(
                "CANDIDATE_DISCARDED",
                "MessengerClient.receive_message",
                "messenger.py:224",
                "receive",
                "candidate",
                status="rejected",
                contact=name,
                error_type=normalized_type,
                error_message=normalized_message,
                before_state=state,
                after_state=previous,
                before_scope="candidate",
            )
            raise
        self._observe(
            "RECEIVE_STATE_CANDIDATE",
            "MessengerClient.receive_message",
            "messenger.py:224",
            "receive",
            "candidate",
            contact=name,
            before_state=previous,
            after_state=state,
            before_scope="committed" if previous is not None else "none",
        )
        self.conns[name] = state
        self._observe(
            "STATE_COMMITTED",
            "MessengerClient.receive_message",
            "messenger.py:224",
            "receive",
            "committed",
            contact=name,
            operation="receive",
            before_state=previous,
            after_state=state,
            before_scope="committed" if previous is not None else "none",
        )
        return plaintext
