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
    gov_encryption_data_str
)

class MessengerClient:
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

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.

        Inputs:
            name: str
            plaintext: str

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        raise NotImplementedError("not implemented!")
        header = {}
        ciphertext = ""
        return header, ciphertext


    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))

        Returns:
            plaintext: str
        """
        raise NotImplementedError("not implemented!")
        header, ciphertext = message
        plaintext = ""
        return plaintext
