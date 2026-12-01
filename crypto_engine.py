"""Three-layer crypto engine used by the secure audio project.

TCP mode (the main demo):
    1. RSA-1024 PKCS#1 v1.5 wraps a fresh AES-256 session key.
    2. AES-256-CBC encrypts each audio chunk.
    3. HMAC-SHA256 authenticates the IV and ciphertext.

UDP broadcast mode:
    The RSA handshake is not practical for one-to-many broadcast, so both
    sides derive the AES and HMAC keys from a shared passphrase (PSK).

The order above is the "sequential layers" required by the course project:
key transport -> confidentiality -> integrity.
"""
import base64
import hashlib
import os
import struct

from Ciphers import AES, RSA
from Ciphers import hmac as hmac_layer

PROTOCOL_VERSION = 1
TCP_ALGORITHMS = "RSA-1024-PKCS1v1.5 + AES-256-CBC + HMAC-SHA256"
UDP_ALGORITHMS = "PSK-SHA256 + AES-256-CBC + HMAC-SHA256"

AES_KEY_LEN = 32
IV_LEN = 16
TAG_LEN = 32
MIN_PAYLOAD_LEN = IV_LEN + 4 + 16 + TAG_LEN


def _derive_psk_keys(passphrase):
    seed = hashlib.sha256(b"CS401-PSK|" + passphrase.encode("utf-8")).digest()
    aes_key = hashlib.sha256(seed + b"|aes").digest()
    hmac_key = hashlib.sha256(seed + b"|hmac").digest()
    return aes_key, hmac_key


class CryptoEngine:
    def __init__(self, aes_key=None, hmac_key=None):
        self.aes_key = aes_key
        self.hmac_key = hmac_key

    # ------------------------------------------------------------------
    # Key setup
    # ------------------------------------------------------------------
    @classmethod
    def from_psk(cls, passphrase):
        aes_key, hmac_key = _derive_psk_keys(passphrase)
        return cls(aes_key, hmac_key)

    @classmethod
    def from_session_key(cls, session_key):
        if len(session_key) != AES_KEY_LEN:
            raise ValueError("AES session key must be 32 bytes")
        hmac_key = hashlib.sha256(session_key + b"|hmac").digest()
        return cls(session_key, hmac_key)

    def _require_keys(self):
        if self.aes_key is None or self.hmac_key is None:
            raise ValueError("crypto engine has no session keys")

    # ------------------------------------------------------------------
    # TCP handshake messages
    # ------------------------------------------------------------------
    @staticmethod
    def server_hello(public_key):
        n, e = public_key
        return {
            "type": "server_hello",
            "version": PROTOCOL_VERSION,
            "algorithms": TCP_ALGORITHMS,
            "rsa_n": n,
            "rsa_e": e,
        }

    @staticmethod
    def parse_server_hello(message):
        if not isinstance(message, dict) or message.get("type") != "server_hello":
            raise ValueError("expected server_hello")
        if int(message.get("version", 0)) != PROTOCOL_VERSION:
            raise ValueError("unsupported protocol version")
        return RSA.load_public({"n": message["rsa_n"], "e": message["rsa_e"]})

    def make_client_hello(self, public_key):
        session_key = os.urandom(AES_KEY_LEN)
        wrapped = RSA.encrypt(session_key, public_key)
        self.aes_key = session_key
        self.hmac_key = hashlib.sha256(session_key + b"|hmac").digest()
        return {
            "type": "client_hello",
            "version": PROTOCOL_VERSION,
            "algorithms": TCP_ALGORITHMS,
            "wrapped_key": base64.b64encode(wrapped).decode("ascii"),
        }

    def accept_client_hello(self, private_key, message):
        if not isinstance(message, dict) or message.get("type") != "client_hello":
            raise ValueError("expected client_hello")
        if int(message.get("version", 0)) != PROTOCOL_VERSION:
            raise ValueError("unsupported protocol version")
        try:
            wrapped = base64.b64decode(message["wrapped_key"], validate=True)
        except Exception as ex:
            raise ValueError("invalid wrapped key") from ex
        session_key = RSA.decrypt(wrapped, private_key)
        if len(session_key) != AES_KEY_LEN:
            raise ValueError("invalid AES session key length")
        self.aes_key = session_key
        self.hmac_key = hashlib.sha256(session_key + b"|hmac").digest()

    # ------------------------------------------------------------------
    # Audio frames
    # ------------------------------------------------------------------
    def encrypt_chunk(self, plaintext):
        self._require_keys()
        iv = os.urandom(IV_LEN)
        ciphertext, _ = AES.encrypt(plaintext, self.aes_key, iv)
        tag = hmac_layer.mac(self.hmac_key, iv + ciphertext)
        return iv + struct.pack(">I", len(ciphertext)) + ciphertext + tag

    def decrypt_chunk(self, payload):
        self._require_keys()
        if len(payload) < MIN_PAYLOAD_LEN:
            raise ValueError("payload too short")

        iv = payload[:IV_LEN]
        (ciphertext_len,) = struct.unpack(">I", payload[IV_LEN:IV_LEN + 4])
        if ciphertext_len == 0 or ciphertext_len % 16 != 0:
            raise ValueError("invalid ciphertext length")
        expected = IV_LEN + 4 + ciphertext_len + TAG_LEN
        if len(payload) != expected:
            raise ValueError("frame length mismatch")

        ciphertext = payload[IV_LEN + 4:IV_LEN + 4 + ciphertext_len]
        tag = payload[-TAG_LEN:]
        if not hmac_layer.verify(self.hmac_key, iv + ciphertext, tag):
            raise ValueError("HMAC verification failed")
        return AES.decrypt(ciphertext, self.aes_key, iv)
