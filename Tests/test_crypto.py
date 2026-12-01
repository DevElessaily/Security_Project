import os
import unittest

from Ciphers import AES, RSA
from Ciphers import hmac as hmac_layer
from crypto_engine import CryptoEngine


class TestAES(unittest.TestCase):
    def test_aes_128_nist_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(AES.encrypt_block(plaintext, key), expected)

    def test_aes_256_nist_vector(self):
        key = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f"
            "101112131415161718191a1b1c1d1e1f"
        )
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(AES.encrypt_block(plaintext, key), expected)

    def test_aes_cbc_roundtrip(self):
        key = os.urandom(32)
        for size in (0, 1, 15, 16, 17, 255, 1024):
            plaintext = os.urandom(size)
            iv = os.urandom(16)
            ciphertext, used_iv = AES.encrypt(plaintext, key, iv)
            self.assertEqual(used_iv, iv)
            self.assertEqual(AES.decrypt(ciphertext, key, iv), plaintext)


class TestRSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = RSA.generate_keypair(512)

    def test_rsa_roundtrip(self):
        message = os.urandom(32)
        ciphertext = RSA.encrypt(message, self.public_key)
        self.assertEqual(RSA.decrypt(ciphertext, self.private_key), message)

    def test_rsa_rejects_long_message(self):
        too_long = b"x" * (RSA.max_plaintext_len(self.public_key) + 1)
        with self.assertRaises(ValueError):
            RSA.encrypt(too_long, self.public_key)

    def test_rsa_padding_is_randomized(self):
        message = b"same message"
        first = RSA.encrypt(message, self.public_key)
        second = RSA.encrypt(message, self.public_key)
        self.assertNotEqual(first, second)
        self.assertEqual(RSA.decrypt(first, self.private_key), message)
        self.assertEqual(RSA.decrypt(second, self.private_key), message)


class TestHMAC(unittest.TestCase):
    def test_hmac_verify(self):
        key = os.urandom(32)
        data = b"authenticated payload"
        tag = hmac_layer.mac(key, data)
        self.assertTrue(hmac_layer.verify(key, data, tag))

    def test_hmac_rejects_tamper(self):
        key = os.urandom(32)
        data = b"authenticated payload"
        tag = hmac_layer.mac(key, data)
        self.assertFalse(hmac_layer.verify(key, data + b"!", tag))


class TestCryptoEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = RSA.generate_keypair(512)

    def test_psk_roundtrip(self):
        sender = CryptoEngine.from_psk("shared-secret")
        receiver = CryptoEngine.from_psk("shared-secret")
        for size in (1, 16, 1024):
            plaintext = os.urandom(size)
            packet = sender.encrypt_chunk(plaintext)
            self.assertEqual(receiver.decrypt_chunk(packet), plaintext)

    def test_psk_tamper_detected(self):
        sender = CryptoEngine.from_psk("shared-secret")
        receiver = CryptoEngine.from_psk("shared-secret")
        packet = bytearray(sender.encrypt_chunk(b"audio-frame"))
        packet[-1] ^= 0xFF
        with self.assertRaisesRegex(ValueError, "HMAC"):
            receiver.decrypt_chunk(bytes(packet))

    def test_wrong_psk_fails(self):
        sender = CryptoEngine.from_psk("sender-secret")
        receiver = CryptoEngine.from_psk("receiver-secret")
        packet = sender.encrypt_chunk(b"audio-frame")
        with self.assertRaises(ValueError):
            receiver.decrypt_chunk(packet)

    def test_rsa_handshake_and_audio_roundtrip(self):
        sender = CryptoEngine()
        client_hello = sender.make_client_hello(self.public_key)
        receiver = CryptoEngine()
        receiver.accept_client_hello(self.private_key, client_hello)
        plaintext = os.urandom(2048)
        self.assertEqual(
            receiver.decrypt_chunk(sender.encrypt_chunk(plaintext)), plaintext
        )

    def test_server_hello_roundtrip(self):
        hello = CryptoEngine.server_hello(self.public_key)
        self.assertEqual(CryptoEngine.parse_server_hello(hello), self.public_key)

    def test_rejects_short_payload(self):
        engine = CryptoEngine.from_psk("secret")
        with self.assertRaises(ValueError):
            engine.decrypt_chunk(b"short")

    def test_rejects_tampered_handshake(self):
        sender = CryptoEngine()
        hello = sender.make_client_hello(self.public_key)
        wrapped = list(hello["wrapped_key"])
        wrapped[len(wrapped) // 2] = "A" if wrapped[len(wrapped) // 2] != "A" else "B"
        hello["wrapped_key"] = "".join(wrapped)
        receiver = CryptoEngine()
        with self.assertRaises(ValueError):
            receiver.accept_client_hello(self.private_key, hello)


if __name__ == "__main__":
    unittest.main()
