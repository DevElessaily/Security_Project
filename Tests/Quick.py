"""Fast smoke test: python Tests/Quick.py"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from Ciphers import RSA
from crypto_engine import CryptoEngine

private_key, public_key = RSA.generate_keypair(512)

sender = CryptoEngine()
client_hello = sender.make_client_hello(public_key)
receiver = CryptoEngine()
receiver.accept_client_hello(private_key, client_hello)

payload = os.urandom(1024)
packet = sender.encrypt_chunk(payload)
assert receiver.decrypt_chunk(packet) == payload

print("Quick smoke test: PASS")
