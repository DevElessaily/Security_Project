"""Compare the manual AES/DES implementations with pycryptodome (optional).

Run: python Tests/Verify.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from Ciphers import AES, DES, RSA
from crypto_engine import CryptoEngine

try:
    from Crypto.Cipher import AES as RefAES
    from Crypto.Cipher import DES as RefDES
    from Crypto.Util.Padding import pad
except ImportError:
    RefAES = RefDES = None

if RefAES is not None:
    key = os.urandom(32)
    iv = os.urandom(16)
    message = os.urandom(64)
    manual, _ = AES.encrypt(message, key, iv)
    reference = RefAES.new(key, RefAES.MODE_CBC, iv).encrypt(pad(message, 16))
    print("AES manual == pycryptodome:", manual == reference)

    key = os.urandom(8)
    iv = os.urandom(8)
    message = os.urandom(64)
    manual, _ = DES.encrypt(message, key, iv)
    reference = RefDES.new(key, RefDES.MODE_CBC, iv).encrypt(pad(message, 8))
    print("DES manual == pycryptodome:", manual == reference)
else:
    print("pycryptodome not installed; skipping library comparison")

key = os.urandom(16)
iv = os.urandom(16)
message = os.urandom(64)
ciphertext, _ = AES.encrypt(message, key, iv)
print("AES roundtrip:", AES.decrypt(ciphertext, key, iv) == message)

private_key, public_key = RSA.generate_keypair(512)
message = os.urandom(32)
ciphertext = RSA.encrypt(message, public_key)
print("RSA roundtrip:", RSA.decrypt(ciphertext, private_key) == message)

sender = CryptoEngine()
client_hello = sender.make_client_hello(public_key)
receiver = CryptoEngine()
receiver.accept_client_hello(private_key, client_hello)
data = os.urandom(256)
print(
    "Three-layer engine roundtrip:",
    receiver.decrypt_chunk(sender.encrypt_chunk(data)) == data,
)
