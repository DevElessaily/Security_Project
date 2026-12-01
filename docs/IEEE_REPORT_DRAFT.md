# A Three-Layer Secure Audio Communication System Using RSA, AES, and HMAC

**Authors:** [Student 1], [Student 2]
**Organization:** October University for Modern Sciences and Arts (MSA), Faculty of Computer Science
**Emails:** [student1@example.com], [student2@example.com]
**Course:** CS 401 Computer Security — Fall 2026

---

## Abstract

This paper presents a real-time secure audio communication system implemented in
Python. The system protects voice traffic with three cryptography algorithms used
in sequence: RSA-1024 for session-key transport, AES-256-CBC for audio
confidentiality, and HMAC-SHA256 for message integrity. Two network modes are
supported: a reliable one-to-one TCP mode (default port 12347) and a
one-to-many UDP broadcast mode that derives its symmetric keys from a pre-shared
passphrase. The system includes a Tkinter graphical interface, live microphone
streaming, WAV voice-message transfer, and a man-in-the-middle (MITM) proxy with
passive, active, and drop modes. A test suite of 21 automated tests covers the
cryptographic primitives, the end-to-end network paths, and MITM behaviour. The
results show that passive interception exposes only ciphertext, while active
modification is detected by HMAC verification before decryption.

**Keywords:** secure audio, RSA, AES, HMAC, socket programming, MITM, Python

## I. Introduction

Voice communication over local networks is increasingly common, yet raw audio
streams are easy to intercept and modify. The course project requires a
networked implementation that combines at least three cryptography algorithms
and demonstrates both passive and active cryptoanalysis. This work addresses the
problem with a hybrid cryptosystem and an explicit attacker model.

The main contributions are:

1. A sequential three-layer crypto pipeline: RSA key transport, AES-CBC
   encryption, and HMAC-SHA256 authentication.
2. A working 1:1 TCP audio link and a 1:M UDP broadcast mode.
3. A GUI and headless node scripts for a three-laptop demonstration
   (source, MITM, destination).
4. An automated test suite covering cryptography, integration, and MITM
   tamper detection.

## II. Related Work

Classical network security texts describe hybrid encryption as the standard way
to combine the key-distribution advantages of asymmetric cryptography with the
performance of symmetric ciphers [1]. AES is standardised by NIST [2], RSA
padding and key transport are described in PKCS#1 [3], and HMAC is standardised
in FIPS 198-1 [4]. Man-in-the-middle attacks are a standard threat in
unauthenticated key exchange [1]. This project applies those ideas to a
real-time audio stream and makes the attack visible through an explicit proxy.

## III. System Architecture

The system contains three roles:

- **Sender (Laptop S):** captures microphone samples or reads a WAV file,
  encrypts audio frames, and transmits them.
- **Receiver (Laptop R):** listens on `0.0.0.0:12347`, performs the handshake,
  decrypts frames, and plays or saves the audio.
- **MITM (Laptop M):** listens on port 12348, relays frames to the receiver, and
  optionally tampers with or drops them.

```
 +-------------+        TCP 12348        +-------------+        TCP 12347        +-------------+
 |  Sender S   | ----------------------> |   MITM M    | ----------------------> | Receiver R  |
 | mic / WAV   |   encrypted frames      | relay/attack|   encrypted frames      | speaker/WAV |
 +-------------+                         +-------------+                         +-------------+
```

The implementation is modular:

- `Ciphers/` contains manual AES, RSA, DES, and HMAC primitives.
- `crypto_engine.py` implements the three-layer frame engine and handshake.
- `network/` contains TCP/UDP senders, receivers, and framing.
- `audio.py` handles microphone, speaker, and WAV conversion.
- `gui.py` provides the Sender, Receiver, and MITM tabs.
- `mitm/mitm_proxy.py` implements passive, active, and drop attacks.
- `Tests/` contains unit and integration tests.

## IV. Cryptographic Design

### A. Layer 1 — RSA session-key transport

When the receiver starts, it generates a 1024-bit RSA key pair. It sends the
public key `(n, e)` to the sender in a `server_hello` frame. The sender generates
a fresh 256-bit AES session key `K_s`, encrypts it with RSA PKCS#1 v1.5, and
returns it in a `client_hello` frame:

```
C_k = RSA_Encrypt(PK_R, K_s)
```

The receiver decrypts `C_k` with its private key. The AES key is never sent in
plaintext, and it changes for every connection.

### B. Layer 2 — AES-256-CBC confidentiality

Each audio chunk `P_i` is padded with PKCS#7 and encrypted with a random 16-byte
IV `IV_i`:

```
C_i = AES-256-CBC_Encrypt(K_s, IV_i, P_i)
```

A random IV per chunk prevents identical audio chunks from producing identical
ciphertext.

### C. Layer 3 — HMAC-SHA256 integrity

The sender computes a tag over the IV and ciphertext:

```
T_i = HMAC-SHA256(K_m, IV_i || C_i)
```

where `K_m = SHA-256(K_s || "|hmac")`. The receiver verifies `T_i` before
decrypting. A modified byte therefore produces `HMAC verification failed`
instead of corrupted audio.

### D. Wire format

```
+----------+----------------+----------------+----------+
| IV (16B) | ct_len (4B BE) | ciphertext     | tag (32B)|
+----------+----------------+----------------+----------+
```

TCP adds a 4-byte big-endian frame length. Handshake messages are JSON objects
carried in the same length-prefixed framing.

### E. UDP broadcast mode

For one-to-many UDP, RSA key distribution to every receiver would require an
additional key server. Instead, the sender and receivers derive `K_s` and `K_m`
from a shared passphrase using SHA-256. The AES + HMAC frame format is unchanged.
This keeps the broadcast demo simple while still using three algorithms in the
overall project (RSA is used in TCP mode).

## V. Implementation

The system is implemented in Python 3.12 using only the standard library for
networking and cryptography, plus `numpy` and `sounddevice` for audio. The GUI is
built with `tkinter`. Threads handle audio capture, playback, TCP accept loops,
and MITM relay directions. Status messages are passed to the GUI through
thread-safe queues.

Audio is encoded as 16 kHz, mono, signed 16-bit PCM in 1024-sample chunks. A WAV
voice message is converted to this format, split into chunks, and paced in real
time so that a one-minute message takes about one minute to transmit.

## VI. Testing and Results

### A. Unit tests

`Tests/test_crypto.py` contains 15 tests:

- AES-128 and AES-256 NIST known-answer vectors
- AES-CBC round trips for several plaintext sizes
- RSA round trip, randomized padding, and over-long message rejection
- HMAC verification and tamper rejection
- PSK and RSA-handshake engine round trips
- Wrong-PSK and tampered-handshake rejection

### B. Integration tests

`Tests/test_network.py` contains 6 tests:

- TCP end-to-end encrypted audio
- Receiver survives client disconnect
- UDP end-to-end encrypted audio
- MITM passive relay
- MITM active tamper detection
- MITM drop mode

Command and result:

```text
python Tests/run_tests.py
Ran 21 tests in 1.876s
OK
```

### C. MITM results

| Mode | Attacker action | Receiver result |
|---|---|---|
| Passive | Relays and logs frames | Audio plays normally; only ciphertext is visible |
| Active | Flips one byte in audio frames | `HMAC verification failed`; audio breaks up |
| Drop | Drops audio frames | Audio stutters |

The active result confirms that integrity is checked before decryption and that
the attacker cannot forge a valid tag without `K_m`.

## VII. Discussion and Limitations

- RSA-1024 is used for classroom speed. A production system should use RSA-2048
  or an elliptic-curve key exchange.
- PKCS#1 v1.5 is used for readability. OAEP is recommended for new systems.
- The protocol does not provide forward secrecy or replay protection. A future
  version could use ephemeral Diffie-Hellman and sequence numbers.
- UDP broadcast uses a pre-shared key; key distribution to many receivers is out
  of scope.
- The MITM proxy demonstrates tampering but does not perform a full
  cryptographic attack on RSA or AES.

## VIII. Conclusion and Future Work

The project implements a complete secure audio pipeline with three cryptography
algorithms, a GUI, TCP and UDP modes, a three-laptop MITM demonstration, and an
automated test suite. Passive interception reveals only encrypted frames, while
active tampering is detected by HMAC. Future work includes ephemeral key
exchange, replay protection, Opus compression, and a signed key-exchange
handshake to prevent MITM key substitution.

## References

[1] W. Stallings, *Cryptography and Network Security: Principles and Practice*,
8th ed., Pearson, 2020.

[2] National Institute of Standards and Technology, *FIPS 197: Advanced
Encryption Standard (AES)*, 2001.

[3] RSA Laboratories, *PKCS #1 v2.2: RSA Cryptography Standard*, 2012.

[4] National Institute of Standards and Technology, *FIPS 198-1: The Keyed-Hash
Message Authentication Code (HMAC)*, 2008.

[5] Python Software Foundation, *socket — Low-level networking interface*,
Python 3 documentation.

## Appendix — Reproduction Commands

```powershell
pip install -r requirements.txt
python check_env.py
python main.py
python main.py --mode selftest
```

Three-laptop demo:

```powershell
# Receiver
python receiver.py --port 12347

# MITM
python mitm_runner.py --listen-port 12348 --target-host <RECEIVER_IP> --target-port 12347 --mode passive

# Sender
python sender.py --host <MITM_IP> --port 12348
```
