# PowerPoint Outline (10 slides)

Use screenshots from the GUI and the MITM logs as figures. Keep each slide to
5–7 bullets and one visual.

## Slide 1 — Title

- A Three-Layer Secure Audio Communication System
- RSA + AES + HMAC
- Course: CS 401 Computer Security — Fall 2026
- Authors, organization, emails
- Date

## Slide 2 — Problem and Objectives

- Voice traffic on a LAN is easy to intercept and modify
- Goal: confidential, authenticated real-time audio
- Requirements: 3 crypto algorithms, GUI, 1:1 and 1:M, MITM demo, tests
- Threat model: passive eavesdropper and active MITM

## Slide 3 — System Architecture

- Figure: Sender → MITM → Receiver (ports 12348 → 12347)
- Sender: microphone/WAV → encrypt → send
- Receiver: receive → verify → decrypt → play/save
- MITM: passive / active / drop
- Modular code layout

## Slide 4 — Three-Layer Cryptography

- Layer 1: RSA-1024 PKCS#1 v1.5 wraps a fresh AES-256 session key
- Layer 2: AES-256-CBC with a random IV per chunk
- Layer 3: HMAC-SHA256 over IV || ciphertext
- Frame format diagram
- Why the order matters: verify integrity before decrypt

## Slide 5 — Handshake

- Receiver sends `server_hello` with RSA public key
- Sender sends `client_hello` with RSA-wrapped AES key
- Both sides derive the HMAC key from the session key
- MITM relays handshake untouched in the demo
- Diagram of the message exchange

## Slide 6 — Implementation

- Python 3.12, sockets, threading, tkinter, numpy, sounddevice
- 16 kHz mono 16-bit PCM, 1024-sample chunks
- GUI tabs: Sender, Receiver, MITM
- WAV voice-message mode for a one-minute input
- Headless scripts for each laptop

## Slide 7 — Testing

- 21 automated tests: 15 unit + 6 integration
- AES NIST vectors, RSA round trip, HMAC tamper
- TCP/UDP end-to-end
- MITM passive/active/drop
- Table of pass results

## Slide 8 — MITM Results

- Passive: ciphertext only, audio plays normally
- Active: `HMAC verification failed`, audio breaks up
- Drop: audio stutters
- Screenshot of receiver log and MITM log
- Conclusion: integrity check detects tampering

## Slide 9 — Limitations and Future Work

- RSA-1024 and PKCS#1 v1.5 for classroom speed
- No forward secrecy or replay protection
- UDP uses a pre-shared key
- Future: RSA-2048/OAEP, ephemeral DH, sequence numbers, Opus
- Signed key exchange to stop key substitution

## Slide 10 — Conclusion and Demo

- Three algorithms in sequence: RSA → AES → HMAC
- Working GUI, 1:1 TCP, 1:M UDP, 3-laptop MITM
- Automated tests pass
- Live demo or recorded video
- Questions
