# CS401 Secure Audio Project

Real-time encrypted voice communication over TCP (1:1) or UDP broadcast (1:M),
with a Tkinter GUI, a three-layer cryptography pipeline, an optional
man-in-the-middle proxy, and headless test scripts.

> Course: Computer Security (CS 401), Fall 2026
> Algorithms: **RSA-1024 PKCS#1 v1.5 + AES-256-CBC + HMAC-SHA256**
> Default data port: **12347** — default MITM port: **12348**

## 1. What matches the course documentation

| Documentation requirement | Implementation |
|---|---|
| Combination of three cryptography algorithms in sequential layers | RSA key transport → AES-256-CBC confidentiality → HMAC-SHA256 integrity |
| GUI | `gui.py` (Sender / Receiver / MITM tabs) |
| Unit tests (≥ 5 cases) | `Tests/test_crypto.py` (15 cases) |
| Integration tests | `Tests/test_network.py` (6 cases: TCP, UDP, MITM passive/active/drop) |
| Final user acceptance test on 3 laptops | Section 7 below (Source → MITM → Destination) |
| Passive and active cryptoanalysis (MITM) | `mitm/mitm_proxy.py` modes `passive`, `active`, `drop` |
| 1:1 TCP setup | Section 6 |
| 1:M UDP broadcast setup | Section 6 |
| Voice message about one minute | Live microphone or `--file voice.wav` / GUI **Send WAV message** |
| TCP port 12347, receiver binds 0.0.0.0 | Defaults in GUI and CLI |

## 2. Project layout

```
security_project/
  main.py                  GUI / headless test entry point
  gui.py                   Tkinter interface (Sender, Receiver, MITM)
  audio.py                 microphone, speaker, WAV helpers
  crypto_engine.py         three-layer crypto engine and handshake
  sender.py                headless sender node
  receiver.py              headless receiver node
  mitm_runner.py           headless MITM node
  check_env.py             environment / audio-device check
  Ciphers/
    AES.py                 manual AES-128/192/256 CBC + PKCS#7
    RSA.py                 manual RSA PKCS#1 v1.5
    hmac.py                HMAC-SHA256 wrapper
    DES.py                 manual DES (kept for comparison / course reference)
  network/
    framing.py             length-prefixed frames + JSON handshake frames
    tcp_sender.py          TCP client with RSA handshake
    tcp_receiver.py        TCP server with RSA key pair
    udp_broadcast.py       UDP one-to-many sender
    udp_receiver.py        UDP receiver
  mitm/
    mitm_proxy.py          passive / active / drop TCP proxy
  Tests/
    test_crypto.py         unit tests
    test_network.py        integration tests
    Quick.py               fast smoke test
    Verify.py              optional comparison with pycryptodome
    run_tests.py           run everything
  examples/aes_text_demo/  old AES client/server classroom demo
  docs/
    IEEE_REPORT_DRAFT.md   IEEE-style paper draft
    SLIDES_OUTLINE.md      10-slide PowerPoint outline
  PROJECT_MAPPING.md       rubric-to-code mapping and acceptance checklist
```

## 3. Install and verify

Python **3.10+** is required (tested on Python 3.12, Windows 11).

```powershell
cd "C:\Courses_Level 4(1)\Security\security_project"
python -m pip install --upgrade pip
pip install -r requirements.txt
python check_env.py
```

`check_env.py` prints Python, `numpy`, `sounddevice`, `tkinter`, audio devices,
the laptop IPv4 address, and checks that the project imports correctly.

## 4. Run the GUI

```powershell
python main.py
```

Tabs:

- **Sender (Laptop S)** — mode, receiver/MITM IP, port, UDP PSK, Start/Stop Sender,
  Start/Stop Mic, Send WAV message.
- **Receiver (Laptop R)** — mode, listen port, UDP PSK, Start/Stop Receiver.
- **MITM (Laptop M)** — listen port 12348, target host/port, mode, tamper rate.

The receiver generates its RSA-1024 key pair when **Start Receiver** is pressed.
Start the receiver before the sender.

## 5. Cryptography pipeline

### TCP (1:1)

```
Sender                                                Receiver
  |                                                      |
  |<------------- server_hello {rsa_n, rsa_e} -----------|  RSA public key
  |                                                      |
  |-- client_hello {wrapped_key} ----------------------->|  RSA decrypts 32-byte AES key
  |                                                      |
  |-- frame: IV || len || AES-CBC(ciphertext) || HMAC -->|  verify HMAC, then AES decrypt
```

1. **RSA-1024 PKCS#1 v1.5** wraps a fresh random 256-bit AES session key.
2. **AES-256-CBC** encrypts each 1024-sample audio chunk with a random 16-byte IV.
3. **HMAC-SHA256** authenticates `IV || ciphertext`.

A tampered frame fails HMAC verification before decryption. This is what the
active MITM mode demonstrates.

### UDP broadcast (1:M)

RSA is not practical for a one-to-many broadcast without extra key distribution,
so UDP mode derives the AES-256 and HMAC-SHA256 keys from a shared passphrase
(PSK). The frame format is identical. All receivers must use the same PSK.

## 6. Network setups

### Case 1 — 1:1 over TCP

Find each laptop's IPv4 address (`ipconfig` on Windows).

| Laptop | Role | Settings |
|---|---|---|
| B | Receiver | Mode `TCP (1:1)`, port `12347` → **Start Receiver** |
| A | Sender | Mode `TCP (1:1)`, receiver IP = B's IP, port `12347` → **Start Sender**, then **Start Mic** |

### Full-duplex between two laptops

On each laptop, start the **Receiver** on port `12347`, then start the **Sender**
pointed at the other laptop's IP and port `12347`. Each microphone stream is
encrypted independently in its own direction.

### Case 2 — 1:M over UDP broadcast

Sender:

- Mode `UDP (broadcast)`
- Receiver IP/hosts: `<broadcast>` or a comma-separated list such as
  `10.10.165.239,10.10.165.240`
- Port `12347`, PSK must match every receiver
- **Start Sender** → **Start Mic**

Each receiver:

- Mode `UDP (broadcast)`, port `12347`, same PSK → **Start Receiver**

### Case 3 — 3 laptops: Sender → MITM → Receiver

Example addresses:

- S = `10.10.165.237`
- M = `10.10.165.238`
- R = `10.10.165.239`

**Receiver (R)**

1. `python main.py`
2. Receiver tab: `TCP (1:1)`, port `12347` → **Start Receiver**
3. Allow inbound TCP `12347` in the firewall.

**MITM (M)**

1. `python main.py`
2. MITM tab:
   - Listen port `12348`
   - Target host = R's IP (`10.10.165.239`)
   - Target port `12347`
   - Mode `passive`
   - Tamper rate `0.3`
3. **Start MITM**
4. Allow inbound TCP `12348` in the firewall.

**Sender (S)**

1. `python main.py`
2. Sender tab:
   - Mode `TCP (1:1)`
   - Receiver IP/hosts = **M's IP** (`10.10.165.238`), not R's IP
   - Port `12348`
3. **Start Sender** → **Start Mic**

Audio path: `S → M:12348 → R:12347`.

### MITM modes

| Mode | Effect | Expected receiver log |
|---|---|---|
| `passive` | Clean relay, frames logged | audio plays normally |
| `active` | Flips one byte in selected audio frames | `HMAC verification failed`, audio breaks up |
| `drop` | Drops selected audio frames | audio stutters |

The RSA handshake frames are always relayed untouched; only encrypted audio
frames are attacked.

## 7. Headless commands

Receiver:

```powershell
python receiver.py --port 12347
python receiver.py --port 12347 --save received.wav
python receiver.py --port 12347 --mode udp --psk secret
```

Sender:

```powershell
python sender.py --host <RECEIVER_IP> --port 12347
python sender.py --host <MITM_IP> --port 12348
python sender.py --host <RECEIVER_IP> --port 12347 --file voice.wav
python sender.py --host <broadcast> --port 12347 --mode udp --psk secret
```

MITM:

```powershell
python mitm_runner.py --listen-port 12348 --target-host <RECEIVER_IP> --target-port 12347 --mode passive
python mitm_runner.py --listen-port 12348 --target-host <RECEIVER_IP> --target-port 12347 --mode active --tamper-rate 0.3
python mitm_runner.py --listen-port 12348 --target-host <RECEIVER_IP> --target-port 12347 --mode drop --tamper-rate 0.3
```

Voice messages: the WAV file is converted to mono 16 kHz 16-bit PCM, split into
1024-sample chunks, and paced in real time. A one-minute file therefore takes
about one minute to transmit. Use `--save received.wav` on the receiver to keep
the received message for the acceptance test.

## 8. Tests

```powershell
python main.py --mode selftest
python Tests/run_tests.py
python Tests/Quick.py
python Tests/Verify.py
```

Current suite: **21 tests**, covering:

- AES-128 and AES-256 NIST known-answer vectors
- AES-CBC round trips and PKCS#7 padding
- RSA round trip, randomized PKCS#1 v1.5 padding, over-long message rejection
- HMAC verification and tamper rejection
- PSK and RSA-handshake crypto-engine round trips
- Wrong-PSK rejection and tampered-handshake rejection
- TCP end-to-end encrypted audio
- Receiver survives a client disconnect and keeps listening
- UDP end-to-end encrypted audio
- MITM passive relay, active tamper detection, and drop mode

`Tests/Verify.py` optionally compares the manual AES/DES code with
`pycryptodome`; install `pycryptodome` only for that comparison.

## 9. Firewall and troubleshooting

Allow the ports used by the role on each laptop:

```powershell
# Windows, Administrator PowerShell
New-NetFirewallRule -DisplayName "CS401 TCP 12347" -Direction Inbound -Protocol TCP -LocalPort 12347 -Action Allow
New-NetFirewallRule -DisplayName "CS401 UDP 12347" -Direction Inbound -Protocol UDP -LocalPort 12347 -Action Allow
New-NetFirewallRule -DisplayName "CS401 TCP 12348" -Direction Inbound -Protocol TCP -LocalPort 12348 -Action Allow
```

Common issues:

- **`WinError 10013` / access forbidden**: the port is already used or reserved.
  Check `Get-NetTCPConnection -LocalPort 8080`; choose another port such as `12347`.
- **Sender cannot connect**: receiver not started, wrong IP/port, firewall, or
  mobile-hotspot client isolation. Test with
  `Test-NetConnection <receiver-ip> -Port 12347`.
- **`HMAC verification failed`**: PSK mismatch in UDP mode, or active MITM
  tampering (expected during the demo).
- **No audio**: run `python check_env.py`; check the default input/output
  devices in Windows Sound settings.
- **Address already in use**: stop the previous process or choose a different port.

## 10. Notes on the old AES demo

The original `AES_client.py` / `AES_server.py` text-message demo is preserved in
`examples/aes_text_demo/`. It used `localhost:5000`, a fixed key/IV, and no
padding validation; it is not part of the documented audio system.
