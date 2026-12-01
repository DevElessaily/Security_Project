"""Environment check: python check_env.py"""
import os
import socket
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

print("Python:", sys.version)

missing = []
for module in ("numpy", "sounddevice", "tkinter"):
    try:
        imported = __import__(module)
        print(f"[OK] {module}: {getattr(imported, '__version__', 'ok')}")
    except Exception as ex:
        missing.append(module)
        print(f"[MISSING] {module}: {ex}")

try:
    import sounddevice as sd
    devices = sd.query_devices()
    print(f"Audio devices: {len(devices)}")
    for index, device in enumerate(devices):
        print(
            f"  {index}: {device['name']} "
            f"(in={device['max_input_channels']}, "
            f"out={device['max_output_channels']})"
        )
except Exception as ex:
    print("Audio device query failed:", ex)

try:
    addresses = set()
    for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
        addresses.add(info[4][0])
    for address in sorted(addresses):
        if not address.startswith("127."):
            print("Local IPv4:", address)
except Exception as ex:
    print("IP lookup failed:", ex)

try:
    import crypto_engine  # noqa: F401
    from network.tcp_receiver import TCPReceiver  # noqa: F401
    from network.tcp_sender import TCPSender  # noqa: F401
    from network.udp_receiver import UDPReceiver  # noqa: F401
    from network.udp_broadcast import UDPSender  # noqa: F401
    from mitm.mitm_proxy import MITMProxy  # noqa: F401
    print("[OK] Project imports")
except Exception as ex:
    print("[FAIL] Project imports:", ex)

if missing:
    print("\nInstall missing packages: pip install -r requirements.txt")
    raise SystemExit(1)

print("\nEnvironment OK. Default ports: TCP/UDP 12347, MITM 12348.")
