"""Sender node (Laptop S).

Examples:
  python sender.py --host 10.10.165.238 --port 12347
  python sender.py --host 10.10.165.238 --port 12347 --file voice.wav
  python sender.py --host <broadcast> --port 12347 --mode udp --psk secret
"""
import argparse
import os
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from audio import AudioCapture, list_devices, read_wav_as_pcm16k
from network.tcp_sender import TCPSender
from network.udp_broadcast import UDPSender

CHUNK_BYTES = 1024 * 2  # 1024 int16 samples


def build_sender(args):
    if args.mode == "udp":
        return UDPSender(
            broadcast_addr=args.host,
            port=args.port,
            passphrase=args.psk,
            on_status=print,
        )
    return TCPSender(host=args.host, port=args.port,
                     passphrase=args.psk, on_status=print)


def main():
    parser = argparse.ArgumentParser(description="Secure audio sender")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Receiver IP, MITM IP, <broadcast>, or comma list")
    parser.add_argument("--port", type=int, default=12347)
    parser.add_argument("--mode", choices=["tcp", "udp"], default="tcp")
    parser.add_argument("--psk", default="secret", help="PSK for UDP mode")
    parser.add_argument("--file", help="Send a WAV voice message instead of the mic")
    parser.add_argument("--duration", type=float, default=0,
                        help="Stop after N seconds (0 = until Ctrl+C)")
    parser.add_argument("--list-devices", action="store_true")
    args = parser.parse_args()

    if args.list_devices:
        for index, device in enumerate(list_devices()):
            print(index, device["name"],
                  "in=", device["max_input_channels"],
                  "out=", device["max_output_channels"])
        return

    sender = build_sender(args)
    sender.start()

    capture = None
    stop = {"flag": False}

    def on_signal(*_args):
        stop["flag"] = True

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    try:
        if args.file:
            pcm = read_wav_as_pcm16k(args.file)
            print(f"[sender] sending WAV {args.file} ({len(pcm)} bytes)")
            for offset in range(0, len(pcm), CHUNK_BYTES):
                if stop["flag"]:
                    break
                sender.enqueue(pcm[offset:offset + CHUNK_BYTES])
                time.sleep(1024 / 16000.0)
            time.sleep(1.0)
        else:
            time.sleep(1.0)
            capture = AudioCapture(on_chunk=lambda chunk: sender.enqueue(chunk))
            capture.start()
            print(f"[sender] mic started -> {args.host}:{args.port} ({args.mode})")
            print("Press Ctrl+C to stop.")
            start = time.time()
            while not stop["flag"]:
                if args.duration and time.time() - start >= args.duration:
                    break
                time.sleep(0.2)
    finally:
        if capture is not None:
            capture.stop()
        sender.stop()
        print("[sender] stopped")


if __name__ == "__main__":
    main()
