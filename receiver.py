"""Receiver node (Laptop R).

Examples:
  python receiver.py --port 12347
  python receiver.py --port 12347 --save received.wav
  python receiver.py --port 12347 --mode udp --psk secret
"""
import argparse
import os
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from audio import AudioPlayer, WavWriter, list_devices
from network.tcp_receiver import TCPReceiver
from network.udp_receiver import UDPReceiver


def main():
    parser = argparse.ArgumentParser(description="Secure audio receiver")
    parser.add_argument("--port", type=int, default=12347)
    parser.add_argument("--mode", choices=["tcp", "udp"], default="tcp")
    parser.add_argument("--psk", default="secret", help="PSK for UDP mode")
    parser.add_argument("--save", help="Write received audio to this WAV file")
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

    writer = WavWriter(args.save) if args.save else None
    player = None
    try:
        player = AudioPlayer()
        player.start()
    except Exception as ex:
        print(f"[receiver] audio output unavailable: {ex}")

    def on_audio(chunk):
        if writer is not None:
            writer.write(chunk)
        if player is not None:
            player.play(chunk)

    if args.mode == "udp":
        receiver = UDPReceiver(
            port=args.port, passphrase=args.psk,
            on_audio=on_audio, on_status=print,
        )
    else:
        receiver = TCPReceiver(
            port=args.port, passphrase=args.psk,
            on_audio=on_audio, on_status=print,
        )

    receiver.start()
    print(f"[receiver] started on 0.0.0.0:{args.port} ({args.mode})")
    if args.save:
        print(f"[receiver] saving audio to {args.save}")
    print("Press Ctrl+C to stop.")

    stop = {"flag": False}

    def on_signal(*_args):
        stop["flag"] = True

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    start = time.time()
    try:
        while not stop["flag"]:
            if args.duration and time.time() - start >= args.duration:
                break
            time.sleep(0.2)
    finally:
        receiver.stop()
        if player is not None:
            player.stop()
        if writer is not None:
            writer.close()
        print("[receiver] stopped")


if __name__ == "__main__":
    main()
