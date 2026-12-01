"""MITM node (Laptop M).

Example:
  python mitm_runner.py --listen-port 12348 --target-host 10.10.165.239 \
      --target-port 12347 --mode passive
"""
import argparse
import os
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mitm.mitm_proxy import MITMProxy


def main():
    parser = argparse.ArgumentParser(description="MITM audio proxy")
    parser.add_argument("--listen-port", type=int, default=12348)
    parser.add_argument("--target-host", default="127.0.0.1")
    parser.add_argument("--target-port", type=int, default=12347)
    parser.add_argument("--mode", choices=["passive", "active", "drop"],
                        default="passive")
    parser.add_argument("--tamper-rate", type=float, default=0.3)
    parser.add_argument("--duration", type=float, default=0,
                        help="Stop after N seconds (0 = until Ctrl+C)")
    args = parser.parse_args()

    mitm = MITMProxy(
        listen_port=args.listen_port,
        target_host=args.target_host,
        target_port=args.target_port,
        mode=args.mode,
        tamper_rate=args.tamper_rate,
        on_log=print,
    )
    mitm.start()
    print(
        f"[mitm] listening on 0.0.0.0:{args.listen_port} -> "
        f"{args.target_host}:{args.target_port} mode={args.mode} "
        f"rate={args.tamper_rate}"
    )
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
        mitm.stop()
        print("[mitm] stopped")


if __name__ == "__main__":
    main()
