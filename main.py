"""Entry point for the CS401 secure audio project.

  python main.py                 # Tkinter GUI
  python main.py --mode selftest # headless test suite (no audio hardware)
"""
import argparse
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)


def run_selftest():
    loader = unittest.TestLoader()
    suite = loader.discover(os.path.join(ROOT, "Tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main():
    parser = argparse.ArgumentParser(description="CS401 secure audio")
    parser.add_argument("--mode", choices=["gui", "selftest"], default="gui")
    args = parser.parse_args()

    if args.mode == "selftest":
        raise SystemExit(run_selftest())

    from gui import main as gui_main
    gui_main()


if __name__ == "__main__":
    main()
