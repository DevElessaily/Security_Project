"""UDP broadcast / multi-target sender (one-to-many mode)."""
import queue
import socket
import threading

from crypto_engine import CryptoEngine, UDP_ALGORITHMS


class UDPSender:
    def __init__(self, broadcast_addr="<broadcast>", port=12347,
                 passphrase="secret", on_status=None):
        if "," in broadcast_addr:
            self.targets = [x.strip() for x in broadcast_addr.split(",") if x.strip()]
            self.broadcast = False
        elif broadcast_addr == "<broadcast>":
            self.targets = ["<broadcast>"]
            self.broadcast = True
        else:
            self.targets = [broadcast_addr]
            self.broadcast = False

        self.port = port
        self.engine = CryptoEngine.from_psk(passphrase)
        self.on_status = on_status or (lambda _s: None)
        self._queue = queue.Queue()
        self._running = False
        self._sock = None
        self._thread = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def enqueue(self, chunk):
        if self._running:
            self._queue.put(chunk)

    def stop(self):
        self._running = False
        self._queue.put(None)
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _run(self):
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            if self.broadcast:
                self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            self.on_status(
                f"broadcasting to {self.targets}:{self.port} "
                f"({UDP_ALGORITHMS})"
            )
            while self._running:
                chunk = self._queue.get()
                if chunk is None:
                    break
                packet = self.engine.encrypt_chunk(chunk)
                for target in self.targets:
                    try:
                        self._sock.sendto(packet, (target, self.port))
                    except Exception as ex:
                        self.on_status(f"send error to {target}: {ex}")
            self.on_status("udp sender stopped")
        except Exception as ex:
            self.on_status(f"udp sender error: {ex}")
        finally:
            self._running = False
