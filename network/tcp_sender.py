"""TCP sender/client for encrypted audio.

The sender connects to the receiver, reads the receiver's RSA public key,
wraps a fresh AES-256 session key with it, and then streams encrypted audio
frames.
"""
import queue
import socket
import threading

from crypto_engine import CryptoEngine
from network.framing import recv_json, send_frame, send_json


class TCPSender:
    def __init__(self, host, port=12347, passphrase="secret", on_status=None):
        self.host = host
        self.port = port
        # Kept for API symmetry with UDP; TCP uses an RSA handshake instead.
        self.passphrase = passphrase
        self.on_status = on_status or (lambda _s: None)

        self._sock = None
        self._running = False
        self._thread = None
        self._queue = queue.Queue()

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
        sock = None
        try:
            self.on_status(f"connecting to {self.host}:{self.port}")
            sock = socket.create_connection((self.host, self.port), timeout=10)
            self._sock = sock
            sock.settimeout(15)

            server_hello = recv_json(sock)
            public_key = CryptoEngine.parse_server_hello(server_hello)
            engine = CryptoEngine()
            client_hello = engine.make_client_hello(public_key)
            send_json(sock, client_hello)

            sock.settimeout(None)
            self.on_status(
                f"connected to {self.host}:{self.port}; "
                f"RSA handshake -> AES-256-CBC -> HMAC-SHA256"
            )

            while self._running:
                chunk = self._queue.get()
                if chunk is None:
                    break
                send_frame(sock, engine.encrypt_chunk(chunk))

            self.on_status("sender stopped")
        except Exception as ex:
            if self._running:
                self.on_status(f"sender error: {ex}")
        finally:
            self._running = False
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
