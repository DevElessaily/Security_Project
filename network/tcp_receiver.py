"""TCP receiver/server for encrypted audio.

The receiver generates an RSA key pair, sends the public key to the sender,
receives the RSA-wrapped AES-256 session key, then decrypts framed audio.
"""
import socket
import threading

from crypto_engine import CryptoEngine, TCP_ALGORITHMS
from network.framing import recv_frame, recv_json, send_json
from Ciphers import RSA


class TCPReceiver:
    def __init__(self, host="0.0.0.0", port=12347, passphrase="secret",
                 on_audio=None, on_status=None, rsa_bits=1024):
        self.host = host
        self.port = port
        self.passphrase = passphrase
        self.on_audio = on_audio or (lambda _b: None)
        self.on_status = on_status or (lambda _s: None)
        self.rsa_bits = rsa_bits

        self._sock = None
        self._running = False
        self._thread = None
        self._conns = set()
        self._lock = threading.Lock()
        self._private_key = None
        self._public_key = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        with self._lock:
            conns = list(self._conns)
            self._conns.clear()
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass

    def _run(self):
        try:
            self.on_status(f"generating RSA-{self.rsa_bits} key pair...")
            self._private_key, self._public_key = RSA.generate_keypair(self.rsa_bits)
            self.on_status("RSA key pair ready")

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            sock.listen(5)
            sock.settimeout(0.5)
            self._sock = sock
            self.on_status(
                f"listening on {self.host}:{self.port} "
                f"({TCP_ALGORITHMS})"
            )

            while self._running:
                try:
                    conn, addr = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                conn.settimeout(15)
                with self._lock:
                    self._conns.add(conn)
                self.on_status(f"connected from {addr}; waiting for RSA handshake")
                threading.Thread(
                    target=self._handle, args=(conn, addr), daemon=True
                ).start()
        except Exception as ex:
            self.on_status(f"receiver error: {ex}")
        finally:
            self._running = False
            self.on_status("receiver stopped")

    def _handle(self, conn, addr):
        engine = CryptoEngine()
        try:
            send_json(conn, CryptoEngine.server_hello(self._public_key))
            hello = recv_json(conn)
            engine.accept_client_hello(self._private_key, hello)
            conn.settimeout(None)
            self.on_status(
                f"session established with {addr}: "
                f"RSA handshake -> AES-256-CBC -> HMAC-SHA256"
            )

            while self._running:
                packet = recv_frame(conn)
                if not packet:
                    break
                try:
                    audio = engine.decrypt_chunk(packet)
                    self.on_audio(audio)
                except Exception as ex:
                    self.on_status(f"decrypt error from {addr}: {ex}")
        except ConnectionError:
            pass
        except Exception as ex:
            if self._running:
                self.on_status(f"connection error from {addr}: {ex}")
        finally:
            with self._lock:
                self._conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass
            if self._running:
                self.on_status(f"client {addr} disconnected; still listening")
