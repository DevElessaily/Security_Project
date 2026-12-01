"""UDP receiver for one-to-many broadcast mode."""
import socket
import threading

from crypto_engine import CryptoEngine, UDP_ALGORITHMS


class UDPReceiver:
    def __init__(self, host="0.0.0.0", port=12347, passphrase="secret",
                 on_audio=None, on_status=None):
        self.host = host
        self.port = port
        self.engine = CryptoEngine.from_psk(passphrase)
        self.on_audio = on_audio or (lambda _b: None)
        self.on_status = on_status or (lambda _s: None)
        self._sock = None
        self._running = False
        self._thread = None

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

    def _run(self):
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.host, self.port))
            self._sock.settimeout(0.5)
            self.on_status(
                f"listening (udp) on {self.host}:{self.port} "
                f"({UDP_ALGORITHMS})"
            )
            while self._running:
                try:
                    packet, _addr = self._sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    audio = self.engine.decrypt_chunk(packet)
                    self.on_audio(audio)
                except Exception as ex:
                    self.on_status(f"decrypt error: {ex}")
            self.on_status("udp receiver stopped")
        except Exception as ex:
            self.on_status(f"udp receiver error: {ex}")
        finally:
            self._running = False
