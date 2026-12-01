"""Man-in-the-middle TCP proxy used to demonstrate passive and active attacks.

The proxy relays the RSA handshake untouched, then can:
  passive : relay encrypted audio frames and log them
  active  : flip one byte in selected encrypted frames (HMAC must fail)
  drop    : drop selected encrypted frames (audio stutters)
"""
import json
import random
import socket
import struct
import threading

from network.framing import recv_exact


class MITMProxy:
    def __init__(self, listen_port=12348, target_host="127.0.0.1",
                 target_port=12347, mode="passive", tamper_rate=0.3,
                 on_log=None):
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.mode = mode
        self.tamper_rate = tamper_rate
        self.on_log = on_log or (lambda _s: None)

        self._sock = None
        self._running = False
        self._thread = None
        self._active = set()
        self._lock = threading.Lock()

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
            active = list(self._active)
            self._active.clear()
        for conn in active:
            try:
                conn.close()
            except OSError:
                pass

    def _run(self):
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind(("0.0.0.0", self.listen_port))
            self._sock.listen(5)
            self._sock.settimeout(0.5)
            self.on_log(
                f"MITM listening on 0.0.0.0:{self.listen_port} -> "
                f"{self.target_host}:{self.target_port} mode={self.mode}"
            )
            while self._running:
                try:
                    client, addr = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                self.on_log(f"MITM connection from {addr}")
                threading.Thread(
                    target=self._relay, args=(client,), daemon=True
                ).start()
        except Exception as ex:
            self.on_log(f"MITM error: {ex}")
        finally:
            self._running = False
            self.on_log("MITM stopped")

    def _relay(self, client):
        upstream = None
        try:
            upstream = socket.create_connection(
                (self.target_host, self.target_port), timeout=10
            )
        except Exception as ex:
            self.on_log(f"MITM upstream failed: {ex}")
            try:
                client.close()
            except OSError:
                pass
            return

        with self._lock:
            self._active.add(client)
            self._active.add(upstream)

        t1 = threading.Thread(
            target=self._forward, args=(client, upstream, "C->S"), daemon=True
        )
        t2 = threading.Thread(
            target=self._forward, args=(upstream, client, "S->C"), daemon=True
        )
        t1.start()
        t2.start()
        t1.join()
        # Unblock the other direction and release resources.
        for conn in (client, upstream):
            try:
                conn.close()
            except OSError:
                pass
        t2.join(timeout=2)

        with self._lock:
            self._active.discard(client)
            self._active.discard(upstream)

    def _forward(self, src, dst, label):
        while self._running:
            try:
                header = recv_exact(src, 4)
                (length,) = struct.unpack(">I", header)
                payload = recv_exact(src, length) if length else b""
            except Exception:
                break

            handshake = self._is_handshake(payload)
            out = payload
            status = "relay"

            if not handshake and self.mode == "active" \
                    and random.random() < self.tamper_rate and payload:
                idx = random.randrange(len(payload))
                out = payload[:idx] + bytes([payload[idx] ^ 0xFF]) + payload[idx + 1:]
                status = f"TAMPERED byte {idx}"
            elif not handshake and self.mode == "drop" \
                    and random.random() < self.tamper_rate:
                self.on_log(f"{label} DROPPED frame {length} bytes")
                continue

            if handshake:
                kind = self._handshake_type(payload)
                self.on_log(f"{label} HANDSHAKE {kind} ({length} bytes)")
            else:
                self.on_log(f"{label} {status} frame {length} bytes")

            try:
                dst.sendall(struct.pack(">I", len(out)) + out)
            except OSError:
                break

    @staticmethod
    def _is_handshake(payload):
        try:
            obj = json.loads(payload.decode("utf-8"))
        except Exception:
            return False
        return isinstance(obj, dict) and obj.get("type") in (
            "server_hello", "client_hello"
        )

    @staticmethod
    def _handshake_type(payload):
        try:
            return json.loads(payload.decode("utf-8")).get("type", "?")
        except Exception:
            return "?"
