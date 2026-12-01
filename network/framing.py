"""Length-prefixed TCP framing shared by sender, receiver, and MITM."""
import json
import struct

MAX_FRAME = 8 * 1024 * 1024


def send_frame(sock, data):
    if len(data) > MAX_FRAME:
        raise ValueError("frame too large")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed")
        buf += chunk
    return bytes(buf)


def recv_frame(sock):
    header = recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    if length == 0:
        return b""
    if length > MAX_FRAME:
        raise ValueError("frame too large")
    return recv_exact(sock, length)


def send_json(sock, obj):
    send_frame(sock, json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def recv_json(sock):
    return json.loads(recv_frame(sock).decode("utf-8"))
