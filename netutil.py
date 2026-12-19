"""netutil.py - length-prefixed JSON messages over TCP."""
import json
import struct

MAX_MSG = 1 << 20


def send_msg(sock, obj: dict) -> None:
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf += chunk
    return buf


def recv_msg(sock) -> dict:
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > MAX_MSG:
        raise ConnectionError("message too large")
    return json.loads(_recv_exact(sock, length).decode())
