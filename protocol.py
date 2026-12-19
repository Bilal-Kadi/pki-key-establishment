"""
protocol.py - GUI-independent implementation of the three phases between Client 1 (Initiator A)
and Client 2 (Responder B), all over ONE TCP connection:

  Phase 1  certificate exchange   C_A <-> C_B   (+ verification against the CA public key)
  Phase 2  master key Km          4 messages, public-key based
  Phase 3  session key Ks         3 messages, using Km
  (+ SecureChannel: AES-256-GCM chat protected by Ks)
"""
import json
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from crypto_utils import *
from netutil import send_msg, recv_msg


class ProtocolError(Exception):
    pass


class PeerAborted(ProtocolError):
    pass


@dataclass
class Ctx:
    my_id: str
    priv: object
    cert: dict
    ca_pub: object
    log: Callable[[str], None]
    expected_peer: Optional[str] = None   # if set, peer certificate subject must equal this
    tamper_cert: bool = False             # attack demo: send a modified certificate
    wrong_nonce: bool = False             # attack demo: send a wrong N2 in phase-2 message 3


@dataclass
class Result:
    km: bytes
    ks: bytes
    peer_id: str
    peer_cert: dict


def _recv(sock, expected: str) -> dict:
    m = recv_msg(sock)
    if m.get("type") == "ERROR":
        raise PeerAborted("peer aborted the handshake: " + str(m.get("msg", "")))
    if m.get("type") != expected:
        raise ProtocolError(f"expected message '{expected}', got '{m.get('type')}'")
    return m


def _guarded(fn):
    def wrapper(sock, ctx):
        try:
            return fn(sock, ctx)
        except Exception as e:
            msg = str(e) or type(e).__name__
            ctx.log(f"[!] HANDSHAKE ABORTED: {msg}")
            if not isinstance(e, PeerAborted):
                try:
                    send_msg(sock, {"type": "ERROR", "msg": msg})
                    sock.shutdown(socket.SHUT_WR)
                    time.sleep(0.3)
                except OSError:
                    pass
            raise
    return wrapper


def _rsa_dec(priv, data: bytes, what: str) -> bytes:
    try:
        return rsa_decrypt(priv, data)
    except ValueError:
        raise ProtocolError(f"could not decrypt {what} (wrong key or corrupted)")


def _aes_dec(key: bytes, data: bytes, what: str, aad: bytes = b"") -> bytes:
    try:
        return aes_decrypt(key, data, aad)
    except Exception:
        raise ProtocolError(f"{what}: authentication failed (wrong key or modified data)")


# =================================================================== INITIATOR (Client 1 / A)
@_guarded
def initiator_handshake(sock, ctx: Ctx) -> Result:
    log = ctx.log

    # ---------------- Phase 1: certificate exchange ----------------
    log("=== PHASE 1: certificate exchange ===")
    mine = tamper_certificate(ctx.cert) if ctx.tamper_cert else ctx.cert
    if ctx.tamper_cert:
        log("[demo] sending a TAMPERED certificate")
    send_msg(sock, {"type": "CERT", "cert": mine})
    log(f"-> (1) C_A sent: {describe_certificate(mine)}")
    cert_b = _recv(sock, "CERT")["cert"]
    ok, why, pub_b = verify_certificate(cert_b, ctx.ca_pub, ctx.expected_peer)
    if not ok:
        raise ProtocolError("peer certificate rejected: " + why)
    id_b = cert_b["tbs"]["subject_id"]
    log(f"<- (2) C_B received: {describe_certificate(cert_b)}")
    log(f"   certificate of '{id_b}' VERIFIED (CA signature, validity, identity) -> PU_b trusted")

    # ---------------- Phase 2: master key Km ----------------
    log("=== PHASE 2: master key Km (public-key protocol) ===")
    n1 = rand(NONCE_LEN)
    m1 = rsa_encrypt(pub_b, n1 + ctx.my_id.encode())
    send_msg(sock, {"type": "KM1", "data": b64e(m1)})
    log(f"-> (1) E(PU_b,[N1||ID_A])  N1={short(n1)}")

    pt = _rsa_dec(ctx.priv, b64d(_recv(sock, "KM2")["data"]), "KM2")
    if len(pt) != 2 * NONCE_LEN or pt[:NONCE_LEN] != n1:
        raise ProtocolError("phase 2 msg 2: returned N1 does not match -> replay / wrong peer")
    n2 = pt[NONCE_LEN:]
    log(f"<- (2) E(PU_a,[N1||N2])    N1 matches OK (B proved it holds PR_b), N2={short(n2)}")

    n2_sent = rand(NONCE_LEN) if ctx.wrong_nonce else n2
    if ctx.wrong_nonce:
        log("[demo] sending a WRONG N2 back")
    send_msg(sock, {"type": "KM3", "data": b64e(rsa_encrypt(pub_b, n2_sent))})
    log("-> (3) E(PU_b,N2)")

    km = rand(KEY_LEN)
    sig = rsa_sign(ctx.priv, km_sig_message(km, n1, n2, id_b))     # "E(PR_a, Km)"
    wrapped, ct = hybrid_encrypt(pub_b, km + sig)                   # "E(PU_b, ...)"
    send_msg(sock, {"type": "KM4", "wrapped_key": b64e(wrapped), "ct": b64e(ct)})
    log(f"-> (4) E(PU_b, E(PR_a,Km))  Km generated, signed with PR_a, encrypted for B")
    _recv(sock, "KM_DONE")
    log(f"   Km established: {km.hex()}")

    # ---------------- Phase 3: session key Ks ----------------
    log("=== PHASE 3: session key Ks (symmetric protocol using Km) ===")
    n1b = rand(NONCE_LEN)
    send_msg(sock, {"type": "KS1", "id_a": ctx.my_id, "n1": n1b.hex()})
    log(f"-> (1) ID_A||N1 (clear)  N1={short(n1b)}")

    d = json.loads(_aes_dec(km, b64d(_recv(sock, "KS2")["data"]), "KS2").decode())
    if d["id_a"] != ctx.my_id or d["id_b"] != id_b:
        raise ProtocolError("phase 3 msg 2: identities do not match")
    if d["fn1"] != f(n1b).hex():
        raise ProtocolError("phase 3 msg 2: f(N1) wrong -> replay / peer does not know Km")
    ks = bytes.fromhex(d["ks"])
    n2b = bytes.fromhex(d["n2"])
    log("<- (2) E(Km,[Ks||ID_A||ID_B||f(N1)||N2])  f(N1) OK, IDs OK -> Ks received")

    send_msg(sock, {"type": "KS3", "data": b64e(aes_encrypt(ks, f(n2b)))})
    log("-> (3) E(Ks,f(N2))")
    _recv(sock, "SESSION_OK")
    log(f"   Ks established: {ks.hex()}")
    log("=== HANDSHAKE COMPLETE: both sides hold identical Km and Ks ===")
    return Result(km, ks, id_b, cert_b)


# =================================================================== RESPONDER (Client 2 / B)
@_guarded
def responder_handshake(sock, ctx: Ctx) -> Result:
    log = ctx.log

    # ---------------- Phase 1 ----------------
    log("=== PHASE 1: certificate exchange ===")
    cert_a = _recv(sock, "CERT")["cert"]
    log(f"<- (1) C_A received: {describe_certificate(cert_a)}")
    ok, why, pub_a = verify_certificate(cert_a, ctx.ca_pub, ctx.expected_peer)
    if not ok:
        raise ProtocolError("peer certificate rejected: " + why)
    id_a = cert_a["tbs"]["subject_id"]
    log(f"   certificate of '{id_a}' VERIFIED -> PU_a trusted")
    mine = tamper_certificate(ctx.cert) if ctx.tamper_cert else ctx.cert
    if ctx.tamper_cert:
        log("[demo] sending a TAMPERED certificate")
    send_msg(sock, {"type": "CERT", "cert": mine})
    log(f"-> (2) C_B sent: {describe_certificate(mine)}")

    # ---------------- Phase 2 ----------------
    log("=== PHASE 2: master key Km (public-key protocol) ===")
    pt = _rsa_dec(ctx.priv, b64d(_recv(sock, "KM1")["data"]), "KM1")
    n1, claimed_id = pt[:NONCE_LEN], pt[NONCE_LEN:].decode(errors="replace")
    if claimed_id != id_a:
        raise ProtocolError(f"phase 2 msg 1: ID_A '{claimed_id}' differs from certificate subject '{id_a}'")
    log(f"<- (1) E(PU_b,[N1||ID_A])  N1={short(n1)}, ID_A matches the certificate")

    n2 = rand(NONCE_LEN)
    send_msg(sock, {"type": "KM2", "data": b64e(rsa_encrypt(pub_a, n1 + n2))})
    log(f"-> (2) E(PU_a,[N1||N2])    N2={short(n2)}")

    got = _rsa_dec(ctx.priv, b64d(_recv(sock, "KM3")["data"]), "KM3")
    if got != n2:
        raise ProtocolError("phase 2 msg 3: N2 does not match -> A cannot decrypt with PR_a / replay")
    log("<- (3) E(PU_b,N2)  N2 matches OK (A proved it holds PR_a)")

    m4 = _recv(sock, "KM4")
    package = hybrid_decrypt_checked(ctx.priv, b64d(m4["wrapped_key"]), b64d(m4["ct"]))
    km, sig = package[:KEY_LEN], package[KEY_LEN:]
    if not rsa_verify(pub_a, sig, km_sig_message(km, n1, n2, ctx.my_id)):
        raise ProtocolError("phase 2 msg 4: signature on Km INVALID")
    log("<- (4) E(PU_b,E(PR_a,Km))  decrypted, A's signature VERIFIED -> Km accepted")
    send_msg(sock, {"type": "KM_DONE"})
    log(f"   Km established: {km.hex()}")

    # ---------------- Phase 3 ----------------
    log("=== PHASE 3: session key Ks (symmetric protocol using Km) ===")
    m = _recv(sock, "KS1")
    if m["id_a"] != id_a:
        raise ProtocolError("phase 3 msg 1: ID_A differs from certificate subject")
    n1b = bytes.fromhex(m["n1"])
    log(f"<- (1) ID_A||N1  N1={short(n1b)}")

    ks = rand(KEY_LEN)
    n2b = rand(NONCE_LEN)
    payload = json.dumps({"ks": ks.hex(), "id_a": id_a, "id_b": ctx.my_id,
                          "fn1": f(n1b).hex(), "n2": n2b.hex()}).encode()
    send_msg(sock, {"type": "KS2", "data": b64e(aes_encrypt(km, payload))})
    log("-> (2) E(Km,[Ks||ID_A||ID_B||f(N1)||N2])  Ks generated")

    got = _aes_dec(ks, b64d(_recv(sock, "KS3")["data"]), "KS3")
    if got != f(n2b):
        raise ProtocolError("phase 3 msg 3: f(N2) wrong -> A does not hold Ks")
    log("<- (3) E(Ks,f(N2))  OK -> A holds Ks")
    send_msg(sock, {"type": "SESSION_OK"})
    log(f"   Ks established: {ks.hex()}")
    log("=== HANDSHAKE COMPLETE: both sides hold identical Km and Ks ===")
    return Result(km, ks, id_a, cert_a)


def hybrid_decrypt_checked(priv, wrapped: bytes, ct: bytes) -> bytes:
    try:
        return hybrid_decrypt(priv, wrapped, ct)
    except Exception:
        raise ProtocolError("phase 2 msg 4: could not decrypt (wrong key or modified data)")


# =================================================================== chat protected by Ks
class SecureChannel:
    """
    AES-256-GCM under Ks. A per-direction message counter is bound into the GCM
    associated data, so replayed, reordered or reflected messages fail authentication.
    """

    def __init__(self, sock, ks: bytes, is_initiator: bool):
        self.sock, self.ks = sock, ks
        self.tx_dir = b"A2B" if is_initiator else b"B2A"
        self.rx_dir = b"B2A" if is_initiator else b"A2B"
        self.tx = 0
        self.rx = 0
        self.lock = threading.Lock()

    def send(self, text: str) -> str:
        with self.lock:
            blob = aes_encrypt(self.ks, text.encode(), self.tx_dir + struct.pack(">Q", self.tx))
            self.tx += 1
            send_msg(self.sock, {"type": "CHAT", "data": b64e(blob)})
            return blob.hex()

    def recv(self):
        m = recv_msg(self.sock)
        if m.get("type") != "CHAT":
            raise ProtocolError("unexpected message in chat")
        blob = b64d(m["data"])
        pt = _aes_dec(self.ks, blob, "chat message", self.rx_dir + struct.pack(">Q", self.rx))
        self.rx += 1
        return pt.decode(), blob.hex()
