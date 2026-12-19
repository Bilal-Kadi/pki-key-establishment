"""
test_headless.py - runs the full protocol (CA + 2 clients) with no GUI/network, plus attack tests.
Run:  python test_headless.py
"""
import socket
import threading
import datetime

from crypto_utils import *
from protocol import *

CA_PRIV = generate_rsa_keypair()
CA_PUB = CA_PRIV.public_key()
quiet = lambda s: None


def make_client(name, serial, ca_priv=CA_PRIV, valid_days=365, valid_from=None):
    priv = generate_rsa_keypair()
    cert = issue_certificate(ca_priv, "TestCA", serial, name,
                             public_to_pem(priv.public_key()).decode(), valid_days, valid_from)
    return priv, cert


def run(ctx_a, ctx_b):
    sa, sb = socket.socketpair()
    sa.settimeout(10); sb.settimeout(10)
    out = {}

    def side(key, fn, sock, ctx):
        try:
            out[key] = fn(sock, ctx)
        except Exception as e:
            out[key] = e
    ta = threading.Thread(target=side, args=("a", initiator_handshake, sa, ctx_a))
    tb = threading.Thread(target=side, args=("b", responder_handshake, sb, ctx_b))
    ta.start(); tb.start(); ta.join(); tb.join()
    return out, sa, sb


pa, ca_cert = make_client("Client1", 1001)
pb, cb_cert = make_client("Client2", 1002)


def ctxs(**kw_a):
    a = Ctx("Client1", pa, ca_cert, CA_PUB, quiet, expected_peer="Client2")
    b = Ctx("Client2", pb, cb_cert, CA_PUB, quiet, expected_peer="Client1")
    for k, v in kw_a.items():
        setattr(a, k, v)
    return a, b


def check(name, cond):
    print(("PASS  " if cond else "FAIL  ") + name)
    assert cond, name


# 1. happy path
out, sa, sb = run(*ctxs())
ra, rb = out["a"], out["b"]
check("happy path: both finish", isinstance(ra, Result) and isinstance(rb, Result))
check("Km identical on both sides", ra.km == rb.km and len(ra.km) == 32)
check("Ks identical on both sides", ra.ks == rb.ks and len(ra.ks) == 32)
check("Km != Ks", ra.km != ra.ks)

# 2. secure chat
ca, cb = SecureChannel(sa, ra.ks, True), SecureChannel(sb, rb.ks, False)
ca.send("hello B"); check("chat A->B", cb.recv()[0] == "hello B")
cb.send("hello A"); check("chat B->A", ca.recv()[0] == "hello A")

# 3. tampered certificate
out, *_ = run(*ctxs(tamper_cert=True))
check("tampered certificate rejected", isinstance(out["b"], ProtocolError) and "INVALID" in str(out["b"]))

# 4. wrong nonce
out, *_ = run(*ctxs(wrong_nonce=True))
check("wrong nonce N2 rejected", isinstance(out["b"], ProtocolError) and "N2" in str(out["b"]))

# 5. fake CA
fake_ca = generate_rsa_keypair()
pf, cf = make_client("Client1", 7, ca_priv=fake_ca)
a = Ctx("Client1", pf, cf, CA_PUB, quiet); b = Ctx("Client2", pb, cb_cert, CA_PUB, quiet)
out, *_ = run(a, b)
check("certificate from fake CA rejected", isinstance(out["b"], ProtocolError))

# 6. expired certificate
pe, ce = make_client("Client1", 8, valid_days=1,
                     valid_from=utcnow() - datetime.timedelta(days=10))
a = Ctx("Client1", pe, ce, CA_PUB, quiet); b = Ctx("Client2", pb, cb_cert, CA_PUB, quiet)
out, *_ = run(a, b)
check("expired certificate rejected", isinstance(out["b"], ProtocolError) and "EXPIRED" in str(out["b"]))

# 7. identity mismatch
a = Ctx("Client1", pa, ca_cert, CA_PUB, quiet)
b = Ctx("Client2", pb, cb_cert, CA_PUB, quiet, expected_peer="Alice")
out, *_ = run(a, b)
check("unexpected peer identity rejected", isinstance(out["b"], ProtocolError) and "mismatch" in str(out["b"]))

# 8. AES-GCM tamper / replay
k = rand(32); blob = aes_encrypt(k, b"data")
bad = blob[:-1] + bytes([blob[-1] ^ 1])
try:
    aes_decrypt(k, bad); ok = False
except Exception:
    ok = True
check("AES-GCM detects modified ciphertext", ok)
print("\nAll tests passed.")
