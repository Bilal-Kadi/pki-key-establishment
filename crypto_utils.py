"""
crypto_utils.py - all cryptographic primitives + the simplified X.509 certificate.
Shared by the CA, Client 1 and Client 2.

Design choices (be ready to explain these in the presentation):
  * Public-key system (CA and clients) : RSA-2048
  * Signatures                         : RSA-PSS with SHA-256   ("hash, then encrypt hash with private key")
  * Public-key encryption              : RSA-OAEP with SHA-256
  * Symmetric cipher (Km, Ks)          : AES-256-GCM (authenticated encryption)
  * Hash / the function f(N)           : SHA-256
  * Randomness                         : os.urandom (OS cryptographically secure RNG)
"""
import os
import json
import base64
import copy
import hashlib
import datetime

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature

RSA_BITS = 2048
NONCE_LEN = 16      # 128-bit nonces
KEY_LEN = 32        # 256-bit Km / Ks
TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


# ----------------------------------------------------------------- encoding helpers
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def short(b: bytes, n: int = 12) -> str:
    """Hex preview for log lines."""
    h = b.hex()
    return h if len(h) <= 2 * n else h[: 2 * n] + "..."


# ----------------------------------------------------------------- randomness / hashing
def rand(n: int = NONCE_LEN) -> bytes:
    return os.urandom(n)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def f(nonce: bytes) -> bytes:
    """The agreed function f(N) from the protocol figures: SHA-256(N)."""
    return sha256(nonce)


# ----------------------------------------------------------------- RSA keys
def generate_rsa_keypair():
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)


def private_to_pem(priv) -> bytes:
    return priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def public_to_pem(pub) -> bytes:
    return pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private(pem: bytes):
    return serialization.load_pem_private_key(pem, password=None)


def load_public(pem: bytes):
    return serialization.load_pem_public_key(pem)


def fingerprint(pub) -> str:
    """SHA-256 of the DER public key, shown as AA:BB:CC... Used to check the CA key out-of-band."""
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    h = sha256(der).hex().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


# ----------------------------------------------------------------- RSA signatures (PSS)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def rsa_sign(priv, data: bytes) -> bytes:
    """E(PR, H(data)) - hash with SHA-256 and sign with the private key."""
    return priv.sign(data, _PSS, hashes.SHA256())


def rsa_verify(pub, signature: bytes, data: bytes) -> bool:
    try:
        pub.verify(signature, data, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ----------------------------------------------------------------- RSA encryption (OAEP)
_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)


def rsa_encrypt(pub, data: bytes) -> bytes:
    """E(PU, data). RSA-2048/OAEP-SHA256 can carry at most 190 bytes."""
    return pub.encrypt(data, _OAEP)


def rsa_decrypt(priv, ct: bytes) -> bytes:
    return priv.decrypt(ct, _OAEP)


# ----------------------------------------------------------------- AES-256-GCM
def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Returns 12-byte random IV || ciphertext || 16-byte auth tag."""
    iv = os.urandom(12)
    return iv + AESGCM(key).encrypt(iv, plaintext, aad)


def aes_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Raises cryptography.exceptions.InvalidTag if the data was modified or the key is wrong."""
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


# ----------------------------------------------------------------- hybrid encryption
def hybrid_encrypt(pub, data: bytes):
    """
    RSA cannot encrypt a 256-byte signature directly under a 2048-bit key, so message 4 of
    phase 2, E(PU_b, E(PR_a, Km)), is implemented as: a fresh AES key Kt encrypts the
    payload, and Kt itself is wrapped with RSA-OAEP under PU_b.
    """
    kt = rand(KEY_LEN)
    return rsa_encrypt(pub, kt), aes_encrypt(kt, data)


def hybrid_decrypt(priv, wrapped_key: bytes, ct: bytes) -> bytes:
    kt = rsa_decrypt(priv, wrapped_key)
    return aes_decrypt(kt, ct)


# ================================================================= simplified X.509 certificate
def utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def _ts(dt: datetime.datetime) -> str:
    return dt.strftime(TS_FMT)


def _parse_ts(s: str) -> datetime.datetime:
    return datetime.datetime.strptime(s, TS_FMT).replace(tzinfo=datetime.timezone.utc)


def canonical(obj) -> bytes:
    """Deterministic serialization: both sides hash exactly the same bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def pop_message(subject_id: str, pub_pem: str) -> bytes:
    """What a client signs in a certificate request (proof of possession of the private key)."""
    return b"CERT_REQUEST\x00" + subject_id.encode() + b"\x00" + pub_pem.encode()


def km_sig_message(km: bytes, n1: bytes, n2: bytes, id_b: str) -> bytes:
    """Data A signs in phase-2 message 4: binds Km to this run (nonces) and to the recipient B."""
    return b"KM-TRANSPORT-v1" + km + n1 + n2 + id_b.encode()


def issue_certificate(ca_priv, issuer: str, serial: int, subject_id: str,
                      subject_pub_pem: str, valid_days: int = 365, valid_from=None) -> dict:
    """
    Certificate layout (the important X.509 fields):
      version, serial number, signature algorithm, issuer, validity period,
      subject ID, subject public key info (algorithm + key), CA digital signature.
    signature = RSA-PSS( SHA-256( canonical(tbs) ) )  with the CA private key.
    """
    start = valid_from or utcnow()
    tbs = {
        "version": 3,
        "serial_number": serial,
        "signature_algorithm": "RSA-PSS-SHA256",
        "issuer": issuer,
        "validity": {
            "not_before": _ts(start),
            "not_after": _ts(start + datetime.timedelta(days=valid_days)),
        },
        "subject_id": subject_id,
        "subject_public_key_info": {
            "algorithm": f"RSA-{RSA_BITS}",
            "public_key": subject_pub_pem,
        },
    }
    return {"tbs": tbs, "signature": b64e(rsa_sign(ca_priv, canonical(tbs)))}


def verify_certificate(cert: dict, ca_pub, expected_subject=None, now=None):
    """
    Returns (ok, reason, subject_public_key).
    Checks: structure, CA signature, validity period, (optional) subject identity.
    """
    try:
        tbs = cert["tbs"]
        sig = b64d(cert["signature"])
        if not rsa_verify(ca_pub, sig, canonical(tbs)):
            return False, "CA signature INVALID (certificate modified or signed by an unknown CA)", None
        now = now or utcnow()
        nb = _parse_ts(tbs["validity"]["not_before"])
        na = _parse_ts(tbs["validity"]["not_after"])
        if now < nb:
            return False, f"certificate not valid yet (starts {tbs['validity']['not_before']})", None
        if now > na:
            return False, f"certificate EXPIRED ({tbs['validity']['not_after']})", None
        if expected_subject and tbs["subject_id"] != expected_subject:
            return False, (f"subject mismatch: certificate is for '{tbs['subject_id']}', "
                           f"expected '{expected_subject}'"), None
        pub = load_public(tbs["subject_public_key_info"]["public_key"].encode())
        return True, "OK", pub
    except (KeyError, ValueError, TypeError) as e:
        return False, f"malformed certificate: {e}", None


def tamper_certificate(cert: dict) -> dict:
    """Attack demo: change the subject ID after signing."""
    bad = copy.deepcopy(cert)
    bad["tbs"]["subject_id"] += "-EVIL"
    return bad


def describe_certificate(cert: dict) -> str:
    t = cert["tbs"]
    return (f"serial={t['serial_number']} subject={t['subject_id']} issuer={t['issuer']} "
            f"valid {t['validity']['not_before']} -> {t['validity']['not_after']}")
