# PKI & Key Establishment Protocol (Python)

![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
[![Protocol Tests](https://github.com/Bilal-Kadi/pki-key-establishment/actions/workflows/tests.yml/badge.svg)](https://github.com/Bilal-Kadi/pki-key-establishment/actions/workflows/tests.yml)

A Python implementation of a **Public Key Infrastructure (PKI)**, **3-phase authenticated key establishment protocol**, and **AES-256-GCM encrypted chat** — built for the **BIM 437 (Computer and Network Security)** term project.

The project includes Tkinter desktop GUIs for a Certificate Authority (CA) and two peer clients (Initiator A and Responder B), built-in attack demonstration toggles, and a headless automated test suite.

---

## Project Structure

| File | Description |
|---|---|
| `ca_app.py` | Certificate Authority GUI — generates RSA-2048 CA keys, verifies proof-of-possession, and issues signed JSON X.509-style certificates |
| `client_app.py` | Client GUI — runs as **Client 1 (Initiator A)** or **Client 2 (Responder B)**, executes the 3-phase handshake, displays `Km` / `Ks`, and provides encrypted chat |
| `crypto_utils.py` | Shared cryptographic primitives (RSA-2048, RSA-PSS, RSA-OAEP, AES-256-GCM, hybrid encryption, SHA-256) and certificate issuance/verification |
| `protocol.py` | GUI-independent implementation of Phases 1–3 and the `SecureChannel` authenticated chat layer |
| `netutil.py` | Length-prefixed JSON framing over TCP sockets |
| `test_headless.py` | Automated headless test suite covering the full handshake, encrypted chat, and security attack scenarios |
| `requirements.txt` | Python dependency specification (`cryptography>=41.0`) |

---

## Prerequisites & Setup

- **Python 3.9+** with `tkinter`
  - Windows / macOS: included with the standard [python.org](https://www.python.org/) installer
  - Linux (Debian/Ubuntu): `sudo apt install python3-tk`

Clone the repository and install dependencies:

```bash
git clone https://github.com/Bilal-Kadi/pki-key-establishment.git
cd pki-key-establishment
pip install -r requirements.txt
```

Verify everything works by running the headless test suite:

```bash
python test_headless.py
```

---

## Running the Demo

### Multi-Machine Setup (3 laptops on the same Wi-Fi / hotspot)

1. **Laptop 1 — Certificate Authority (CA):**
   ```bash
   python ca_app.py
   ```
   - Note the displayed IP address and click **Start CA server** (default port `5000`).
   - This creates `ca_data/ca_public.pem`. Copy `ca_public.pem` out-of-band (USB/chat) to both client machines as the trust anchor, and compare its SHA-256 fingerprint.

2. **Laptop 3 — Client 2 (Responder B):**
   ```bash
   python client_app.py
   ```
   - Select **Client 2 = Responder (B)**.
   - Click **1. Generate RSA-2048 keys**, then **2a. Load CA public key (file)** (`ca_public.pem`).
   - Enter the CA's IP address, click **3. Get certificate from CA**, then click **4. Start listening** (default port `6000`).

3. **Laptop 2 — Client 1 (Initiator A):**
   ```bash
   python client_app.py
   ```
   - Select **Client 1 = Initiator (A)**.
   - Complete steps **1–3**, enter Client 2's IP as **Peer host**, and click **4. Connect & run handshake**.

4. **Verify & Chat:**
   - Both logs trace all three phases.
   - Confirm that the established **Km (master key)** and **Ks (session key)** are **identical** on both screens, then exchange AES-256-GCM encrypted chat messages.

> **Networking tip:** Allow Python through Windows Firewall on private networks (or open TCP ports `5000` and `6000`). Campus Wi-Fi often isolates devices—use a phone hotspot for multi-laptop demos.

### Single-Machine Local Test

Open three terminals on the same machine, keep all hosts as `127.0.0.1`, and run:
- Terminal 1: `python ca_app.py`
- Terminal 2: `python client_app.py` (select *Client 2*)
- Terminal 3: `python client_app.py` (select *Client 1*)

---

## Protocol Architecture

```mermaid
sequenceDiagram
    participant CA as Certificate Authority
    participant A as Client 1 (Initiator A)
    participant B as Client 2 (Responder B)

    Note over CA,B: Setup & Certificate Issuance
    A->>CA: CERT_REQUEST (ID_A, PU_a, PoP Signature)
    CA-->>A: Certificate C_A
    B->>CA: CERT_REQUEST (ID_B, PU_b, PoP Signature)
    CA-->>B: Certificate C_B

    Note over A,B: Phase 1 — Mutual Certificate Exchange
    A->>B: C_A
    B->>A: C_B
    Note over A,B: Both verify CA signature, validity window & expected subject

    Note over A,B: Phase 2 — Master Key (Km) Establishment
    A->>B: E(PU_b, [N1 || ID_A])
    B->>A: E(PU_a, [N1 || N2])
    A->>B: E(PU_b, N2)
    A->>B: HybridEncrypt(PU_b, Km || Sign(PR_a, Km||N1||N2||ID_B))
    B-->>A: KM_DONE

    Note over A,B: Phase 3 — Session Key (Ks) Establishment
    A->>B: ID_A || N1'
    B->>A: E(Km, [Ks || ID_A || ID_B || f(N1') || N2'])
    A->>B: E(Ks, f(N2'))
    B-->>A: SESSION_OK

    Note over A,B: Secure Chat (AES-256-GCM under Ks with directional counters)
    A<-->B: Encrypted Chat Messages
```

### Phase Details

- **Phase 1 — Certificates:** Each client proves possession of its private key by signing `{subject_id, public_key}` before the CA issues `C = {tbs, Sign_PRca(SHA256(tbs))}`. Peers exchange certificates and verify the CA signature, validity period, and expected subject identity.
- **Phase 2 — Master Key (`Km`):**
  1. `A -> B`: `E(PU_b, [N1 || ID_A])` — B checks `ID_A` matches A's certificate.
  2. `B -> A`: `E(PU_a, [N1 || N2])` — proves B holds `PR_b`.
  3. `A -> B`: `E(PU_b, N2)` — proves A holds `PR_a`.
  4. `A -> B`: `E(PU_b, E(PR_a, Km))` — because a 256-byte RSA-2048 signature exceeds the 190-byte RSA-OAEP payload limit, A signs `Km || N1 || N2 || ID_B` with `PR_a` and delivers `Km || signature` using hybrid encryption (ephemeral AES-256-GCM key wrapped with RSA-OAEP under `PU_b`).
- **Phase 3 — Session Key (`Ks`):**
  1. `A -> B`: `ID_A || N1'` (cleartext)
  2. `B -> A`: `E(Km, [Ks || ID_A || ID_B || f(N1') || N2'])` — `f(N1')` proves B knows `Km`.
  3. `A -> B`: `E(Ks, f(N2'))` — proves A decrypted `Ks`.
- **Encrypted Chat (`SecureChannel`):** Messages are encrypted with AES-256-GCM under `Ks` with a per-direction 64-bit sequence counter bound into the GCM associated data (`AAD`), preventing replay, reordering, and reflection attacks.

---

## Cryptographic Design

| Component | Algorithm / Choice | Rationale |
|---|---|---|
| CA & Client Keys | RSA-2048 | Standard asymmetric primitive supporting both encryption and digital signatures |
| Signatures | RSA-PSS + SHA-256 | Modern randomized signature padding over SHA-256 digest |
| Public-Key Encryption | RSA-OAEP (SHA-256) | IND-CCA2 secure asymmetric encryption (max 190-byte payload) |
| Master & Session Keys (`Km`, `Ks`) | 256-bit random (`os.urandom`) | OS cryptographically secure PRNG |
| Symmetric Encryption | AES-256-GCM | Authenticated encryption (confidentiality + integrity) |
| One-Way Function `f(N)` | SHA-256(`N`) | Proves knowledge of nonce `N` without revealing it |
| Nonces | 128-bit random | Freshness and replay protection |

**Certificate fields (`tbs`):** `version`, `serial_number`, `signature_algorithm`, `issuer`, `validity` (`not_before` / `not_after`), `subject_id`, and `subject_public_key_info` (`algorithm` + PEM `public_key`). Signed over canonical JSON (`sort_keys=True`, compact separators).

---

## Attack Demonstrations & Tests

Both the GUI and `test_headless.py` demonstrate detection and rejection of active attacks:

- **Tampered certificate:** Tick **Send a TAMPERED certificate** -> peer rejects with `CA signature INVALID`.
- **Wrong nonce (`N2`):** Tick **Send a WRONG nonce N2** (Client 1) -> Client 2 aborts with `N2 does not match`.
- **Untrusted / Fake CA:** Load a `ca_public.pem` from a different CA -> peer certificate fails signature verification.
- **Expired certificate:** Set CA validity to `0` days (or run `test_headless.py`) -> rejected with `certificate EXPIRED`.
- **Subject identity mismatch:** Set *Expected peer ID* to another name -> rejected with `subject mismatch`.
- **Ciphertext modification:** Modifying AES-256-GCM bytes fails authentication (`InvalidTag`).

---

## Security Notes & Known Limitations

This is an educational protocol implementation. Known limitations compared to production TLS:
- Private keys are stored unencrypted in local PEM files (`ca_data/`, `client_data_*/`, excluded via `.gitignore`).
- No certificate revocation list (CRL) or OCSP checking.
- Phase 2 uses static RSA key transport rather than ephemeral Diffie-Hellman (ECDHE), so it does not provide forward secrecy if long-term private keys are later compromised.
- The **Fetch from CA (demo only)** button is unauthenticated and provided only as a convenience; out-of-band distribution + fingerprint verification is the proper trust anchor mechanism.

---

## License

This project is licensed under the [MIT License](LICENSE).
