"""
client_app.py - Client 1 (Initiator A) or Client 2 (Responder B). Run one copy per laptop:
    python client_app.py
Pick the role in the GUI.
"""
import os
import socket
import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext

from crypto_utils import *
from netutil import send_msg, recv_msg
from protocol import (Ctx, SecureChannel, initiator_handshake, responder_handshake)


class ClientApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Secure Client")
        self.geometry("1000x820")
        self.q = queue.Queue()
        self.priv = self.cert = self.ca_pub = None
        self.chan = None
        self.listening = False
        self._build()
        self._role_changed()
        self.after(100, self._pump)

    # ------------------------------------------------------------------ GUI
    def _build(self):
        cfg = ttk.LabelFrame(self, text="Configuration")
        cfg.pack(fill="x", padx=8, pady=6)
        self.role = tk.StringVar(value="initiator")
        ttk.Radiobutton(cfg, text="Client 1 = Initiator (A)", variable=self.role, value="initiator",
                        command=self._role_changed).grid(row=0, column=0, columnspan=2, sticky="w", padx=4)
        ttk.Radiobutton(cfg, text="Client 2 = Responder (B)", variable=self.role, value="responder",
                        command=self._role_changed).grid(row=0, column=2, columnspan=2, sticky="w", padx=4)

        self.id_var = tk.StringVar()
        self.exp_var = tk.StringVar()
        self.ca_host = tk.StringVar(value="127.0.0.1")
        self.ca_port = tk.StringVar(value="5000")
        self.peer_host = tk.StringVar(value="127.0.0.1")
        self.peer_port = tk.StringVar(value="6000")
        rows = [("My ID:", self.id_var, "Expected peer ID:", self.exp_var),
                ("CA host:", self.ca_host, "CA port:", self.ca_port)]
        for r, (l1, v1, l2, v2) in enumerate(rows, start=1):
            ttk.Label(cfg, text=l1).grid(row=r, column=0, sticky="e", padx=4, pady=2)
            ttk.Entry(cfg, textvariable=v1, width=20).grid(row=r, column=1, sticky="w")
            ttk.Label(cfg, text=l2).grid(row=r, column=2, sticky="e", padx=4)
            ttk.Entry(cfg, textvariable=v2, width=20).grid(row=r, column=3, sticky="w")
        self.peer_host_lbl = ttk.Label(cfg, text="Peer host:")
        self.peer_host_lbl.grid(row=3, column=0, sticky="e", padx=4, pady=2)
        self.peer_host_entry = ttk.Entry(cfg, textvariable=self.peer_host, width=20)
        self.peer_host_entry.grid(row=3, column=1, sticky="w")
        self.peer_port_lbl = ttk.Label(cfg, text="Peer port:")
        self.peer_port_lbl.grid(row=3, column=2, sticky="e", padx=4)
        ttk.Entry(cfg, textvariable=self.peer_port, width=20).grid(row=3, column=3, sticky="w")

        steps = ttk.LabelFrame(self, text="Steps (do them in order)")
        steps.pack(fill="x", padx=8, pady=4)
        ttk.Button(steps, text="1. Generate RSA-2048 keys", command=self._gen_keys).grid(row=0, column=0, padx=4, pady=4)
        ttk.Button(steps, text="2a. Load CA public key (file)", command=self._load_ca_file).grid(row=0, column=1, padx=4)
        ttk.Button(steps, text="2b. Fetch from CA (demo only)", command=self._fetch_ca).grid(row=0, column=2, padx=4)
        ttk.Button(steps, text="3. Get certificate from CA", command=self._get_cert).grid(row=0, column=3, padx=4)
        self.go_btn = ttk.Button(steps, text="4.", command=self._go)
        self.go_btn.grid(row=0, column=4, padx=4)

        self.st_keys = tk.StringVar(value="Keys: not generated")
        self.st_ca = tk.StringVar(value="CA public key: not loaded")
        self.st_cert = tk.StringVar(value="Certificate: none")
        for v in (self.st_keys, self.st_ca, self.st_cert):
            ttk.Label(steps, textvariable=v).grid(sticky="w", padx=6, columnspan=5)

        atk = ttk.LabelFrame(self, text="Attack demos (for the presentation)")
        atk.pack(fill="x", padx=8, pady=4)
        self.tamper = tk.BooleanVar()
        self.wrongn = tk.BooleanVar()
        ttk.Checkbutton(atk, text="Send a TAMPERED certificate", variable=self.tamper).pack(side="left", padx=8)
        ttk.Checkbutton(atk, text="Send a WRONG nonce N2 (Initiator only)", variable=self.wrongn).pack(side="left", padx=8)

        keys = ttk.LabelFrame(self, text="Established keys (must be identical on both clients)")
        keys.pack(fill="x", padx=8, pady=4)
        self.km_var, self.ks_var = tk.StringVar(), tk.StringVar()
        for r, (lbl, var) in enumerate((("Km (master):", self.km_var), ("Ks (session):", self.ks_var))):
            ttk.Label(keys, text=lbl).grid(row=r, column=0, sticky="e", padx=4, pady=2)
            ttk.Entry(keys, textvariable=var, state="readonly", width=95,
                      font=("Consolas", 9)).grid(row=r, column=1, padx=4)

        lg = ttk.LabelFrame(self, text="Protocol log")
        lg.pack(fill="both", expand=True, padx=8, pady=4)
        self.log = scrolledtext.ScrolledText(lg, height=16, state="disabled", font=("Consolas", 9))
        self.log.pack(fill="both", expand=True, padx=4, pady=4)

        chat = ttk.LabelFrame(self, text="Secure chat (AES-256-GCM with Ks) - enabled after handshake")
        chat.pack(fill="x", padx=8, pady=4)
        self.msg_var = tk.StringVar()
        self.msg_entry = ttk.Entry(chat, textvariable=self.msg_var, state="disabled")
        self.msg_entry.pack(side="left", fill="x", expand=True, padx=4, pady=4)
        self.msg_entry.bind("<Return>", lambda e: self._send_chat())
        self.send_btn = ttk.Button(chat, text="Send", command=self._send_chat, state="disabled")
        self.send_btn.pack(side="left", padx=4)

    def _role_changed(self):
        if self.role.get() == "initiator":
            self.id_var.set("Client1"); self.exp_var.set("Client2")
            self.go_btn.config(text="4. Connect & run handshake")
            self.peer_host_lbl.config(text="Peer (Client 2) host:")
            self.peer_port_lbl.config(text="Peer port:")
            self.title("Client 1 (Initiator A)")
        else:
            self.id_var.set("Client2"); self.exp_var.set("Client1")
            self.go_btn.config(text="4. Start listening")
            self.peer_host_lbl.config(text="(not used)")
            self.peer_port_lbl.config(text="Listen port:")
            self.title("Client 2 (Responder B)")

    def ui(self, fn, *a):
        self.q.put((fn, a))

    def _pump(self):
        try:
            while True:
                fn, a = self.q.get_nowait()
                fn(*a)
        except queue.Empty:
            pass
        self.after(100, self._pump)

    def logln(self, s):
        self.ui(self._log, s)

    def _log(self, s):
        self.log.config(state="normal")
        self.log.insert("end", s + "\n")
        self.log.see("end")
        self.log.config(state="disabled")

    # ------------------------------------------------------------------ steps 1-3
    def _gen_keys(self):
        self._log("Generating RSA-2048 key pair ...")
        self.update_idletasks()
        self.priv = generate_rsa_keypair()
        self.cert = None
        d = f"client_data_{self.id_var.get()}"
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "private.pem"), "wb").write(private_to_pem(self.priv))
        open(os.path.join(d, "public.pem"), "wb").write(public_to_pem(self.priv.public_key()))
        self.st_keys.set("Keys: generated, public key fingerprint " + fingerprint(self.priv.public_key())[:47] + "...")
        self.st_cert.set("Certificate: none")
        self._log("Key pair generated (saved in " + d + "/).")

    def _load_ca_file(self):
        p = filedialog.askopenfilename(title="Select ca_public.pem", filetypes=[("PEM", "*.pem"), ("All", "*.*")])
        if p:
            self._set_ca(open(p, "rb").read(), "file " + os.path.basename(p))

    def _set_ca(self, pem, source):
        try:
            self.ca_pub = load_public(pem)
        except ValueError as e:
            messagebox.showerror("Bad key", str(e))
            return
        fp = fingerprint(self.ca_pub)
        self.st_ca.set(f"CA public key: loaded from {source}")
        self._log(f"CA public key loaded from {source}\n  fingerprint: {fp}\n  -> compare it with the one shown on the CA screen!")

    def _fetch_ca(self):
        host, port = self.ca_host.get(), int(self.ca_port.get())

        def work():
            try:
                with socket.create_connection((host, port), timeout=10) as s:
                    send_msg(s, {"type": "GET_CA_PUBKEY"})
                    m = recv_msg(s)
                self.ui(self._set_ca, m["public_key"].encode(), f"CA {host}:{port} (UNAUTHENTICATED - demo only)")
            except Exception as e:
                self.logln(f"[!] fetch failed: {e}")
        threading.Thread(target=work, daemon=True).start()

    def _get_cert(self):
        if self.priv is None:
            return messagebox.showwarning("Missing", "Generate keys first (step 1).")
        if self.ca_pub is None:
            return messagebox.showwarning("Missing", "Load the CA public key first (step 2).")
        host, port, me = self.ca_host.get(), int(self.ca_port.get()), self.id_var.get().strip()
        pem = public_to_pem(self.priv.public_key()).decode()
        pop = b64e(rsa_sign(self.priv, pop_message(me, pem)))

        def work():
            try:
                self.logln(f"Requesting certificate for '{me}' from CA {host}:{port} ...")
                with socket.create_connection((host, port), timeout=10) as s:
                    send_msg(s, {"type": "CERT_REQUEST", "subject_id": me, "public_key": pem, "pop_signature": pop})
                    m = recv_msg(s)
                if m.get("type") == "ERROR":
                    raise ValueError("CA refused: " + m.get("msg", ""))
                cert = m["cert"]
                ok, why, _ = verify_certificate(cert, self.ca_pub, me)
                if not ok:
                    raise ValueError("certificate from CA does not verify: " + why)
                self.cert = cert
                self.logln("Certificate received and verified: " + describe_certificate(cert))
                d = f"client_data_{me}"
                os.makedirs(d, exist_ok=True)
                import json
                json.dump(cert, open(os.path.join(d, "certificate.json"), "w"), indent=2)
                self.ui(self.st_cert.set, "Certificate: " + describe_certificate(cert))
            except Exception as e:
                self.logln(f"[!] certificate request failed: {e}")
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------------ step 4
    def _make_ctx(self):
        if self.cert is None:
            messagebox.showwarning("Missing", "Complete steps 1-3 first (you need a certificate).")
            return None
        return Ctx(my_id=self.id_var.get().strip(), priv=self.priv, cert=self.cert, ca_pub=self.ca_pub,
                   log=self.logln, expected_peer=self.exp_var.get().strip() or None,
                   tamper_cert=self.tamper.get(),
                   wrong_nonce=self.wrongn.get() and self.role.get() == "initiator")

    def _go(self):
        ctx = self._make_ctx()
        if ctx is None:
            return
        try:
            port = int(self.peer_port.get())
        except ValueError:
            return messagebox.showerror("Port", "Invalid port")
        self.km_var.set(""); self.ks_var.set("")
        if self.role.get() == "initiator":
            threading.Thread(target=self._run_initiator, args=(self.peer_host.get(), port, ctx), daemon=True).start()
        else:
            if self.listening:
                return
            try:
                srv = socket.socket()
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("0.0.0.0", port))
                srv.listen(1)
            except OSError as e:
                return messagebox.showerror("Listen", str(e))
            self.listening = True
            self.go_btn.config(state="disabled")
            self._log(f"Listening on port {port} - waiting for Client 1 ...")
            threading.Thread(target=self._run_responder, args=(srv, ctx), daemon=True).start()

    def _run_initiator(self, host, port, ctx):
        try:
            s = socket.create_connection((host, port), timeout=10)
            s.settimeout(30)
            self.logln(f"Connected to peer {host}:{port}")
            res = initiator_handshake(s, ctx)
            self._established(s, res, True)
        except Exception as e:
            self.logln(f"[!] {type(e).__name__}: {e}")

    def _run_responder(self, srv, ctx):
        while True:
            conn, addr = srv.accept()
            conn.settimeout(30)
            self.logln(f"Incoming connection from {addr[0]}:{addr[1]}")
            try:
                res = responder_handshake(conn, ctx)
                self._established(conn, res, False)
            except Exception as e:
                self.logln(f"[!] {type(e).__name__}: {e}")
                conn.close()
                self.logln("Still listening for a new connection ...")

    def _established(self, sock, res, is_init):
        sock.settimeout(None)
        self.chan = SecureChannel(sock, res.ks, is_init)
        self.ui(self.km_var.set, res.km.hex())
        self.ui(self.ks_var.set, res.ks.hex())
        self.ui(self.msg_entry.config, {"state": "normal"})
        self.ui(self.send_btn.config, {"state": "normal"})
        self.logln(f"Secure channel with '{res.peer_id}' ready. You can chat now.")
        try:
            while True:
                text, blob = self.chan.recv()
                self.logln(f"<- chat ciphertext {blob[:40]}...  decrypted: {res.peer_id}: {text}")
        except Exception as e:
            self.logln(f"Chat ended: {e}")
        finally:
            self.ui(self.msg_entry.config, {"state": "disabled"})
            self.ui(self.send_btn.config, {"state": "disabled"})
            sock.close()

    def _send_chat(self):
        text = self.msg_var.get().strip()
        if not text or not self.chan:
            return
        try:
            ct = self.chan.send(text)
            self._log(f"-> chat plaintext: {text}\n   ciphertext on the wire: {ct[:60]}...")
            self.msg_var.set("")
        except Exception as e:
            self._log(f"[!] send failed: {e}")


if __name__ == "__main__":
    ClientApp().mainloop()
