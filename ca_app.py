"""
ca_app.py - Certificate Authority (run on laptop 1).
    python ca_app.py
Issues simplified X.509 certificates (JSON) signed with the CA's RSA-2048 private key.
"""
import os
import socket
import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

from crypto_utils import *
from netutil import send_msg, recv_msg

DATA_DIR = "ca_data"


class CAApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Certificate Authority (CA)")
        self.geometry("960x680")
        self.q = queue.Queue()
        self.priv = self.pub = None
        self.serial = 1000
        self.running = False
        self.srv = None
        self.lock = threading.Lock()
        self.ca_name = "SecureCA"
        self.valid_days = 365
        self._build()
        self.after(100, self._pump)
        self._load_or_create_keys()

    # ------------------------------------------------------------------ GUI
    def _build(self):
        top = ttk.LabelFrame(self, text="CA configuration")
        top.pack(fill="x", padx=8, pady=6)
        ttk.Label(top, text="CA name:").grid(row=0, column=0, padx=4, pady=4, sticky="e")
        self.name_var = tk.StringVar(value="SecureCA")
        ttk.Entry(top, textvariable=self.name_var, width=16).grid(row=0, column=1)
        ttk.Label(top, text="Listen port:").grid(row=0, column=2, padx=4, sticky="e")
        self.port_var = tk.StringVar(value="5000")
        ttk.Entry(top, textvariable=self.port_var, width=8).grid(row=0, column=3)
        ttk.Label(top, text="Validity (days):").grid(row=0, column=4, padx=4, sticky="e")
        self.days_var = tk.StringVar(value="365")
        ttk.Entry(top, textvariable=self.days_var, width=8).grid(row=0, column=5)

        btns = ttk.Frame(top)
        btns.grid(row=1, column=0, columnspan=6, sticky="w", pady=4)
        ttk.Button(btns, text="Generate NEW CA key pair", command=self._new_keys).pack(side="left", padx=4)
        self.start_btn = ttk.Button(btns, text="Start CA server", command=self._start)
        self.start_btn.pack(side="left", padx=4)
        self.stop_btn = ttk.Button(btns, text="Stop", command=self._stop, state="disabled")
        self.stop_btn.pack(side="left", padx=4)

        self.fp_var = tk.StringVar()
        self.ip_var = tk.StringVar()
        ttk.Label(top, textvariable=self.ip_var).grid(row=2, column=0, columnspan=6, sticky="w", padx=4)
        ttk.Label(top, text="CA public key SHA-256 fingerprint (compare with clients!):").grid(
            row=3, column=0, columnspan=6, sticky="w", padx=4)
        ttk.Entry(top, textvariable=self.fp_var, state="readonly", width=110).grid(
            row=4, column=0, columnspan=6, padx=4, pady=(0, 6), sticky="we")

        mid = ttk.LabelFrame(self, text="Issued certificates")
        mid.pack(fill="both", expand=True, padx=8, pady=4)
        cols = ("serial", "subject", "not_before", "not_after", "from")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", height=8)
        for c, w in zip(cols, (70, 150, 160, 160, 130)):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w)
        self.tree.pack(fill="both", expand=True, padx=4, pady=4)

        bot = ttk.LabelFrame(self, text="Log")
        bot.pack(fill="both", expand=True, padx=8, pady=6)
        self.log = scrolledtext.ScrolledText(bot, height=12, state="disabled", font=("Consolas", 9))
        self.log.pack(fill="both", expand=True, padx=4, pady=4)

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

    def _log(self, s):
        self.log.config(state="normal")
        self.log.insert("end", s + "\n")
        self.log.see("end")
        self.log.config(state="disabled")

    def _add_row(self, cert, addr):
        t = cert["tbs"]
        self.tree.insert("", "end", values=(t["serial_number"], t["subject_id"],
                                            t["validity"]["not_before"], t["validity"]["not_after"], addr))

    # ------------------------------------------------------------------ keys
    def _load_or_create_keys(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        path = os.path.join(DATA_DIR, "ca_private.pem")
        if os.path.exists(path):
            self.priv = load_private(open(path, "rb").read())
            self._log("Loaded existing CA key pair from ca_data/")
        else:
            self._new_keys(confirm=False)
            return
        self._after_keys()

    def _new_keys(self, confirm=True):
        if confirm and not messagebox.askyesno(
                "New CA keys", "Generate a NEW CA key pair?\nAll clients must reload ca_public.pem."):
            return
        self._log("Generating RSA-2048 CA key pair ...")
        self.update_idletasks()
        self.priv = generate_rsa_keypair()
        open(os.path.join(DATA_DIR, "ca_private.pem"), "wb").write(private_to_pem(self.priv))
        self._after_keys()
        self._log("New CA key pair generated.")

    def _after_keys(self):
        self.pub = self.priv.public_key()
        open(os.path.join(DATA_DIR, "ca_public.pem"), "wb").write(public_to_pem(self.pub))
        self.fp_var.set(fingerprint(self.pub))
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            ip = "?"
        self.ip_var.set(f"This machine's IP (give it to the clients): {ip}   |   public key file: ca_data/ca_public.pem")

    # ------------------------------------------------------------------ server
    def _start(self):
        try:
            port = int(self.port_var.get())
            self.valid_days = int(self.days_var.get())
            self.ca_name = self.name_var.get().strip() or "SecureCA"
            srv = socket.socket()
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", port))
            srv.listen(5)
            srv.settimeout(0.5)
        except (ValueError, OSError) as e:
            messagebox.showerror("Cannot start", str(e))
            return
        self.srv, self.running = srv, True
        threading.Thread(target=self._serve, daemon=True).start()
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self._log(f"CA '{self.ca_name}' listening on port {port}")

    def _stop(self):
        self.running = False
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self._log("CA server stopped")

    def _serve(self):
        while self.running:
            try:
                conn, addr = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()
        self.srv.close()

    def _handle(self, conn, addr):
        who = f"{addr[0]}:{addr[1]}"
        try:
            conn.settimeout(10)
            req = recv_msg(conn)
            kind = req.get("type")
            if kind == "GET_CA_PUBKEY":
                send_msg(conn, {"type": "CA_PUBKEY", "public_key": public_to_pem(self.pub).decode()})
                self.ui(self._log, f"[{who}] sent CA public key (demo convenience)")
            elif kind == "CERT_REQUEST":
                self._issue(conn, req, who)
            else:
                raise ValueError(f"unknown request type {kind!r}")
        except Exception as e:
            self.ui(self._log, f"[{who}] ERROR: {e}")
            try:
                send_msg(conn, {"type": "ERROR", "msg": str(e)})
            except OSError:
                pass
        finally:
            conn.close()

    def _issue(self, conn, req, who):
        subject = str(req.get("subject_id", "")).strip()
        pem = req.get("public_key", "")
        self.ui(self._log, f"[{who}] certificate request for subject '{subject}'")
        if not (1 <= len(subject.encode()) <= 64):
            raise ValueError("subject ID must be 1-64 bytes")
        pub = load_public(pem.encode())
        if pub.key_size < 2048:
            raise ValueError("public key too small (need RSA >= 2048)")
        # Proof of possession: requester must sign the request with the matching private key.
        if not rsa_verify(pub, b64d(req["pop_signature"]), pop_message(subject, pem)):
            raise ValueError("proof-of-possession signature invalid")
        self.ui(self._log, f"[{who}]   proof of possession verified")
        with self.lock:
            self.serial += 1
            serial = self.serial
        cert = issue_certificate(self.priv, self.ca_name, serial, subject, pem, self.valid_days)
        send_msg(conn, {"type": "CERT_RESPONSE", "cert": cert})
        self.ui(self._log, f"[{who}]   issued {describe_certificate(cert)}")
        self.ui(self._add_row, cert, who)


if __name__ == "__main__":
    CAApp().mainloop()
