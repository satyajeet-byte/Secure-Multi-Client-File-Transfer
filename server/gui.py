import logging
import queue
import sys
import threading
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from certificates.generate import generate
from server import server
from server.auth import DATABASE_LOCK, load_users
from shared.paths import CERTIFICATE, PRIVATE_KEY, STORAGE, open_folder
from shared.ui import configure, log_widget, append


class QueueLog(logging.Handler):
    def __init__(self, events):
        super().__init__()
        self.events = events

    def emit(self, record):
        self.events.put(("log", (self.format(record), "error" if record.levelno >= logging.WARNING else "info")))


class ServerGUI:
    def __init__(self, root):
        self.root = root
        root.title("Secure File Transfer | Server")
        root.geometry("970x680")
        root.minsize(780, 560)
        configure(root)
        self.events = queue.Queue()
        self.handler = QueueLog(self.events)
        server.log.addHandler(self.handler)
        server.log.setLevel(logging.INFO)
        self.runtime = None
        self.busy = False
        self.host = tk.StringVar(value=server.HOST)
        self.port = tk.StringVar(value=str(server.PORT))
        self.status = tk.StringVar(value="Stopped")
        self.online = tk.StringVar(value="0 online")
        self.accounts = tk.StringVar(value="0 registered")
        self.stored = tk.StringVar(value="0 stored files")
        self.build()
        self.controls()
        self.refresh()
        root.after(100, self.drain)
        root.protocol("WM_DELETE_WINDOW", self.close)

    def build(self):
        main = ttk.Frame(self.root, padding=16)
        main.pack(fill="both", expand=True)
        ttk.Label(main, text="Server Console", style="Title.TLabel").pack(anchor="w")
        ttk.Label(main, textvariable=self.status, style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        bar = ttk.LabelFrame(main, text="TLS listener", padding=9)
        bar.pack(fill="x")
        ttk.Label(bar, text="Bind host").pack(side="left")
        self.host_entry = ttk.Entry(bar, textvariable=self.host, width=16)
        self.host_entry.pack(side="left", padx=6)
        ttk.Label(bar, text="Port").pack(side="left")
        self.port_entry = ttk.Entry(bar, textvariable=self.port, width=7)
        self.port_entry.pack(side="left", padx=6)
        self.start_button = ttk.Button(bar, text="Start server", style="Accent.TButton", command=self.start)
        self.start_button.pack(side="left", padx=5)
        self.stop_button = ttk.Button(bar, text="Stop", command=self.stop)
        self.stop_button.pack(side="left", padx=5)
        self.cert_button = ttk.Button(bar, text="Generate certificate", command=self.certificate)
        self.cert_button.pack(side="right")
        metrics = ttk.Frame(main, padding=(0, 10))
        metrics.pack(fill="x")
        for variable in (self.online, self.accounts, self.stored):
            ttk.Label(metrics, textvariable=variable, font=("Segoe UI", 13, "bold")).pack(side="left", expand=True, fill="x")
        body = ttk.Panedwindow(main, orient="horizontal")
        body.pack(fill="both", expand=True)
        left = ttk.Frame(body, padding=(0, 0, 10, 0))
        right = ttk.Frame(body)
        body.add(left, weight=2)
        body.add(right, weight=3)
        tabs = ttk.Notebook(left)
        tabs.pack(fill="both", expand=True)
        clients = ttk.Frame(tabs, padding=5)
        storage = ttk.Frame(tabs, padding=5)
        tabs.add(clients, text="Accounts")
        tabs.add(storage, text="Storage")
        self.users = ttk.Treeview(clients, columns=("user", "state"), show="headings", height=8)
        self.users.heading("user", text="Username")
        self.users.heading("state", text="Status")
        self.users.column("user", width=120)
        self.users.column("state", width=80)
        self.users.pack(fill="both", expand=True)
        self.files = ttk.Treeview(storage, columns=("name", "size"), show="headings")
        self.files.heading("name", text="Filename")
        self.files.heading("size", text="Bytes")
        self.files.column("name", width=170)
        self.files.column("size", width=80, anchor="e")
        self.files.pack(fill="both", expand=True)
        ttk.Button(storage, text="Open storage folder", command=self.folder).pack(fill="x", pady=5)
        ttk.Label(right, text="Live server activity").pack(anchor="w", pady=(0, 4))
        self.logs = log_widget(right, 15)
        self.logs.pack(fill="both", expand=True)
        ttk.Label(main, text="Only command names and transfer metadata are logged; passwords and message payloads are not shown.", style="Muted.TLabel", wraplength=850).pack(anchor="w", pady=(8, 0))

    def controls(self):
        stopped = self.runtime is None and not self.busy
        for widget in (self.host_entry, self.port_entry, self.start_button, self.cert_button):
            widget.configure(state="normal" if stopped else "disabled")
        self.stop_button.configure(state="normal" if self.runtime and not self.busy else "disabled")

    def certificate(self):
        if CERTIFICATE.exists() or PRIVATE_KEY.exists():
            messagebox.showinfo("Certificate", "Certificate or key already exists. Existing keys will not be overwritten. See README for regeneration.", parent=self.root)
            return
        self.busy = True
        self.controls()
        self.status.set("Generating local TLS certificate…")
        threading.Thread(target=self.generate_cert, daemon=True).start()

    def generate_cert(self):
        try:
            generate(CERTIFICATE.parent)
            self.events.put(("certificate", "Local TLS certificate generated. Clients can trust server.crt."))
        except Exception as exc:
            self.events.put(("error", str(exc)))

    def start(self):
        try:
            host, port = self.host.get().strip(), int(self.port.get())
            if not host or not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid address", "Enter a valid bind host and port (1–65535).", parent=self.root)
            return
        if not CERTIFICATE.is_file() or not PRIVATE_KEY.is_file():
            messagebox.showerror("Missing certificate", "Generate a TLS certificate first.", parent=self.root)
            return
        self.busy = True
        self.status.set("Starting…")
        self.controls()
        threading.Thread(target=self.start_worker, args=(host, port), daemon=True).start()

    def start_worker(self, host, port):
        try:
            runtime = server.ServerRuntime(host, port)
            runtime.start()
            self.events.put(("started", runtime))
        except Exception as exc:
            self.events.put(("error", str(exc)))

    def stop(self):
        self.busy = True
        self.status.set("Stopping…")
        self.controls()
        runtime = self.runtime
        def task():
            try:
                runtime.stop()
                self.events.put(("stopped", None))
            except Exception as exc:
                self.events.put(("error", str(exc)))
        threading.Thread(target=task, daemon=True).start()

    def folder(self):
        try:
            open_folder(STORAGE)
        except OSError as exc:
            messagebox.showerror("Storage", str(exc), parent=self.root)

    def refresh(self):
        try:
            # Never block the Tk thread waiting for a busy authentication worker.
            if not server.users_lock.acquire(blocking=False):
                return
            try:
                online = set(server.active_users)
            finally:
                server.users_lock.release()
            if not DATABASE_LOCK.acquire(blocking=False):
                return
            try:
                accounts = load_users()
            finally:
                DATABASE_LOCK.release()
            files = [(p.name, p.stat().st_size) for p in STORAGE.iterdir() if p.is_file() and not p.name.startswith(".")]
            self.online.set(f"{len(online)} online")
            self.accounts.set(f"{len(accounts)} registered")
            self.stored.set(f"{len(files)} stored files")
            self.users.delete(*self.users.get_children())
            for name in sorted(accounts):
                self.users.insert("", "end", values=(name, "Online" if name in online else "Offline"))
            self.files.delete(*self.files.get_children())
            for name, size in sorted(files):
                self.files.insert("", "end", values=(name, f"{size:,}"))
        except (OSError, ValueError) as exc:
            append(self.logs, f"Dashboard refresh failed: {exc}", "error")
        finally:
            self.root.after(1000, self.refresh)

    def drain(self):
        try:
            while True:
                event, value = self.events.get_nowait()
                if event == "log":
                    append(self.logs, *value)
                    continue
                self.busy = False
                if event == "started":
                    self.runtime = value
                    self.status.set(f"Running • TLS enabled • {value.host}:{value.port}")
                elif event == "stopped":
                    self.runtime = None
                    self.status.set("Stopped")
                elif event == "certificate":
                    self.status.set("Stopped • Certificate ready")
                    append(self.logs, value, "transfer")
                elif event == "error":
                    self.status.set("Error • See activity log")
                    append(self.logs, value, "error")
                    messagebox.showerror("Server error", value, parent=self.root)
                self.controls()
        except queue.Empty:
            pass
        self.root.after(100, self.drain)

    def close(self):
        if self.busy:
            messagebox.showinfo("Server", "A server operation is in progress.", parent=self.root)
            return
        if self.runtime:
            if messagebox.askyesno("Stop server", "Disconnect all clients and stop the server?", parent=self.root):
                self.stop()
            return
        server.log.removeHandler(self.handler)
        self.root.destroy()


def main():
    root = tk.Tk()
    ServerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
