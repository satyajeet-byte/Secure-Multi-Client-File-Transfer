import queue
import sys
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from client.worker import Worker
from shared.paths import CERTIFICATE, DOWNLOADS, open_folder
from shared.ui import configure, log_widget, append


class ClientGUI:
    def __init__(self, root):
        self.root = root
        root.title("Secure File Transfer | Client")
        root.geometry("1050x730")
        root.minsize(900, 670)
        configure(root)
        self.worker = Worker()
        self.username = None
        self.busy = False
        self.buttons = []
        self.login_widgets = []
        self.host = tk.StringVar(value="127.0.0.1")
        self.port = tk.StringVar(value="5000")
        self.name = tk.StringVar()
        self.password = tk.StringVar()
        self.confirm = tk.StringVar()
        self.certificate = tk.StringVar(value=str(CERTIFICATE))
        self.status = tk.StringVar(value="Disconnected • Sign in or create an account")
        self.recipient = tk.StringVar()
        self.message = tk.StringVar()
        self.filename = tk.StringVar()
        self.progress = tk.DoubleVar()
        self.build()
        self.update_controls()
        root.after(80, self.drain)
        root.after(5000, self.auto_refresh)
        root.protocol("WM_DELETE_WINDOW", self.close)

    def build(self):
        main = ttk.Frame(self.root, padding=16)
        main.pack(fill="both", expand=True)
        ttk.Label(main, text="Secure File Transfer", style="Title.TLabel").pack(anchor="w")
        ttk.Label(main, textvariable=self.status, style="Muted.TLabel", wraplength=950).pack(anchor="w", pady=(2, 12))
        login = ttk.LabelFrame(main, text="Connection & account", padding=9)
        login.pack(fill="x")
        fields = [("Host", self.host, 17, ""), ("Port", self.port, 7, ""), ("Username", self.name, 17, ""),
                  ("Password", self.password, 17, "•"), ("Confirm (registration)", self.confirm, 17, "•")]
        for i, (label, var, width, show) in enumerate(fields):
            ttk.Label(login, text=label).grid(row=0, column=i, sticky="w", padx=4)
            entry = ttk.Entry(login, textvariable=var, width=width, show=show)
            entry.grid(row=1, column=i, sticky="ew", padx=4, pady=(2, 6))
            login.columnconfigure(i, weight=1)
            self.login_widgets.append(entry)
        ttk.Label(login, text="Trusted certificate").grid(row=2, column=0, sticky="w", padx=4)
        cert = ttk.Entry(login, textvariable=self.certificate)
        cert.grid(row=2, column=1, columnspan=3, sticky="ew", padx=4)
        browse = ttk.Button(login, text="Browse…", command=self.pick_cert)
        browse.grid(row=2, column=4, sticky="ew", padx=4)
        self.login_widgets.extend((cert, browse))
        actions = ttk.Frame(login)
        actions.grid(row=3, column=0, columnspan=5, sticky="ew", pady=(7, 0))
        for text, fn, style in [("Sign in", lambda: self.connect(False), "Accent.TButton"), ("Create account", lambda: self.connect(True), "TButton")]:
            button = ttk.Button(actions, text=text, command=fn, style=style)
            button.pack(side="left", padx=4)
            self.login_widgets.append(button)
        self.logout_button = ttk.Button(actions, text="Sign out", command=lambda: self.submit("logout"))
        self.logout_button.pack(side="right", padx=4)
        bottom = ttk.Frame(main)
        bottom.pack(side="bottom", fill="x", pady=(5, 0))
        self.activity = tk.StringVar(value="Ready")
        ttk.Label(bottom, textvariable=self.activity, style="Muted.TLabel", wraplength=540).pack(side="left", fill="x", expand=True)
        ttk.Progressbar(bottom, variable=self.progress, maximum=100, length=165).pack(side="right")

        body = ttk.Panedwindow(main, orient="horizontal")
        body.pack(fill="both", expand=True, pady=12)
        sidebar = ttk.Frame(body, padding=(0, 0, 9, 0))
        workspace = ttk.Frame(body)
        body.add(sidebar, weight=1)
        body.add(workspace, weight=4)
        ttk.Label(sidebar, text="Online users").pack(anchor="w")
        self.users = tk.Listbox(sidebar, width=20, height=9, font=("Segoe UI", 10), relief="flat", exportselection=False)
        self.users.pack(fill="both", expand=True, pady=5)
        self.users.bind("<<ListboxSelect>>", self.select_user)
        self.button(sidebar, "Refresh users", lambda: self.submit("list_users")).pack(fill="x")
        ttk.Label(sidebar, text="Private messages and peer files\nuse RSA + AES-GCM.\nBroadcasts and server files\nare protected by TLS.", style="Muted.TLabel", justify="left").pack(anchor="w", pady=12)
        tabs = ttk.Notebook(workspace)
        tabs.pack(fill="both", expand=True)
        chat = ttk.Frame(tabs, padding=8)
        files = ttk.Frame(tabs, padding=8)
        tabs.add(chat, text="Messages")
        tabs.add(files, text="Files & transfers")
        self.chat_log = log_widget(chat)
        self.chat_log.pack(fill="both", expand=True)
        compose = ttk.Frame(chat)
        compose.pack(fill="x", pady=(8, 0))
        ttk.Label(compose, text="Recipient").grid(row=0, column=0, sticky="w")
        ttk.Entry(compose, textvariable=self.recipient, width=16).grid(row=0, column=1, sticky="ew", padx=5)
        ttk.Label(compose, text="Message").grid(row=1, column=0, sticky="w", pady=5)
        msg = ttk.Entry(compose, textvariable=self.message)
        msg.grid(row=1, column=1, columnspan=3, sticky="ew", padx=5, pady=5)
        msg.bind("<Return>", lambda event: self.send_message(False))
        compose.columnconfigure(1, weight=1)
        self.button(compose, "Send private", lambda: self.send_message(False), True).grid(row=2, column=1, sticky="e", padx=5)
        self.button(compose, "Broadcast", lambda: self.send_message(True)).grid(row=2, column=2, sticky="e")
        target_row = ttk.Frame(files)
        target_row.pack(fill="x", pady=(0, 5))
        ttk.Label(target_row, text="Peer recipient").pack(side="left")
        ttk.Entry(target_row, textvariable=self.recipient, width=18).pack(side="left", padx=6)
        top = ttk.Frame(files)
        top.pack(fill="x")
        self.button(top, "Upload file…", lambda: self.pick_file(False), True).pack(side="left", padx=(0, 5))
        self.button(top, "Send to recipient…", lambda: self.pick_file(True)).pack(side="left", padx=5)
        self.button(top, "Downloads folder", self.open_downloads).pack(side="right")
        ttk.Label(files, text="Server files (select one or enter its name)").pack(anchor="w", pady=(8, 3))
        self.file_list = ttk.Treeview(files, columns=("name",), show="headings", height=2, selectmode="browse")
        self.file_list.heading("name", text="Filename")
        self.file_list.pack(fill="x")
        self.file_list.bind("<<TreeviewSelect>>", self.select_file)
        row = ttk.Frame(files)
        row.pack(fill="x", pady=5)
        ttk.Entry(row, textvariable=self.filename).pack(side="left", fill="x", expand=True)
        self.button(row, "Download", self.download).pack(side="left", padx=4)
        self.button(row, "Refresh", lambda: self.submit("list_files")).pack(side="left")
        ttk.Label(files, text="Transfer results / integrity checks").pack(anchor="w", pady=(4, 3))
        self.transfer_log = log_widget(files, 8)
        self.transfer_log.pack(fill="both", expand=True)

    def button(self, parent, text, command, accent=False):
        button = ttk.Button(parent, text=text, command=command, style="Accent.TButton" if accent else "TButton")
        self.buttons.append(button)
        return button

    def pick_cert(self):
        path = filedialog.askopenfilename(filetypes=[("Certificates", "*.crt *.pem"), ("All files", "*")])
        if path:
            self.certificate.set(path)

    def connect(self, register):
        if self.busy or self.username:
            return
        try:
            port = int(self.port.get())
            if not 1 <= port <= 65535 or not self.host.get().strip():
                raise ValueError
        except ValueError:
            self.error("Enter a valid host and port (1–65535).")
            return
        password = self.password.get()
        if register and password != self.confirm.get():
            self.error("Passwords do not match.")
            return
        cert = self.certificate.get()
        if not Path(cert).is_file():
            self.error("Trusted certificate not found. Generate it on the server and select server.crt.")
            return
        self.submit("connect", self.host.get().strip(), port, self.name.get().strip(), password, register, cert)
        self.password.set("")
        self.confirm.set("")

    def submit(self, action, *args):
        if self.busy or (action != "connect" and not self.username):
            return
        self.busy = True
        self.progress.set(0)
        self.activity.set(action.replace("_", " ").capitalize() + "…")
        self.worker.submit(action, *args)
        self.update_controls()

    def update_controls(self):
        connected = self.username is not None
        for button in self.buttons + [self.logout_button]:
            button.configure(state="normal" if connected and not self.busy else "disabled")
        for widget in self.login_widgets:
            widget.configure(state="normal" if not connected and not self.busy else "disabled")

    def select_user(self, event=None):
        selected = self.users.curselection()
        if selected:
            self.recipient.set(self.users.get(selected[0]))

    def select_file(self, event=None):
        selected = self.file_list.selection()
        if selected:
            self.filename.set(self.file_list.item(selected[0], "values")[0])

    def send_message(self, broadcast):
        if not self.username or self.busy:
            return
        text = self.message.get()
        if not text.strip():
            self.error("Enter a message first.")
            return
        if not broadcast and not self.recipient.get().strip():
            self.error("Select an online recipient first.")
            return
        if broadcast:
            self.submit("broadcast", text)
        else:
            self.submit("message", self.recipient.get().strip(), text)

    def pick_file(self, peer):
        target = self.recipient.get().strip()
        if peer and not target:
            self.error("Select an online recipient first.")
            return
        path = filedialog.askopenfilename()
        if path:
            self.submit("send_file", target, path) if peer else self.submit("upload", path)

    def download(self):
        if self.filename.get().strip():
            self.submit("download", self.filename.get().strip())
        else:
            self.error("Select or enter a server filename.")

    def open_downloads(self):
        try:
            open_folder(DOWNLOADS / self.username)
        except OSError as exc:
            self.error(str(exc))

    def error(self, message):
        self.activity.set(message)
        append(self.transfer_log, message, "error")
        messagebox.showerror("Secure File Transfer", message, parent=self.root)

    def drain(self):
        try:
            while True:
                kind, value = self.worker.events.get_nowait()
                if kind == "status":
                    self.status.set(value)
                elif kind == "connected":
                    self.username = value
                    append(self.chat_log, f"Connected as {value}")
                elif kind == "disconnected":
                    self.username = None
                    for log in (self.chat_log, self.transfer_log):
                        log.configure(state="normal")
                        log.delete("1.0", "end")
                        log.configure(state="disabled")
                    self.status.set("Disconnected • " + value)
                    self.users.delete(0, "end")
                    self.file_list.delete(*self.file_list.get_children())
                    self.recipient.set("")
                    self.filename.set("")
                elif kind == "users":
                    self.users.delete(0, "end")
                    for name in value:
                        self.users.insert("end", name)
                elif kind == "files":
                    self.file_list.delete(*self.file_list.get_children())
                    for name in value:
                        self.file_list.insert("", "end", values=(name,))
                elif kind == "message":
                    append(self.chat_log, value)
                    if value.startswith(("Private • You →", "Broadcast • You:")):
                        self.message.set("")
                elif kind == "transfer":
                    append(self.transfer_log, value, "transfer")
                    self.activity.set(value)
                elif kind == "progress":
                    self.progress.set(value)
                elif kind == "error":
                    self.error(value)
                elif kind == "done":
                    self.busy = False
                    if self.activity.get().endswith("…"):
                        self.activity.set("Ready")
                    if value == "connect" and self.username:
                        self.submit("list_users")
                    elif value == "list_users" and self.username:
                        self.submit("list_files")
                self.update_controls()
        except queue.Empty:
            pass
        self.root.after(80, self.drain)

    def auto_refresh(self):
        if self.username and not self.busy:
            self.submit("list_users")
        self.root.after(5000, self.auto_refresh)

    def close(self):
        if self.busy and not messagebox.askyesno("Exit", "An operation is running. Disconnect and exit?", parent=self.root):
            return
        self.worker.submit("quit")
        self.root.destroy()


def main():
    root = tk.Tk()
    ClientGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
