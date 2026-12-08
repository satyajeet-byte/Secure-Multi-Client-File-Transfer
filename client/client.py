import argparse
import getpass
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client.worker import Worker
from shared.paths import CERTIFICATE


def main():
    parser = argparse.ArgumentParser(description="Secure multi-client file transfer CLI")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--certificate", default=str(CERTIFICATE))
    args = parser.parse_args()
    worker = Worker()
    connected = threading.Event()
    completed = threading.Event()

    def show_events():
        while True:
            kind, value = worker.events.get()
            if kind == "connected":
                connected.set()
            elif kind == "disconnected":
                connected.clear()
                print(value)
            elif kind == "done":
                completed.set()
            elif kind in ("users", "files"):
                print(f"{kind.title()}: " + (", ".join(value) or "None"))
            elif kind != "progress":
                print(f"[{kind.upper()}] {value}")

    threading.Thread(target=show_events, daemon=True).start()
    try:
        register = input("[1] Login  [2] Register: ").strip() == "2"
        username = input("Username: ").strip()
        password = getpass.getpass("Password: ")
        if register and password != getpass.getpass("Confirm password: "):
            print("Passwords do not match.")
            return
        worker.submit("connect", args.host, args.port, username, password, register, args.certificate)
        del password
        completed.wait()
        if not connected.is_set():
            return
        print("LIST | FILES | MSG <user> <message> | BROADCAST <message> | UPLOAD <path> | DOWNLOAD <name> | SEND <user> <path> | LOGOUT")
        while connected.is_set():
            line = input("> ").strip()
            if not line:
                continue
            cmd, _, rest = line.partition(" ")
            cmd = cmd.upper()
            try:
                if cmd in ("LIST", "FILES", "LOGOUT"):
                    action, values = {"LIST": "list_users", "FILES": "list_files", "LOGOUT": "logout"}[cmd], ()
                elif cmd in ("MSG", "SEND"):
                    user, text = rest.split(" ", 1)
                    action, values = ("message" if cmd == "MSG" else "send_file"), (user, text.strip('"') if cmd == "SEND" else text)
                elif cmd in ("BROADCAST", "UPLOAD", "DOWNLOAD") and rest:
                    action = {"BROADCAST": "broadcast", "UPLOAD": "upload", "DOWNLOAD": "download"}[cmd]
                    values = (rest if cmd == "BROADCAST" else rest.strip('"'),)
                else:
                    raise ValueError("Invalid command")
            except ValueError:
                print("Invalid command or missing arguments.")
                continue
            completed.clear()
            worker.submit(action, *values)
            completed.wait()
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        worker.submit("quit")
        worker.thread.join(timeout=1)


if __name__ == "__main__":
    main()
