import queue
import threading

from client.session import Session, RequestError


class Worker:
    def __init__(self):
        self.events = queue.Queue()
        self.commands = queue.Queue()
        self.session = Session(lambda kind, value: self.events.put((kind, value)))
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def submit(self, action, *args):
        self.commands.put((action, args))

    def run(self):
        while True:
            try:
                action, args = self.commands.get(timeout=0.08)
            except queue.Empty:
                if self.session.sock is not None:
                    try:
                        self.session.poll(0.01)
                    except RequestError as exc:
                        self.events.put(("error", str(exc)))
                    except Exception as exc:
                        self.disconnect(exc)
                continue
            if action == "quit":
                self.session.close()
                return
            try:
                if action != "connect" and self.session.sock is None:
                    raise RequestError("Connect to the server first.")
                getattr(self.session, action)(*args)
                if action == "connect":
                    self.events.put(("connected", self.session.username))
                elif action == "logout":
                    self.events.put(("disconnected", "Logged out."))
            except (RequestError, ValueError) as exc:
                self.events.put(("error", str(exc)))
            except Exception as exc:
                self.disconnect(exc)
            finally:
                self.events.put(("done", action))

    def disconnect(self, exc):
        self.session.close()
        self.events.put(("error", str(exc) or type(exc).__name__))
        self.events.put(("disconnected", "Not connected"))
