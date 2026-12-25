"""Stands between the server and PostgreSQL: counts what the server asks for, and can put the database far away."""
import queue
import socket
import threading
import time
from urllib.parse import urlparse


class DatabaseProxy:
    def __init__(self, delay=0.0):
        """delay is one way, in seconds."""
        self.delay, self.opened, self.queries, self.sockets = delay, 0, [], []
        self.away = False

    def url(self, real):
        """The address of the same database through this proxy. Without TLS, so that the queries can be read."""
        target = urlparse(real)
        listener = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self._accept, args=(listener, (target.hostname, target.port or 5432)), daemon=True).start()
        return real.replace(target.netloc, f"{target.netloc.rsplit('@', 1)[0]}@127.0.0.1:{listener.getsockname()[1]}") + "?sslmode=disable"

    def reset(self):
        self.opened, self.queries = 0, []

    def used(self):
        return f"{self.opened} connections, {len(self.queries)} queries {self.queries[:6]}"

    def quiet(self):
        return not self.opened and not self.queries

    def close_all(self):
        """What a database that goes to sleep does to the connections nobody is using."""
        while self.sockets:
            sock = self.sockets.pop()
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _accept(self, listener, target):
        while True:
            server_side, _ = listener.accept()
            if self.away:
                server_side.close()
                continue
            database_side = socket.create_connection(target)
            self.opened += 1
            self.sockets.append(server_side)
            for sock in (server_side, database_side):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=self._pump, args=(server_side, database_side, True), daemon=True).start()
            threading.Thread(target=self._pump, args=(database_side, server_side, False), daemon=True).start()

    def _pump(self, source, sink, from_server):
        waiting = queue.Queue()
        threading.Thread(target=self._deliver, args=(waiting, sink), daemon=True).start()
        while True:
            try:
                data = source.recv(65536)
            except OSError:
                data = b""
            if from_server and data[:1] == b"Q":
                self.queries.append(" ".join(data[5:].split(b"\0")[0].decode("utf-8", "replace").split())[:90])
            waiting.put((time.monotonic() + self.delay, data))
            if not data:
                return

    @staticmethod
    def _deliver(waiting, sink):
        while True:
            due, data = waiting.get()
            time.sleep(max(0.0, due - time.monotonic()))
            try:
                if not data:
                    return sink.shutdown(socket.SHUT_WR)
                sink.sendall(data)
            except OSError:
                return
