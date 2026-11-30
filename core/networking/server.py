import contextlib
import ipaddress
import socket
import sys
import threading
from collections.abc import Callable
from typing import Self

from core.networking.connection import Connection
from core.networking.constants import (
    DEFAULT_MAX_CONNECTIONS,
    DEFAULT_TIMEOUT_SECONDS,
    LISTEN_BACKLOG,
    LOOPBACK_HOST,
    SHUTDOWN_JOIN_TIMEOUT_SECONDS,
)
from core.networking.exceptions import NetworkError


def connectable_host(host: str) -> str:
    """Return an address that a local client can connect to (the loopback for a wildcard)."""
    return LOOPBACK_HOST if ipaddress.ip_address(host).is_unspecified else host


class Server:
    """Accepts TCP connections and runs `handler(connection)` for each one in its own thread.

    At most `max_connections` connections are served at the same time, extra ones are closed
    at once. A connection is closed when its handler returns or raises a NetworkError.
    Use port 0 to let the operating system choose a free port, then read `address`.
    """

    def __init__(
        self,
        host: str,
        port: int,
        handler: Callable[[Connection], None],
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
    ) -> None:
        self._host = host
        self._port = port
        self._handler = handler
        self._timeout = timeout
        self._max_connections = max_connections
        self._listener: socket.socket | None = None
        self._address: tuple[str, int] | None = None
        self._accept_thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._lock = threading.Lock()
        self._connections: set[Connection] = set()
        self._threads: set[threading.Thread] = set()

    @property
    def address(self) -> tuple[str, int]:
        if self._address is None:
            raise NetworkError("server is not started")
        return self._address

    def start(self) -> None:
        if self._listener is not None:
            raise NetworkError("server is already started")
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if sys.platform != "win32":
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self._host, self._port))
            listener.listen(LISTEN_BACKLOG)
        except OSError:
            listener.close()
            raise NetworkError(f"cannot listen on {self._host}:{self._port}") from None
        self._listener = listener
        host, port = listener.getsockname()[:2]
        self._address = (host, port)
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="netsec-accept", daemon=True
        )
        self._accept_thread.start()

    def shutdown(self) -> None:
        """Stop accepting, close every connection and wait for all threads. Safe to repeat."""
        with self._lock:
            if self._listener is None or self._stopping.is_set():
                return
            self._stopping.set()
        self._wake_accept_thread()
        self._accept_thread.join(SHUTDOWN_JOIN_TIMEOUT_SECONDS)
        self._listener.close()
        with self._lock:
            connections = list(self._connections)
            threads = list(self._threads)
        for connection in connections:
            connection.close()
        for thread in threads:
            thread.join(SHUTDOWN_JOIN_TIMEOUT_SECONDS)

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.shutdown()

    def _wake_accept_thread(self) -> None:
        # A blocked accept() is not woken by closing the socket on every system, so connect to it.
        host, port = self.address
        with contextlib.suppress(OSError):
            socket.create_connection((connectable_host(host), port), timeout=self._timeout).close()

    def _accept_loop(self) -> None:
        while True:
            try:
                client_socket, _ = self._listener.accept()
            except ConnectionError:
                continue
            except OSError:
                return
            if self._stopping.is_set():
                client_socket.close()
                return
            connection = Connection(client_socket, self._timeout)
            with self._lock:
                accepted = len(self._connections) < self._max_connections
                if accepted:
                    thread = threading.Thread(
                        target=self._serve,
                        args=(connection,),
                        name="netsec-connection",
                        daemon=True,
                    )
                    self._connections.add(connection)
                    self._threads.add(thread)
            if accepted:
                thread.start()
            else:
                connection.close()

    def _serve(self, connection: Connection) -> None:
        try:
            with contextlib.suppress(NetworkError):
                self._handler(connection)
        finally:
            connection.close()
            with self._lock:
                self._connections.discard(connection)
                self._threads.discard(threading.current_thread())
