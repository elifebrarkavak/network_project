import contextlib
import math
import select
import socket
import sys
import threading
import time
from typing import Self

from core.networking.constants import (
    DEFAULT_TIMEOUT_SECONDS,
    KEEPALIVE_IDLE_SECONDS,
    KEEPALIVE_INTERVAL_SECONDS,
    KEEPALIVE_PROBES,
    POLL_INTERVAL_SECONDS,
)
from core.networking.exceptions import ConnectionClosedError, NetworkError, NetworkTimeoutError
from core.networking.framing import receive_frame, send_frame
from core.networking.messages import Message, decode_message, encode_message


def enable_keepalive(sock: socket.socket) -> None:
    """Ask the operating system to probe an idle connection. Without it a peer that disappeared
    silently would be waited for forever by a quiet chat. Best effort: where an option does not
    exist (for example on a Unix socket pair) the connection simply works without it."""
    with contextlib.suppress(OSError, AttributeError, ValueError):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if sys.platform == "win32":
            milliseconds = 1000
            sock.ioctl(
                socket.SIO_KEEPALIVE_VALS,
                (
                    1,
                    KEEPALIVE_IDLE_SECONDS * milliseconds,
                    KEEPALIVE_INTERVAL_SECONDS * milliseconds,
                ),
            )
            return
        # Linux calls the idle option TCP_KEEPIDLE, macOS calls it TCP_KEEPALIVE.
        idle = getattr(socket, "TCP_KEEPIDLE", None) or getattr(socket, "TCP_KEEPALIVE", None)
        for option, value in (
            (idle, KEEPALIVE_IDLE_SECONDS),
            (getattr(socket, "TCP_KEEPINTVL", None), KEEPALIVE_INTERVAL_SECONDS),
            (getattr(socket, "TCP_KEEPCNT", None), KEEPALIVE_PROBES),
        ):
            if option is not None:
                sock.setsockopt(socket.IPPROTO_TCP, option, value)


class Connection:
    """A TCP connection that sends and receives framed JSON messages.

    Any error while sending or receiving closes the connection, because after a timeout, a
    broken frame or an invalid message the frame boundaries can no longer be trusted.
    Sends are serialized by a lock, so several threads may send. Receives are serialized too,
    but the intended use is one reading thread. The timeout is a total deadline: it covers one
    whole frame (header and payload) when receiving and one whole message when sending, so a
    slow or stalled peer cannot keep the connection open by sending or reading a few bytes.
    """

    def __init__(self, sock: socket.socket, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        sock.settimeout(timeout)
        enable_keepalive(sock)
        self._sock = sock
        self._timeout = timeout
        self._receive_deadline = 0.0
        self._send_lock = threading.Lock()
        self._receive_lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._closed = False

    @classmethod
    def connect(cls, host: str, port: int, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> Self:
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
        except TimeoutError:
            raise NetworkTimeoutError(f"timed out connecting to {host}:{port}") from None
        except OSError:
            raise NetworkError(f"cannot connect to {host}:{port}") from None
        return cls(sock, timeout)

    @property
    def closed(self) -> bool:
        return self._closed

    def send_message(self, message_type: str, payload: dict[str, object] | None = None) -> None:
        data = encode_message(message_type, payload)
        with self._send_lock:
            try:
                send_frame(self, data)
            except NetworkError:
                self.close()
                raise

    def receive_message(self, *, idle: bool = False) -> Message:
        """Receive one message. With `idle=True` the wait for the first byte has no deadline (a
        quiet chat is not an error); the deadline then covers the frame as usual."""
        with self._receive_lock:
            try:
                if idle:
                    self._wait_for_data()
                self._receive_deadline = time.monotonic() + self._timeout
                return decode_message(receive_frame(self))
            except NetworkError:
                self.close()
                raise

    def _wait_for_data(self) -> None:
        """Wait without a deadline until data or the end of the connection can be read."""
        try:
            self._wait_until_ready(math.inf, writable=False)
        except OSError:
            raise ConnectionClosedError("connection is closed") from None

    def recv(self, size: int) -> bytes:
        """Receive like socket.recv until the deadline of receive_message (used by framing)."""
        self._wait_until_ready(self._receive_deadline, writable=False)
        return self._sock.recv(size)

    def sendall(self, data: bytes) -> None:
        """Send like socket.sendall, but within one deadline (used by framing)."""
        deadline = time.monotonic() + self._timeout
        remaining = memoryview(data)
        while remaining:
            self._wait_until_ready(deadline, writable=True)
            remaining = remaining[self._sock.send(remaining) :]

    def _wait_until_ready(self, deadline: float, *, writable: bool) -> None:
        """Wait until the socket can be read or written, the deadline passes or close() is called.

        shutdown() does not wake a thread that waits in recv or send on every system (not on
        macOS), so the wait is split into short steps and close() is noticed at each step.
        """
        while True:
            if self._closed:
                raise ConnectionAbortedError("connection is closed")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            step = min(remaining, POLL_INTERVAL_SECONDS)
            try:
                if writable:
                    ready = select.select([], [self._sock], [], step)[1]
                else:
                    ready = select.select([self._sock], [], [], step)[0]
            except ValueError:
                raise ConnectionAbortedError("connection is closed") from None
            if ready:
                return

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)
        self._sock.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
