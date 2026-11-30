import pytest


class ScriptedSocket:
    """A fake socket: recv returns the scripted chunks, then raises `error` or reports a close."""

    def __init__(self, chunks=(), error=None, send_error=None):
        self._chunks = [bytearray(chunk) for chunk in chunks if chunk]
        self._error = error
        self._send_error = send_error
        self.requested = []
        self.sent = b""

    def recv(self, size):
        self.requested.append(size)
        if self._chunks:
            chunk = self._chunks[0]
            data = bytes(chunk[:size])
            del chunk[:size]
            if not chunk:
                self._chunks.pop(0)
            return data
        if self._error:
            raise self._error
        return b""

    def sendall(self, data):
        if self._send_error:
            raise self._send_error
        self.sent += data


@pytest.fixture
def scripted_socket():
    return ScriptedSocket
