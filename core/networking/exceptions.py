class NetworkError(Exception):
    """Base class of every error raised by core.networking."""


class FramingError(NetworkError):
    """A frame header or payload length is invalid."""


class MessageFormatError(NetworkError):
    """A message is not valid JSON of the expected shape."""


class ConnectionClosedError(NetworkError):
    """The connection was closed or lost."""


class NetworkTimeoutError(NetworkError):
    """A network operation took longer than its timeout."""
