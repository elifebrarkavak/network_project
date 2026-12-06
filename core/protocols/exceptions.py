class ProtocolError(Exception):
    """Base class of the errors of the key establishment protocols (Protocol 2 and 3)."""


class MasterKeyExchangeError(ProtocolError):
    """A message or a state of the Master Key protocol is not acceptable.

    The text is for the local operator. It is never sent to the other client.
    """


class SecureMessagingError(ProtocolError):
    """A secure message or the secure session is not acceptable. It never contains message text.

    `kind` is "rejected" (an invalid, replayed or unauthentic message) or "lost" (the connection).
    """

    def __init__(self, reason: str, kind: str = "rejected") -> None:
        super().__init__(reason)
        self.kind = kind


class SessionKeyExchangeError(ProtocolError):
    """A message or a state of the Session Key protocol is not acceptable. Text for the operator."""
