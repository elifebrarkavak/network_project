class ProtocolError(Exception):
    """Base class of the errors of the key establishment protocols (Protocol 2 and 3)."""


class MasterKeyExchangeError(ProtocolError):
    """A message or a state of the Master Key protocol is not acceptable.

    The text is for the local operator. It is never sent to the other client.
    """


class SessionKeyExchangeError(ProtocolError):
    """A message or a state of the Session Key protocol is not acceptable. Text for the operator."""
