import socket

import pytest

from core.certificates.exceptions import CertificateVerificationError
from core.certificates.serialization import certificate_to_der
from core.networking.connection import Connection
from core.networking.exceptions import ConnectionClosedError
from core.networking.messages import b64_encode
from core.protocols.certificate_exchange import (
    CERTIFICATE_EXCHANGE,
    initiate_exchange,
    respond_to_exchange,
)

TIMEOUT_SECONDS = 2.0


@pytest.fixture
def pair():
    left, right = socket.socketpair()
    connections = Connection(left, TIMEOUT_SECONDS), Connection(right, TIMEOUT_SECONDS)
    yield connections
    for connection in connections:
        connection.close()


def send_certificate(connection, certificate):
    der = b64_encode(certificate_to_der(certificate))
    connection.send_message(CERTIFICATE_EXCHANGE, {"certificate": der})


def test_the_responder_closes_the_connection_and_sends_nothing_after_a_failure(
    pair, authority, certificate_a
):
    responder, peer = pair
    send_certificate(peer, certificate_a)

    with pytest.raises(CertificateVerificationError):
        respond_to_exchange(responder, certificate_a, authority.certificate, "client-b")

    assert responder.closed
    with pytest.raises(ConnectionClosedError):
        peer.receive_message()


def test_the_initiator_closes_the_connection_after_a_failure(pair, authority, certificate_a):
    initiator, peer = pair
    send_certificate(peer, certificate_a)

    with pytest.raises(CertificateVerificationError):
        initiate_exchange(initiator, certificate_a, authority.certificate, "client-b")

    assert initiator.closed
    assert peer.receive_message().type == CERTIFICATE_EXCHANGE
