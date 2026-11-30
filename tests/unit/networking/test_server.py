import pytest

from core.networking.server import connectable_host


@pytest.mark.parametrize(
    ("bound_host", "expected"),
    [
        ("0.0.0.0", "127.0.0.1"),  # noqa: S104
        ("::", "127.0.0.1"),
        ("127.0.0.1", "127.0.0.1"),
        ("192.168.1.20", "192.168.1.20"),
    ],
)
def test_wildcard_addresses_are_replaced_by_the_loopback(bound_host, expected):
    assert connectable_host(bound_host) == expected
