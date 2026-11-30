import sys

from apps.client_common.runner import run_client
from apps.client_common.settings import ROLE_B


def main(argv: list[str] | None = None) -> int:
    return run_client(ROLE_B, argv)


if __name__ == "__main__":
    sys.exit(main())
