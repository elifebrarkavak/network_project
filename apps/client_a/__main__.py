import sys

from apps.client_common.runner import run_client
from apps.client_common.settings import ROLE_A


def main(argv: list[str] | None = None) -> int:
    return run_client(ROLE_A, argv)


if __name__ == "__main__":
    sys.exit(main())
