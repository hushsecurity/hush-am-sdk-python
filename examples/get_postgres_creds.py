"""Fetch the `postgres_creds` secret from Hush.

Run inside a workload where the mufasa injector has populated:
- $_HUSH_INJECTOR_SERVER_ADDRESS
- $_HUSH_INJECTOR_SPIRE_AGENT_SOCKET_PATH
- $_HUSH_INJECTOR_TRUST_DOMAIN
- $_HUSH_INJECTOR_POLICY_SNAPSHOT

Usage:
    python examples/get_postgres_creds.py
"""

import sys

from hush import HushClient, HushError


def main() -> int:
    try:
        with HushClient() as hush:
            creds = hush.get_secret("postgres_creds")
            print(f"username: {creds['username']}")
            print(f"password: {creds['password']}")

            # Or fetch a single field directly:
            host = hush.get_secret_field("postgres_creds", "host")
            print(f"host: {host}")
    except HushError as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
