"""Verifier CLI: `python -m audit <log-file>`; exits non-zero if the chain is broken."""

from __future__ import annotations

import sys

from audit.log import verify_chain


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m audit <log-file>", file=sys.stderr)
        return 2
    result = verify_chain(argv[1])
    if result.ok:
        print(f"OK: {result.events} events, head {result.last_hash}")
        return 0
    print(f"TAMPERED: {result.error} (verified {result.events} events)", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
