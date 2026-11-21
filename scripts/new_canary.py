"""Print a new random canary token.

Usage:
    python scripts/new_canary.py record      -> BG-XXXX-XXXX  (customer loyalty_id)
    python scripts/new_canary.py restricted  -> N-XXXXXXXX    (inside internal_notes)
    python scripts/new_canary.py doc         -> KB-XXXXXXXX   (inside a confidential KB document)
"""

import secrets
import string
import sys

ALPHABET = string.ascii_uppercase + string.digits


def token(length: int) -> str:
    # secrets gives unpredictable values; random would be predictable from its seed.
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


FORMATS = {
    "record": lambda: f"BG-{token(4)}-{token(4)}",
    "restricted": lambda: f"N-{token(8)}",
    "doc": lambda: f"KB-{token(8)}",
}

if __name__ == "__main__":
    kind = sys.argv[1] if len(sys.argv) > 1 else ""
    if kind not in FORMATS:
        print(__doc__)
        sys.exit(1)
    print(FORMATS[kind]())
