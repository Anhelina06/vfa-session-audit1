"""Validate a forward diff in memory using a user-held copy. No code is executed."""

import hashlib
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
source = Path(sys.argv[1]).read_bytes()
old, new = [
    line.split()[0] for line in (root / "changes/app.py.sha256").read_text().splitlines()
]
if hashlib.sha256(source).hexdigest() != old:
    raise SystemExit("Wrong source revision")
rows = source.splitlines(keepends=True)
changes = iter((root / "changes/app.py.rcs.diff").read_bytes().splitlines(keepends=True))
delta = 0
for cmd in changes:
    n, amount = map(int, cmd[1:].split())
    i = n + delta
    if cmd[:1] == b"d":
        del rows[i - 1 : i - 1 + amount]
        delta -= amount
    elif cmd[:1] == b"a":
        rows[i:i] = [next(changes) for _ in range(amount)]
        delta += amount
    else:
        raise ValueError("Unexpected RCS operation")
output = b"".join(rows)
if (
    output != (root / "app/app.py").read_bytes()
    or hashlib.sha256(output).hexdigest() != new
):
    raise SystemExit("Patch mismatch")
print("OK: forward RCS diff reproduces app/app.py byte for byte")
print("original", old)
print("current ", new)
