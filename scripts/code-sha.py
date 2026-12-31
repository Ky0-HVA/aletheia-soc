#!/usr/bin/env python3
"""The identity of the Python code that goes INTO the agent image.

ONE owner, because the digest is computed in two places that must never disagree: `build-agents`
stamps it into the image, and `verify-running-code` reads it back out of the running pods. A
one-liner copied into both is the defect this repo keeps finding — two spellings of one question.

NOT the git sha: two machines can hold identical code on unrelated histories, and different code on
the same branch, so content is the only thing that compares. Without it a deploy can restart every pod
on an older copy of the code and nothing says so.

Path AND bytes go into the hash, separated by a NUL, so a rename is a change — a file moved between
packages alters behaviour while leaving the concatenated bytes identical.
"""
from __future__ import annotations

import hashlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "python"


def code_sha(root: pathlib.Path = ROOT) -> str:
    if not root.is_dir():
        raise SystemExit(f"code-sha: {root} is not a directory — run this from the checkout")
    h = hashlib.sha256()
    n = 0
    for p in sorted(root.rglob("*.py"), key=lambda q: q.relative_to(root).as_posix()):
        if "__pycache__" in p.parts:
            continue
        h.update(p.relative_to(root).as_posix().encode() + b"\0" + p.read_bytes())
        n += 1
    if not n:
        raise SystemExit(f"code-sha: no .py under {root} — a digest over nothing would compare EQUAL "
                         f"against any other empty tree, which is worse than no digest")
    return f"{h.hexdigest()[:12]}-{n}f"


if __name__ == "__main__":
    print(code_sha())
    if "-v" in sys.argv:
        print(f"  over {ROOT}", file=sys.stderr)
