"""Applies iris-web's own log-leak guard to the code path that is missing it.

post_init.py already refuses to print the password when the operator supplied one — but only on the
"admin already exists" path:

    else:
        if not os.environ.get('IRIS_ADM_PASSWORD'):
            # Prevent leak of user set password in logs
            log.warning(">>> Administrator already exists")

The two prints on the "admin is being created" path carry no such guard, so a password we injected
from a Secret is written verbatim to stdout on every fresh database. This adds the same condition
there, leaving the no-password-supplied case alone: when iris-web generates the password itself the
log is the only channel the operator has, and printing it is correct.

Every substitution asserts an exact occurrence count, so an upstream change that moves or rewrites a
target fails the image build instead of silently restoring the leak.
"""
import py_compile
import sys

TARGET = "/iriswebapp/app/post_init.py"

GUARD = "not os.environ.get('IRIS_ADM_PASSWORD')"

SUBSTITUTIONS = [
    (
        '        log.warning(f">>> Administrator password: {password}")',
        '        if ' + GUARD + ':\n'
        '            log.warning(f">>> Administrator password: {password}")',
    ),
    (
        "            if pwd is not None:",
        "            if pwd is not None and " + GUARD + ":",
    ),
]

with open(TARGET, encoding="utf-8") as fh:
    src = fh.read()

for old, new in SUBSTITUTIONS:
    found = src.count(old)
    if found != 1:
        sys.exit(
            f"patch_post_init: expected exactly 1 occurrence of {old!r}, found {found}. "
            f"iris-web changed this code — re-target the patch and re-verify the leak is closed "
            f"before shipping."
        )
    src = src.replace(old, new)

with open(TARGET, "w", encoding="utf-8") as fh:
    fh.write(src)

py_compile.compile(TARGET, doraise=True)

remaining = [ln for ln in src.splitlines() if "Administrator password" in ln and GUARD not in ln]
if len(remaining) != 1 or "log.warning" not in remaining[0]:
    sys.exit(f"patch_post_init: unexpected state after patching: {remaining!r}")

print("patch_post_init: both password prints are now gated on IRIS_ADM_PASSWORD being unset")
