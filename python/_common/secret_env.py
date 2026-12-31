"""Whether a declared credential is set — the one rule, for the deploy and for the pods.

`k8s/00-base/secrets.yaml.example` fills every credential with a placeholder that starts `REPLACE_`.
A value copied from it unchanged is not a credential: an HMAC keyed on it
authenticates anyone who has read the template, which is in git. So a placeholder is UNSET, exactly
like an empty value, wherever a credential is read — `scripts/secrets-file.py` refuses it before the
deploy applies it (and `fill` generates a value over it), and a pod that meets one anyway (a Secret provisioned some other way, an older
apply) treats it as absent and fails closed.
"""
from __future__ import annotations

import os

PLACEHOLDER_PREFIXES = ("REPLACE_",)


def is_unset(value) -> bool:
    """Empty, whitespace, or a template placeholder."""
    v = str(value or "").strip()
    return not v or v.startswith(PLACEHOLDER_PREFIXES)


def declared(env: str) -> str:
    """The credential in `env` exactly as given, or "" when it is unset by `is_unset`. Not stripped:
    both ends of an HMAC read it through here, and a value is what it is."""
    v = os.getenv(env, "")
    return "" if is_unset(v) else v
