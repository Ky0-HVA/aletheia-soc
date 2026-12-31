"""The tenant id grammar — one definition for every store a tenant scopes.

A tenant id becomes part of a NAME: a lake predicate, a per-tenant file name, a Qdrant collection in
a URL path. The grammar was copied into the data tools, and the precedent store kept
no copy: `x/../tora_memory_bank` named another tenant's collection once httpx normalised the
dot-segments, and a trailing `/points/delete#` another endpoint, while the data tools refused the
same string. So the grammar is defined here, and a value outside it is refused — never replaced
by `default`, which is a tenant of its own.
"""
from __future__ import annotations

import re

GRAMMAR = re.compile(r"^[a-z0-9_-]{1,32}$")


class NotATenant(ValueError):
    """A value outside the tenant grammar."""


def valid(tenant_id) -> bool:
    return isinstance(tenant_id, str) and GRAMMAR.fullmatch(tenant_id) is not None


def checked(tenant_id) -> str:
    """`tenant_id` itself, or `NotATenant` — raised before the value reaches any name."""
    if not valid(tenant_id):
        raise NotATenant(f"tenant_id {tenant_id!r} is not a tenant (want /{GRAMMAR.pattern}/)")
    return tenant_id
