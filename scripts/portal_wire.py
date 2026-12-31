"""The words every Portal operation shares: ids, times, a source that could not answer, roles and refusals.

A rule is carried by the shape of a type, so the exported OpenAPI holds it and a client generated from it does too. No type
here or in `portal_case_contract` has a Python validator; the gate refuses one."""
import ast
import hashlib
import json
from importlib.util import find_spec
from pathlib import Path
from typing import Annotated, List, Literal, Union

from pydantic import BaseModel, ConfigDict, Field

from agents import case_origin
from iris_mcp import identity


def ast_top_literals(rel_path: str) -> dict[str, object]:
    """Top-level literal assignments in `rel_path`, parsed without importing network/DB runtime clients."""
    tree = ast.parse((Path(__file__).resolve().parents[1] / rel_path).read_text(encoding="utf-8"), filename=rel_path)
    out: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            tgt, value_node = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            tgt, value_node = node.targets[0], node.value
        else:
            continue
        try:
            val = ast.literal_eval(value_node)
        except Exception:  # noqa: BLE001 — skip non-literal runtime expressions
            continue
        if isinstance(tgt, ast.Name):
            out[tgt.id] = val
        elif isinstance(tgt, ast.Tuple) and isinstance(val, tuple) and len(tgt.elts) == len(val):
            out.update({element.id: item for element, item in zip(tgt.elts, val) if isinstance(element, ast.Name)})
    return out


def json_digest(doc) -> str:
    """Stable key for a contract document or a matrix column, independent of object key order."""
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


STATE_WORDS = ast_top_literals(find_spec("_common.case_state").origin)
PortalTenant = Literal["lab"]
UNKNOWN = case_origin.UNKNOWN
Unknown = Literal[(UNKNOWN,)]
Text = Annotated[str, Field(pattern=r"\S")]
UtcTime = Annotated[str, Field(pattern=r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$")]
TimeOrUnknown = Union[UtcTime, Unknown]
TextOrUnknown = Union[Text, Unknown]
LineRef = Annotated[str, Field(pattern=r"^L[1-9][0-9]*$")]
CellRef = Annotated[str, Field(pattern=r"^C[1-9][0-9]*$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Stamp = Digest

ROLE_GROUPS = {"soc_analyst": identity.ANALYSTS_GROUP, "soc_lead": "SOC Leads", "soc_engineer": "SOC Engineers"}
ANY_ROLE = tuple(ROLE_GROUPS)
DECIDERS = ("soc_analyst", "soc_lead")
OPERATIONS = ("getSession", "listCases", "getCase", "getCaseGroup", "getMatrix", "getReport", "getCitedLine",
              "listAlerts", "listAccessLog", "recordVerdict", "closeCase")


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class CaseRef(_Model):
    """A case by its IRIS number and the UUID IRIS gave it: IRIS can issue a number again."""
    tenant_id: PortalTenant
    case_id: int = Field(ge=1)
    iris_epoch: Text


class NotKnown(_Model):
    """No answer, and why. Never shown as an empty value or as zero."""
    state: Unknown
    why: Text


class NotSignedIn(_Model):
    code: Literal["not_signed_in"]


class RoleRefused(_Model):
    """Signed in to IRIS, and the account does not hold a role this operation takes."""
    code: Literal["role_refused"]


class NotFound(_Model):
    """One body for a case that does not exist and for one IRIS refuses this person."""
    code: Literal["not_found"]


class CaseChanged(_Model):
    """Somebody or a new run changed the case after it was read. Nothing was written."""
    code: Literal["case_changed"]
    stamp: Stamp


class Problem(_Model):
    field: Text = Field(description="The parameter, or the path of the field in the body.")
    reason: Literal["missing", "malformed", "out_of_range", "not_in_report", "does_not_prove"]


class Invalid(_Model):
    code: Literal["invalid"]
    problems: List[Problem] = Field(min_length=1)


class TooManyRequests(_Model):
    code: Literal["too_many_requests"]
    retry_after_s: int = Field(ge=1)


class SourceUnreadable(_Model):
    """A source gave no answer, or one that does not fit its type. No data comes with it, and no value stands in for it."""
    code: Literal["source_unreadable"]
    source: Literal["iris", "case_state"]
    why: Literal["no_answer", "bad_answer"]


class SourceOrLogUnreadable(SourceUnreadable):
    """The same, of an operation that cannot go on without the access log: reading that log, and every write."""
    source: Literal["iris", "case_state", "access_log"]


ERRORS = {401: NotSignedIn, 403: RoleRefused, 404: NotFound, 409: CaseChanged, 422: Invalid, 429: TooManyRequests,
          503: SourceUnreadable}
