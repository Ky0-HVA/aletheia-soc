"""The operations of the SOC Portal's releases 1 and 2: one table, from which the OpenAPI and the Portal spec's list are written.

`portal-contracts.py` writes `openapi()` to `.aletheia-portal/review/openapi.json`, the one source of the Portal's TypeScript
types, and `spec_block()` into the Portal spec §5.3. `x-backend` describes the listener in source, not its deployment."""
from __future__ import annotations

import json
import re
from typing import Any, NamedTuple, Optional

from pydantic import TypeAdapter

import portal_case_contract as case
from portal_wire import (ANY_ROLE, DECIDERS, ERRORS, OPERATIONS, ROLE_GROUPS, LineRef, SourceOrLogUnreadable, Text,
                         _Model, json_digest)

VERSION = "0.4.0-draft"
SPEC = "docs/soc-portal-frontend-spec.md, not in this release"
BEGIN, END = "<!-- BEGIN GENERATED: portal-operations -->", "<!-- END GENERATED: portal-operations -->"
FORBIDDEN_NAMES = frozenset({
    "sql", "query", "detection", "condition", "matched_condition", "where", "source_path", "secret", "secrets", "private_key",
    "password", "credential", "token", "cookie", "kubeconfig"})
_CASE = ("IRIS is asked for the case as this person first: refused, unknown or not a positive number is 404, no answer is "
         "503. ")
_OPEN = (" Refused with 503 when the access log cannot be written. Release 2 needs MFA on in IRIS; whether a write asks for the "
         "code again is open (`PU-Q6`).")
_RUN = ("`run_id` names the report the reference was read in: a number names another line in another run. A run or a line the "
        "case does not have is 422 `not_in_report`. ")


class Operation(NamedTuple):
    name: str
    method: str
    path: str
    release: int
    roles: tuple
    store: str
    response: Any
    rules: str
    request: Any = None
    query: tuple = ()

    @property
    def errors(self) -> list:
        """The refusals an operation declares follow from what it is, so none can be left out of one."""
        writes = self.method == "POST"
        return sorted({401, 403, 429, 503} | ({404} if "{case_id}" in self.path else set()) | ({409} if writes else set())
                      | ({422} if writes or self.query else set()))


_PAGE = (("cursor", False, {"type": "string"}), ("limit", False, {"type": "integer", "minimum": 1, "maximum": 100}))
TABLE = (
    Operation("getSession", "GET", "/session", 1, ANY_ROLE, "IRIS", case.Session,
              "The session is the IRIS cookie. Only the lab customer can be returned. A role is exactly one IRIS group: "
              + ", ".join(f"`{g}` is `{r}`" for r, g in ROLE_GROUPS.items())
              + ". An account in none or in two of them, and a service account, is 403."),
    Operation("listCases", "GET", "/cases", 1, ANY_ROLE, "Trạng thái case qua `iris-mcp` theo tenant", case.CasePage,
              "Newest first, of this person's tenants. A case IRIS refuses this person is left out, so a page can be short "
              "and still have a next one. What the store holds as empty text is UNKNOWN.",
              None, (("waiting", False, {"type": "boolean"}), *_PAGE)),
    Operation("getCase", "GET", "/cases/{case_id}", 1, ANY_ROLE, "IRIS, rồi `case_alert`, `case_members`, `case_origin`", case.CaseView,
              _CASE + "Each answer of `origin` is the code's own text, whole."),
    Operation("getCaseGroup", "GET", "/cases/{case_id}/group", 1, ANY_ROLE, "`case_members`, `case_links`, `case_alert`",
              case.CaseGroup, _CASE + "`may_open` is IRIS's answer for this person, of each case named."),
    Operation("getMatrix", "GET", "/cases/{case_id}/matrix", 1, ANY_ROLE, "`case_verdicts.checks_json.portal_matrix`",
              case.MatrixView, _CASE + "`decides` is `hypotheses.counts`, never the presence of rows. What was seen before the "
              "alert never decides against an attack. Each reference is in this run. The matrix and report must share a stamp."),
    Operation("getReport", "GET", "/cases/{case_id}/report", 1, ANY_ROLE, "`case_verdicts`", case.ReportView,
              _CASE + "The latest run's report, whole. `interim` only for a run with a row in `case_verdicts`. `stamp` covers its "
              "run, the person's verdict and the state of the IRIS case."),
    Operation("getCitedLine", "GET", "/cases/{case_id}/evidence/{ref}", 1, ANY_ROLE,
              "`case_verdicts.checks_json.provenance`", case.CitedLine, _CASE + _RUN + "The line is never cut.",
              None, (("run_id", True, TypeAdapter(Text).json_schema()),)),
    Operation("listAlerts", "GET", "/alerts", 1, ANY_ROLE, "`case_alert`", case.AlertPage,
              "Newest first, of this person's tenants; a case opened by hand holds no alert. An alert a case holds follows the "
              "case: refused the case, the alert is left out and counted in `left_out`. So is a folded one whose "
              "row is older than the version that writes its case there. `iris_alert_id` comes from the row of the same key under "
              "`case_system` `iris_alert`, and is never the number of a case.", None, _PAGE),
    Operation("listAccessLog", "GET", "/audit", 1, ANY_ROLE, "nhật ký truy cập mới", case.AccessPage,
              "Newest first, of this person's tenants. Rows of no tenant are shown to `soc_lead` and `soc_engineer`, not to "
              "`soc_analyst`. A read goes on when its row cannot be written; once the store is back, one `gap` row says from "
              "when to when, to every role. Reading the log writes a row too.",
              None, _PAGE),
    Operation("recordVerdict", "POST", "/cases/{case_id}/verdict", 2, DECIDERS, "IRIS bằng tài khoản của người ghi, rồi trạng thái case qua `iris-mcp`",
              case.VerdictWritten, _CASE + "Each reference of a proof must be in the report or matrix `stamp` covers, else 422. A known reference that fails to establish the verdict is 422 does_not_prove on the reference, or on judgement.verdict for an unresolved gap. Evidence "
              "must exclude remaining attack indications and show full coverage without corroboration, or the customer "
              "must confirm no impact with no remaining attack indications. The platform's verdict is kept as it was. The tag each verdict becomes is its schema's `x-feedback-label`; "
              "`fp_needs_monitoring` writes no tag and no IRIS outcome, because the sweep reads `False positive` as "
              "FP_DISMISSED and lowers the rule's weight." + _OPEN, case.VerdictWrite),
    Operation("closeCase", "POST", "/cases/{case_id}/close", 2, DECIDERS, "IRIS bằng tài khoản của người ghi", case.CaseClosed,
              _CASE + "Requires an explicit human TP or FP judgement before closing, else 422 missing on judgement. REVIEW or INCONCLUSIVE requires analyst confirmation. Closing sets no IRIS outcome of its own." + _OPEN, case.CloseWrite),
)
BY_NAME = {op.name: op for op in TABLE}


def _model_of(op: Operation, part) -> Any:
    """`part` is `request`, or the status of an answer."""
    if part == 503 and (op.method == "POST" or op.name == "listAccessLog"):
        return SourceOrLogUnreadable
    return op.request if part == "request" else op.response if part == 200 else ERRORS[part]


def _body(schema: dict) -> dict:
    return {"content": {"application/json": {"schema": schema}}}


def _parameters(op: Operation) -> list:
    path = {"case_id": {"type": "integer", "minimum": 1}, "ref": TypeAdapter(LineRef).json_schema()}
    return [{"name": n, "in": "path", "required": True, "schema": path[n]} for n in re.findall(r"{(\w+)}", op.path)] \
        + [{"name": n, "in": "query", "required": must, "schema": schema} for n, must, schema in op.query]


def openapi() -> dict:
    wanted = [(op.name, part) for op in TABLE for part in (200, *op.errors, *(["request"] if op.request else []))]
    schemas, defs = TypeAdapter.json_schemas(
        [((name, part), "validation", TypeAdapter(_model_of(BY_NAME[name], part))) for name, part in wanted],
        ref_template="#/components/schemas/{model}")
    paths: dict = {}
    for op in TABLE:
        said = {n: _body(schemas[((op.name, n), "validation")]) for n in ("request", 200, *op.errors) if (op.name, n) in wanted}
        paths.setdefault(f"/api/v1{op.path}", {})[op.method.lower()] = {
            "operationId": op.name, "description": op.rules, "x-release": op.release, "x-roles": list(op.roles),
            "x-store": op.store, "x-backend": "listener" if op.release == 1 else "missing",
            "x-plane": "read" if op.method == "GET" else "write",
            **({"x-mfa": "iris-enforce-mfa"} if op.release == 2 else {}), "parameters": _parameters(op),
            **({"requestBody": {"required": True, **said["request"]}} if op.request else {}),
            "responses": {str(n): {"description": "OK" if n == 200 else _model_of(op, n).__name__, **said[n]}
                          for n in (200, *op.errors)}}
    return {"openapi": "3.1.0", "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
            "info": {"title": "SOC Portal, releases 1 and 2", "version": VERSION,
                     "description": "Release 1 has a read-only listener pending lab verification. Release 2 is unavailable. "
                                    "When the access log cannot be written, reads go on and every "
                                    "write is refused."},
            "security": [{"irisSession": []}], "paths": paths,
            "components": {"schemas": defs["$defs"], "securitySchemes": {"irisSession": {
                "type": "apiKey", "in": "cookie", "name": "session", "description": "The session cookie IRIS sets."}}}}


def parse(name: str, part, body):
    """`body` read as the `request` of operation `name`, or as its answer with status `part`."""
    return TypeAdapter(_model_of(BY_NAME[name], part)).validate_json(json.dumps(body))


def spec_block() -> str:
    head = ("| Thao tác | Đường dẫn (dưới `/api/v1`) | Bản | Vai trò | Kho | Lỗi khai báo |", "|---|---|---|---|---|---|")
    rows = [f"| `{op.name}` | {op.method} `{op.path}` | {op.release} | {', '.join(f'`{r}`' for r in op.roles)} | {op.store} | "
            f"{', '.join(map(str, op.errors))} |" for op in TABLE]
    return "\n".join([BEGIN, *head, *rows, END])


def with_block(text: str) -> Optional[str]:
    """The spec with its list of operations as this table has it; None when it does not hold one pair of markers."""
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        return None
    before, rest = text.split(BEGIN)
    return before + spec_block() + rest.split(END)[1]


def exported_types(base=_Model) -> list:
    """Every type the contract declares, without the shared parts whose name opens with `_`."""
    found = [t for sub in base.__subclasses__() for t in (sub, *exported_types(sub))]
    return [t for t in found if not t.__name__.startswith("_")]


def _objects(node) -> list:
    """Every object schema under `node`."""
    inner = node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()
    own = [node] if isinstance(node, dict) and isinstance(node.get("properties"), dict) else []
    return own + [found for value in inner for found in _objects(value)]


_ALL, _DECIDE = {"soc_lead", "soc_analyst", "soc_engineer"}, {"soc_lead", "soc_analyst"}
_LIST, _OF_CASE = {401, 403, 422, 429, 503}, {401, 403, 404, 429, 503}
_STORES, _AND_LOG = {"iris", "case_state"}, {"iris", "case_state", "access_log"}
_PAGED = {"cursor": False, "limit": False}
DECIDED = {
    "getSession": ("GET /session", 1, _ALL, {401, 403, 429, 503}, _STORES, {}),
    "listCases": ("GET /cases", 1, _ALL, _LIST, _STORES, {"waiting": False, **_PAGED}),
    "getCase": ("GET /cases/{case_id}", 1, _ALL, _OF_CASE, _STORES, {}),
    "getCaseGroup": ("GET /cases/{case_id}/group", 1, _ALL, _OF_CASE, _STORES, {}),
    "getMatrix": ("GET /cases/{case_id}/matrix", 1, _ALL, _OF_CASE, _STORES, {}),
    "getReport": ("GET /cases/{case_id}/report", 1, _ALL, _OF_CASE, _STORES, {}),
    "getCitedLine": ("GET /cases/{case_id}/evidence/{ref}", 1, _ALL, _OF_CASE | {422}, _STORES, {"run_id": True}),
    "listAlerts": ("GET /alerts", 1, _ALL, _LIST, _STORES, _PAGED),
    "listAccessLog": ("GET /audit", 1, _ALL, _LIST, _AND_LOG, _PAGED),
    "recordVerdict": ("POST /cases/{case_id}/verdict", 2, _DECIDE, _OF_CASE | {409, 422}, _AND_LOG, {}),
    "closeCase": ("POST /cases/{case_id}/close", 2, _DECIDE, _OF_CASE | {409, 422}, _AND_LOG, {})}
GROUPS = {"soc_analyst": "SOC Analysts", "soc_lead": "SOC Leads", "soc_engineer": "SOC Engineers"}
LABELS = {"tp_with_impact": "TP_CONFIRMED", "tp_no_impact": "TP_CONFIRMED", "fp_proven": "FP_DISMISSED",
          "fp_needs_monitoring": "none"}
SIGNED_IN = ([{"irisSession": []}], {"irisSession": ("apiKey", "cookie", "session")})


_RULES = {
    "info": "f4cc7b7657d00d757e3ebff24ef57e81cbc43c747e5808189001a889e25428a8",
    "getSession": "fbcb6a4e0bd075278f2c436765ea474b18d85bc447adf13085e0a4fa0fba9693",
    "listCases": "9597e4068aecfabd26103c1bfc4086b542602cc13704b4b338fd94caeba0b1fb",
    "getCase": "c365309fb8a658f31323ab2889942ed4e83076549e5ff4f7e383cdda2f8ec13f",
    "getCaseGroup": "f60226aa8631a3a7fdc6092ec7569d2aef404f9934bae191114391721fb7b56d",
    "getMatrix": "e03c00662adc85c8937f222d2ea2b749d5cc47f4bef5fa8fe10259e0b056c382",
    "getReport": "d58ddcb88183e1f0941e5b9099aa629d4f5e2dac041b38c1c44cef5a157cf7fd",
    "getCitedLine": "542792d9b9e386ceb8c69e4c5d6aa1201ab5816119d9178c12fabe29f2b86893",
    "listAlerts": "0b3ff649cf209211392c839eaa2dad618cfec85081c04df66ebd5af9837cd36b",
    "listAccessLog": "9e9a68535066b8d1a7aeffaf797c15f85693b75e168aa5e24f37c83475bab48d",
    "recordVerdict": "3031f6650f07032b65d217616381147e93b29be5a8720701433963461c0b4c48",
    "closeCase": "3e84f11dde7462df2bc008f6f35cebe3025bd76b883bbe69fbb4bf0a996d4407"
}
_PARAMETERS = {
    "case_id": {"type": "integer", "minimum": 1}, "ref": {"type": "string", "pattern": "^L[1-9][0-9]*$"},
    "limit": {"type": "integer", "minimum": 1, "maximum": 100}, "waiting": {"type": "boolean"},
    "cursor": {"type": "string"}, "run_id": {"type": "string", "pattern": r"\S"}}


def _parameters_match(name, actual):
    if name not in DECIDED:
        return False
    route, *_, query = DECIDED[name]
    expected = [{"name": k, "in": "path", "required": True, "schema": _PARAMETERS[k]}
                for k in re.findall(r"{(\w+)}", route)]
    expected.extend({"name": k, "in": "query", "required": required, "schema": _PARAMETERS[k]}
                    for k, required in query.items())
    return sorted(map(json_digest, actual)) == sorted(map(json_digest, expected))


def _exported(doc: dict) -> dict:
    """The document in the words of DECIDED."""
    def sources(op: dict) -> set:
        named = op["responses"]["503"]["content"]["application/json"]["schema"]["$ref"].rpartition("/")[2]
        return set(doc["components"]["schemas"][named]["properties"]["source"]["enum"])

    return {op["operationId"]: (f"{method.upper()} {path.removeprefix('/api/v1')}", op["x-release"], set(op["x-roles"]),
                                {int(n) for n in op["responses"]} - {200}, sources(op) if "503" in op["responses"] else set(),
                                {p["name"]: p["required"] for p in op["parameters"] if p["in"] == "query"})
            for path, item in doc["paths"].items() for method, op in item.items()}


def _read_guards(schemas: dict) -> list:
    """Independent requirements that must survive regeneration from changed Python types."""
    errors = []
    tenants = schemas["Session"]["properties"].get("tenants", {})
    if tenants.get("maxItems") != 1 or tenants.get("items", {}).get("const") != "lab":
        errors.append("portal contract: a session can leave lab")
    for name in ("CaseRef", "AlertOfCase", "AlertOfNoCase", "AccessOfTenant"):
        if schemas[name]["properties"].get("tenant_id", {}).get("const") != "lab":
            errors.append(f"portal contract: {name} can leave lab")
    for name in ("StoredMatrix", "Report", "ReportNotWritten", "VerdictWrite", "CloseWrite", "CaseChanged", "CaseClosed", "VerdictWritten"):
        if schemas[name]["properties"].get("stamp", {}).get("pattern") != "^[0-9a-f]{64}$":
            errors.append(f"portal contract: {name} lacks the revision digest")
    if schemas["CaseRef"]["properties"].get("iris_epoch", {}).get("pattern") != r"\S":
        errors.append("portal contract: missing case epoch")
    for name in ("AloneCell", "DecidingCell", "ContextCell", "EmptyCell", "UnansweredCell"):
        fields = schemas[name]["properties"]
        decides = name in ("AloneCell", "DecidingCell")
        if fields.get("decides", {}).get("const") is not decides:
            errors.append(f"portal contract: {name} changed its scoring status")
        if fields.get("holds_dismissal", {}).get("type") != "boolean":
            errors.append(f"portal contract: {name} lacks a dismissal guard")
        if decides and fields.get("refs", {}).get("minItems") != 1:
            errors.append(f"portal contract: {name} can decide without evidence")
    return errors


def verify(doc: dict) -> list:
    """What the document must hold whatever its types say. A validator of the 3.1 grammar is not installed here."""
    schemas, said = doc["components"]["schemas"], _exported(doc)
    guards = _read_guards(schemas)
    if json_digest(doc["info"].get("description")) != _RULES["info"]:
        guards.append("portal contract: review changed release and audit policy")
    for item in doc["paths"].values():
        for method, op in item.items():
            name = op["operationId"]
            if json_digest(op.get("description")) != _RULES.get(name):
                guards.append(f"portal contract: review changed rules for {name}")
            if not _parameters_match(name, op["parameters"]):
                guards.append(f"portal contract: {name} parameters changed")
            expected = ("read", None, "listener") if method == "get" else ("write", "iris-enforce-mfa", "missing")
            if (op.get("x-plane"), op.get("x-mfa"), op.get("x-backend")) != expected or "security" in op:
                guards.append(f"portal contract: {op['operationId']} bypasses the session or release boundary")
    signed = (doc.get("security"), {name: (s["type"], s["in"], s["name"])
                                    for name, s in doc["components"]["securitySchemes"].items()})
    labels = {s["properties"]["verdict"]["const"]: s["x-feedback-label"] for s in schemas.values() if "x-feedback-label" in s}
    bad = guards + [f"portal contract: {name} is {said.get(name)}, the owner decided {DECIDED.get(name)}"
           for name in (*DECIDED, *(set(said) - set(DECIDED))) if said.get(name) != DECIDED.get(name)]
    bad += [f"portal contract: {what} are {got}, the owner decided {want}" for what, got, want in (
        ("the access log's operations", set(OPERATIONS), set(DECIDED)), ("the IRIS groups", ROLE_GROUPS, GROUPS),
        ("the tags of a verdict", labels, LABELS), ("the ways to sign in", signed, SIGNED_IN)) if got != want]
    bad += [f"portal contract: unresolved schema {r}"
            for r in sorted(set(re.findall(r'"#/components/schemas/([^"]+)"', json.dumps(doc))) - set(schemas))]
    for t in exported_types():
        rules = t.__pydantic_decorators__
        if t.__name__ not in schemas:
            bad.append(f"portal contract: no operation uses {t.__name__}")
        if rules.field_validators or rules.model_validators or rules.validators or rules.root_validators:
            bad.append(f"portal contract: {t.__name__} holds a rule in Python that the exported schema does not")
    for obj in _objects(schemas):
        if obj.get("additionalProperties") is not False:
            bad.append(f"portal contract: {obj.get('title')} takes names it does not declare")
        if set(obj.get("required", ())) != set(obj["properties"]):
            bad.append(f"portal contract: {obj.get('title')} can leave out a name without saying it is not known")
        if FORBIDDEN_NAMES & set(obj["properties"]):
            bad.append(f"portal contract: {obj.get('title')} carries {sorted(FORBIDDEN_NAMES & set(obj['properties']))}")
    return bad
