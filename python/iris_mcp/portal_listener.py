"""SOC-only read listener, with its own process and bounded pool. See soc-portal/README.md."""
from __future__ import annotations

import hmac
import ipaddress
import logging
import os
from pathlib import Path
import re
import threading

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from pydantic import TypeAdapter, ValidationError

from _common.secret_env import is_unset
from iris_mcp.portal_audit import AccessLog, event
from iris_mcp.portal_identity import AccessDenied, IrisSession, IrisUnavailable
from iris_mcp.portal_store import PortalStore
from portal_review_contract import TABLE, parse
from portal_wire import LineRef

log = logging.getLogger(__name__)
_HEADERS = {"Cache-Control": "private, no-store"}
_REF = TypeAdapter(LineRef)
_FORBIDDEN_ENV = ("IRIS_ADMIN_API_KEY", "CH_STATE_WRITER_PASSWORD", "CH_DECISION_WRITER_PASSWORD")


def _one(headers, name):
    items = headers.getlist(name)
    return items[0] if len(items) == 1 else ""


def _query(op, request):
    query = request.query_params
    fields = {name for name, _, _ in op.query}
    for key in query:
        if key not in fields or len(query.getlist(key)) != 1:
            raise ValueError("query", "malformed")
    params = dict(query)
    if "limit" in fields:
        limit = params.get("limit", "50")
        if not re.fullmatch("[0-9]{1,4}", limit) or not 1 <= int(limit) <= 100:
            raise ValueError("limit", "out_of_range")
        params["limit"] = int(limit)
    if "waiting" in params:
        if params["waiting"] not in ("true", "false"):
            raise ValueError("waiting", "malformed")
        params["waiting"] = params["waiting"] == "true"
    if "cursor" in params and not 0 < len(params["cursor"]) <= 256:
        raise ValueError("cursor", "malformed")
    if "ref" in request.path_params:
        try:
            params["ref"] = _REF.validate_python(request.path_params["ref"])
        except ValidationError as exc:
            raise ValueError("ref", "malformed") from exc
        if not params.get("run_id", "").strip():
            raise ValueError("run_id", "missing")
        if len(params["run_id"]) > 256:
            raise ValueError("run_id", "malformed")
    return params


def _error(status, code, **details):
    return JSONResponse({"code": code, **details}, status_code=status, headers=_HEADERS)


def _unreadable(source, why):
    return _error(503, "source_unreadable", source=source, why=why)


def _refused(status):
    return _error(status, {401: "not_signed_in", 403: "role_refused", 404: "not_found"}[status])


def _scope(data, number, epoch):
    case = data.get("case")
    if number is not None and (not case or case != {"case_id": number, "iris_epoch": epoch, "tenant_id": "lab"}):
        raise AccessDenied(404)


class Portal:
    def __init__(self, credential, store, audit, session, capacity):
        if is_unset(credential) or not re.fullmatch(r"[!-~]{32,512}", credential):
            raise ValueError("invalid portal service credential")
        self.bearer = ("Bearer " + credential).encode()
        self.store, self.audit, self.session = store, audit, session
        self.slots = threading.BoundedSemaphore(capacity)

    def handler(self, op):
        def read(request: Request):
            auth = _one(request.headers, "authorization").encode()
            if not hmac.compare_digest(auth, self.bearer):
                return Response(status_code=403, headers=_HEADERS)
            try:
                address = str(ipaddress.ip_address(_one(request.headers, "x-portal-client-address")))
            except ValueError:
                return Response(status_code=403, headers=_HEADERS)
            context = dict(action=op.name, address=address, user={}, case_id=None, epoch=None)
            acquired = self.slots.acquire(blocking=False)
            try:
                result = self._read(op, request, context) if acquired else _error(429, "too_many_requests", retry_after_s=2)
            finally:
                if acquired:
                    self.slots.release()
            try:
                self.audit.append(event(**context, status=result.status_code))
            except Exception:
                log.error("portal access log write failed")
            return result
        return read

    def _read(self, op, request, context):
        source = "iris"
        try:
            session = self.session(_one(request.headers, "cookie"))
            context["user"] = parse("getSession", 200, session.user).model_dump()
            if context["user"]["role"] not in op.roles:
                return _refused(403)
            params = _query(op, request)
            raw = request.path_params.get("case_id")
            if raw is not None:
                if not re.fullmatch("[1-9][0-9]{0,15}", raw) or int(raw) > 9007199254740991:
                    return _refused(404)
                context["case_id"] = params["case_id"] = int(raw)
                detail = session.case(int(raw)) if session.user["tenants"] else None
                if not detail:
                    return _refused(404)
                if op.name in ("getReport", "getMatrix"):
                    detail = session.report_case(int(raw), detail)
                params.update(detail)
                context["epoch"] = detail["iris_epoch"]
            if op.name == "getSession":
                return JSONResponse(context["user"], headers=_HEADERS)
            if session.user["tenants"] != ["lab"]:
                return _refused(403)
            source = "access_log" if op.name == "listAccessLog" else "case_state"
            if source == "access_log":
                data = self.audit.page(session.user["role"], **params)
            else:
                data = self.store.read(op.name, params, session.may_open)
            _scope(data, context["case_id"], context["epoch"])
            if op.name == "getCitedLine" and any(data[k] != params[k] for k in ("run_id", "ref")):
                return _unreadable(source, "bad_answer")
            validated = parse(op.name, 200, data)
            return JSONResponse(validated.model_dump(mode="json"), headers=_HEADERS)
        except AccessDenied as exc:
            return _refused(exc.args[0])
        except IrisUnavailable as exc:
            return _unreadable("iris", exc.args[0])
        except (KeyError, TypeError, ValidationError, AttributeError):
            return _unreadable(source, "bad_answer")
        except ValueError as exc:
            if len(exc.args) == 2 and exc.args[1] in ("malformed", "missing", "out_of_range", "not_in_report"):
                return _error(422, "invalid", problems=[{"field": exc.args[0], "reason": exc.args[1]}])
            return _unreadable(source, "bad_answer")
        except LookupError:
            return _refused(404)
        except Exception:
            return _unreadable(source, "no_answer")


def create_app(credential, store, audit, session=IrisSession, capacity=8):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    portal = Portal(credential, store, audit, session, capacity)
    for op in TABLE:
        if op.release == 1 and op.method == "GET":
            app.add_api_route("/api/v1" + op.path, portal.handler(op), name=op.name, methods=["GET"])
    return app


def factory():
    present = [name for name in _FORBIDDEN_ENV if os.environ.get(name, "").strip()]
    if present:
        raise RuntimeError("portal listener must not receive privileged credentials: " + ", ".join(present))
    key = Path(os.environ["PORTAL_CREDENTIAL_FILE"]).read_text().strip()
    marker = os.environ.get("PORTAL_AUDIT_MARKER", "/var/lib/portal/audit-gap")
    return create_app(key, PortalStore(), AccessLog(marker))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(factory(), host="0.0.0.0", port=8086, access_log=False, proxy_headers=False)
