"""FastAPI HTTP interface for local and Vercel-hosted Observatory sessions."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, Path as RoutePath, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.datastructures import Headers, MutableHeaders

from .controller import (
    ActionIdConflict,
    DemoController,
    RateLimited,
    RevisionConflict,
    SessionExpired,
    SessionOwnershipError,
    StorageFailure,
)
from .engine import MonitorFailure, ProtocolRejected
from .storage import InMemorySessionStore, RedisRestSessionStore


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=False)


class ActionBase(StrictModel):
    expected_revision: int = Field(ge=1)
    action_id: str = Field(pattern=r"^act_[0-9a-f]{32}$")

PACKET_PATTERN = r"^pkt_[A-Za-z0-9_:-]{1,80}$"
PacketID = Annotated[str, Field(pattern=PACKET_PATTERN)]
PacketPath = Annotated[str, RoutePath(pattern=PACKET_PATTERN)]
ActionPath = Annotated[str, RoutePath(pattern=r"^act_[0-9a-f]{32}$")]


class SendBody(ActionBase):
    sender: Literal["Alice", "Bob", "Claire", "Dave"]
    recipient: Literal["Alice", "Bob", "Claire", "Dave"]
    plaintext: str = Field(min_length=1, max_length=4096)
    automatic: bool = False

    @field_validator("plaintext")
    @classmethod
    def message_byte_limit(cls, value: str) -> str:
        try:
            size = len(value.encode("utf-8"))
        except UnicodeError as error:
            raise ValueError("Invalid message encoding") from error
        if size > 4096 or not value.strip():
            raise ValueError("Message must contain 1 to 4096 UTF-8 bytes")
        return value


class DeliverBody(ActionBase):
    recipient_override: Literal["Alice", "Bob", "Claire", "Dave"] | None = None


class NetworkBody(ActionBase):
    action: Literal["hold", "drop", "reorder", "tamper", "replay", "retry_original"]
    packet_id: PacketID | None = None
    held: bool | None = None
    packet_ids: list[PacketID] | None = Field(default=None, max_length=64)
    field: Literal[
        "ciphertext", "tag", "header.dh", "header.n", "header.pn",
        "header.receiver_iv", "header.v_gov", "header.c_gov.ciphertext",
        "header.c_gov.tag", "header.iv_gov",
    ] | None = None


class GovernmentBody(ActionBase):
    packet_id: PacketID


class ScenarioBody(ActionBase):
    pass


class ResetBody(ActionBase):
    pass


def _mode() -> str:
    mode = os.environ.get("APP_MODE", "public" if os.environ.get("VERCEL") == "1" else "local").lower()
    if mode not in {"local", "public"}:
        raise RuntimeError("APP_MODE must be local or public")
    if os.environ.get("VERCEL") == "1" and mode != "public":
        raise RuntimeError("Hosted Vercel execution requires APP_MODE=public")
    return mode


def _make_controller() -> DemoController:
    if _mode() == "public":
        return DemoController(RedisRestSessionStore.from_environment())
    return DemoController(InMemorySessionStore())


controller = _make_controller()
app = FastAPI(title="Double Ratchet Observatory API", version="1.0.0", debug=False)
COOKIE_NAME = "dro_session"
SESSION_COOKIE_SECURE = _mode() == "public"
MAX_REQUEST_BYTES = 48 * 1024


class RequestBoundary:
    """Bound the actual incoming byte stream and prevent cross-origin writes."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        is_api = scope["path"].startswith("/api/")
        started = False

        async def protected_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                outgoing = MutableHeaders(scope=message)
                if is_api:
                    outgoing["Cache-Control"] = "private, no-store"
                outgoing["X-Content-Type-Options"] = "nosniff"
                outgoing["Referrer-Policy"] = "no-referrer"
            await send(message)

        async def reject(status):
            await JSONResponse(
                {"error": {"category": "input", "code": "INPUT_INVALID"}}, status_code=status,
            )(scope, receive, protected_send)

        if is_api and scope["method"] in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = headers.get("origin")
            if headers.get("sec-fetch-site") == "cross-site":
                await reject(403)
                return
            if origin is not None:
                try:
                    parsed = urlsplit(origin)
                    expected_scheme = "https" if SESSION_COOKIE_SECURE else scope["scheme"]
                    valid = (parsed.scheme == expected_scheme
                             and parsed.netloc.lower() == headers.get("host", "").lower()
                             and not parsed.username and not parsed.password
                             and not parsed.path and not parsed.query and not parsed.fragment)
                except ValueError:
                    valid = False
                if not valid:
                    await reject(403)
                    return
            length = headers.get("content-length")
            if length is not None and (not re.fullmatch(r"[0-9]{1,9}", length) or int(length) > MAX_REQUEST_BYTES):
                await reject(413)
                return
            chunks = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                if len(chunks) + len(message.get("body", b"")) > MAX_REQUEST_BYTES:
                    await reject(413)
                    return
                chunks.extend(message.get("body", b""))
                if not message.get("more_body"):
                    break
            sent = False
            original_receive = receive

            async def replay_body():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": bytes(chunks), "more_body": False}
                return await original_receive()

            receive = replay_body
        try:
            await self.app(scope, receive, protected_send)
        except Exception:
            # API responses are fully materialized before sending. Normalize
            # unexpected failures without echoing exception data into logs.
            if started or not is_api:
                raise
            await JSONResponse({"error": {"category": "infrastructure", "code": "INTERNAL_ERROR"}},
                               status_code=500)(scope, receive, protected_send)


if not SESSION_COOKIE_SECURE:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]", "testserver"])
app.add_middleware(RequestBoundary)


@app.exception_handler(RequestValidationError)
async def invalid_request(_: Request, __: RequestValidationError):
    return JSONResponse({"error": {"category": "input", "code": "INPUT_INVALID"}}, status_code=422)


@app.exception_handler(SessionOwnershipError)
async def ownership_error(_: Request, __: SessionOwnershipError):
    return JSONResponse({"error": {"category": "input", "code": "SESSION_NOT_FOUND"}}, status_code=401)


@app.exception_handler(SessionExpired)
async def expired_error(_: Request, __: SessionExpired):
    return JSONResponse({"error": {"category": "input", "code": "SESSION_EXPIRED"}}, status_code=410)


@app.exception_handler(RevisionConflict)
async def revision_error(_: Request, __: RevisionConflict):
    return JSONResponse({"error": {"category": "conflict", "code": "REVISION_CONFLICT"}}, status_code=409)


@app.exception_handler(ActionIdConflict)
async def action_id_error(_: Request, __: ActionIdConflict):
    return JSONResponse({"error": {"category": "conflict", "code": "REVISION_CONFLICT"}}, status_code=409)


@app.exception_handler(RateLimited)
async def rate_limit_error(_: Request, __: RateLimited):
    return JSONResponse({"error": {"category": "input", "code": "RATE_LIMITED"}}, status_code=429)


@app.exception_handler(MonitorFailure)
async def monitor_error(_: Request, __: MonitorFailure):
    return JSONResponse({"error": {"category": "infrastructure", "code": "TRACE_FAILED"}}, status_code=503)


@app.exception_handler(StorageFailure)
async def storage_error(_: Request, __: StorageFailure):
    return JSONResponse({"error": {"category": "infrastructure", "code": "STORAGE_UNAVAILABLE"}}, status_code=503)


@app.exception_handler(ProtocolRejected)
async def protocol_rejection(_: Request, error: ProtocolRejected):
    status = 429 if error.code == "RATE_LIMITED" else 422
    return JSONResponse({"error": {"category": "input", "code": error.code}}, status_code=status)


@app.get("/api/healthz")
def health() -> dict[str, object]:
    return {"status": "ok", "service": "double-ratchet-observatory", "api_version": 1}


@app.post("/api/sessions", status_code=201)
def create_session(response: Response, body: StrictModel | None = None) -> dict[str, object]:
    cookie, payload = controller.create_session()
    response.set_cookie(
        COOKIE_NAME,
        cookie,
        max_age=3600,
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    return payload


@app.get("/api/session")
def get_session(request: Request) -> dict[str, object]:
    return controller.state(request.cookies.get(COOKIE_NAME))


@app.get("/api/participants")
def participants(request: Request) -> dict[str, object]:
    state = controller.state(request.cookies.get(COOKIE_NAME))
    return {"participants": state["participants"], "revision": state["revision"]}


@app.post("/api/session/reset")
def reset_session(body: ResetBody, request: Request) -> dict[str, object]:
    return controller.reset(request.cookies.get(COOKIE_NAME), body.expected_revision, body.action_id)


@app.post("/api/actions/send")
def send_message(body: SendBody, request: Request) -> dict[str, object]:
    return controller.send(
        request.cookies.get(COOKIE_NAME), expected_revision=body.expected_revision,
        action_id=body.action_id, sender=body.sender, recipient=body.recipient,
        plaintext=body.plaintext, automatic=body.automatic,
    )


@app.post("/api/packets/{packet_id}/deliver")
def deliver_packet(packet_id: PacketPath, body: DeliverBody, request: Request) -> dict[str, object]:
    return controller.deliver(
        request.cookies.get(COOKIE_NAME), expected_revision=body.expected_revision,
        action_id=body.action_id, packet_id=packet_id,
        recipient_override=body.recipient_override,
    )


@app.post("/api/network")
def network_action(body: NetworkBody, request: Request) -> dict[str, object]:
    return controller.network_action(
        request.cookies.get(COOKIE_NAME), expected_revision=body.expected_revision,
        action_id=body.action_id, action=body.action, packet_id=body.packet_id,
        held=body.held, packet_ids=body.packet_ids, field=body.field,
    )


@app.get("/api/packets/{packet_id}")
def inspect_packet(packet_id: PacketPath, request: Request) -> dict[str, object]:
    return controller.packet_view(request.cookies.get(COOKIE_NAME), packet_id)

@app.get("/api/actions/{action_id}")
def inspect_action(action_id: ActionPath, request: Request) -> dict[str, object]:
    return controller.action_view(request.cookies.get(COOKIE_NAME), action_id)


@app.get("/api/scenarios")
def list_scenarios(request: Request) -> dict[str, object]:
    controller.state(request.cookies.get(COOKIE_NAME))
    from .controller import SCENARIOS

    return {"scenarios": [
        {"id": key, "title": value[0], "description": value[1]}
        for key, value in SCENARIOS.items()
    ]}


@app.post("/api/scenarios/{scenario_id}/run")
def run_scenario(scenario_id: str, body: ScenarioBody, request: Request) -> dict[str, object]:
    return controller.run_scenario(
        request.cookies.get(COOKIE_NAME), expected_revision=body.expected_revision,
        action_id=body.action_id, scenario_id=scenario_id,
    )


@app.post("/api/government-access")
def government_access(body: GovernmentBody, request: Request) -> dict[str, object]:
    return controller.government_access(
        request.cookies.get(COOKIE_NAME), expected_revision=body.expected_revision,
        action_id=body.action_id, packet_id=body.packet_id,
    )


_DIST = Path(__file__).resolve().parents[1] / "frontend" / "dist"
if _DIST.is_dir():
    from fastapi.staticfiles import StaticFiles

    app.mount("/", StaticFiles(directory=_DIST, html=True), name="frontend")
