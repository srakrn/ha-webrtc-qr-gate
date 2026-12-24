"""Server-rendered administration UI and OIDC routes."""

from __future__ import annotations

import hmac
import logging
from collections.abc import Iterable
from datetime import datetime
from http import HTTPStatus
from pathlib import Path
from typing import Annotated, Any, cast
from urllib.parse import parse_qs, urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from schimudtaccess.action_dispatch import (
    ActionDispatcher,
    DispatchReport,
    TriggerOutcome,
)
from schimudtaccess.actions import (
    FAILURE_REASONS,
    ActionSetInUseError,
    ActionSetStore,
    ActionStoreError,
    ActionValidationError,
)
from schimudtaccess.auth import (
    AuthenticationError,
    AuthNotConfiguredError,
    AuthService,
    NotAuthorisedError,
    SessionUser,
    safe_next_path,
)
from schimudtaccess.config import LensCorrection, Settings
from schimudtaccess.credentials import (
    Credential,
    CredentialNotFoundError,
    CredentialStoreError,
    CredentialType,
    CredentialValidationError,
    DenialReason,
    IssuedCredential,
)
from schimudtaccess.db import Database, DatabaseError
from schimudtaccess.local_auth import LOGIN_WINDOW_SECONDS, LoginRateLimited
from schimudtaccess.passes import (
    VISITOR_PASS_INSTRUCTIONS,
    VISITOR_PASS_WARNING,
    VisitorPassData,
    qr_data_uri,
    qr_png_bytes,
    qr_svg_text,
    render_visitor_pass_png,
)
from schimudtaccess.runtime import RuntimeState, system_resources
from schimudtaccess.scanner.calibration import load_lens_correction, save_lens_correction
from schimudtaccess.scanner.detector import parse_credential_payload
from schimudtaccess.supervisor import ScannerSupervisor
from schimudtaccess.web.forms import (
    parse_local_datetime,
    parse_recurring_windows,
)

logger = logging.getLogger(__name__)

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_CREDENTIAL_TYPE_LABELS = {
    "permanent": "Permanent",
    "temporary": "Temporary",
    "single_use": "Single use",
    "limited_use": "Limited uses",
    "recurring": "Recurring",
}
_DENIAL_REASON_LABELS = {
    "unknown_credential": "Unknown credential",
    "revoked": "Revoked",
    "not_yet_valid": "Not yet valid",
    "expired": "Expired",
    "usage_limit_reached": "Usage limit reached",
    "outside_schedule": "Outside schedule",
    "engine_unavailable": "Credential storage unavailable",
    "action_set_unavailable": "Action set unavailable",
    "legacy_policy": "Legacy policy denial",
}
_ACTION_RESULT_LABELS = {
    "pending": "Pending",
    "accepted": "Accepted",
    "rejected": "Rejected",
    "ambiguous": "Outcome unknown",
    "skipped": "Not attempted",
    "throttled": "Throttled",
}
_ACTION_RESULT_CLASSES = {
    "accepted": "good",
    "rejected": "bad",
    "ambiguous": "warn",
    "pending": "warn",
    "skipped": "warn",
    "throttled": "bad",
}


def _localtime_filter(value: object, timezone_name: str) -> str:
    if value is None:
        return "—"
    if not isinstance(value, datetime):
        return str(value)
    try:
        return value.astimezone(ZoneInfo(timezone_name)).strftime("%d %b %Y, %H:%M")
    except (ValueError, KeyError):
        return value.isoformat()


def _weekdays_filter(value: object) -> str:
    if not isinstance(value, Iterable):
        return str(value)
    days = sorted({day for day in value if isinstance(day, int) and 0 <= day <= 6})
    return ", ".join(_WEEKDAYS[day] for day in days) or "—"


def _datetime_local_filter(value: object, timezone_name: str) -> str:
    if not isinstance(value, datetime):
        return ""
    try:
        return value.astimezone(ZoneInfo(timezone_name)).strftime("%Y-%m-%dT%H:%M")
    except (ValueError, KeyError):
        return ""


def _label_filter(value: object, labels: dict[str, str]) -> str:
    raw = str(value) if value is not None else ""
    return labels.get(raw, raw.replace("_", " ").capitalize() or "—")


templates.env.filters["localtime"] = _localtime_filter
templates.env.filters["datetime_local"] = _datetime_local_filter
templates.env.filters["weekdays"] = _weekdays_filter
templates.env.filters["credential_type_label"] = lambda value: _label_filter(
    value, _CREDENTIAL_TYPE_LABELS
)
templates.env.filters["denial_reason_label"] = lambda value: _label_filter(
    value, _DENIAL_REASON_LABELS
)
templates.env.filters["action_result_label"] = lambda value: _label_filter(
    value, _ACTION_RESULT_LABELS
)
templates.env.filters["action_result_class"] = lambda value: _ACTION_RESULT_CLASSES.get(
    str(value), "warn"
)

router = APIRouter()

_STATIC_DIR = Path(__file__).parent / "static"
static_files = StaticFiles(directory=str(_STATIC_DIR))


_NOTICE_MESSAGES = {
    "scanner_enabled": "Scanner enabled.",
    "scanner_enable_failed": "Scanner could not be started; check RTSP configuration and logs.",
    "scanner_disabled": "Scanner disabled.",
    "scanner_stopping": "Scanner is still stopping. Check its status before enabling it again.",
    "lens_saved": "Lens correction saved for the next scanner start.",
    "lens_reset": "Environment lens settings restored for the next scanner start.",
    "revoked": "Credential revoked.",
    "unrevoked": "Credential access restored.",
    "renamed": "Credential renamed.",
    "notes_updated": "Remarks updated.",
    "max_uses_updated": "Usage limit updated.",
    "expiry_updated": "Credential expiry updated.",
    "action_saved": "Action set saved.",
    "action_deleted": "Action set deleted.",
    "action_assigned": "Credential action set updated.",
    "failure_saved": "Failure action saved.",
    "failure_cleared": "Failure action cleared.",
    "generic_qr_saved": "Generic QR notification action saved.",
    "generic_qr_cleared": "Generic QR notification action cleared.",
    "good_qr_saved": "Default action for good QR saved.",
    "good_qr_cleared": "Default action for good QR cleared.",
    "dispatch_policy_saved": "Failure-action budget updated.",
}

_LOGIN_ERROR_MESSAGES = {
    "not_admin": "Your account is not a member of the configured administrator group.",
    "login_failed": "Sign-in failed or expired. Please try again.",
    "config": "Authentication is not fully configured.",
}


class LoginRequired(Exception):
    def __init__(self, next_path: str) -> None:
        self.next_path = safe_next_path(next_path)


def _services(request: Request) -> tuple[Settings, AuthService, RuntimeState, ScannerSupervisor]:
    app = request.app
    return (
        app.state.settings,
        app.state.auth,
        app.state.runtime,
        app.state.scanner_supervisor,
    )


def _engine(request: Request) -> Any:
    return request.app.state.credential_engine


def _actions(request: Request) -> ActionSetStore:
    return cast(ActionSetStore, request.app.state.action_store)


def _enabled_action_sets(request: Request) -> list[Any]:
    try:
        return _actions(request).list_sets(include_disabled=False)
    except ActionStoreError:
        return []


def _all_action_set_names(request: Request) -> dict[str, str]:
    try:
        return {item.id: item.name for item in _actions(request).list_sets()}
    except ActionStoreError:
        return {}


def _action_set_count(request: Request) -> int:
    try:
        return len(_actions(request).list_sets())
    except ActionStoreError:
        return 0


def _require_admin(request: Request) -> SessionUser:
    auth: AuthService = request.app.state.auth
    if not auth.configured:
        raise HTTPException(
            status_code=503,
            detail="Authentication is not configured; the administration interface is disabled.",
        )
    user = auth.load_session(request.cookies.get(auth.settings.session_cookie_name))
    if user is None:
        if request.method in {"GET", "HEAD"}:
            target = str(request.url.path)
            if request.url.query:
                target = f"{target}?{request.url.query}"
            raise LoginRequired(target)
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


AdminUser = Annotated[SessionUser, Depends(_require_admin)]


def _text(form: Any, key: str) -> str:
    value = form.get(key)
    return value if isinstance(value, str) else ""


async def _form_and_csrf(request: Request, user: SessionUser) -> Any:
    form = await request.form()
    auth: AuthService = request.app.state.auth
    token = form.get("csrf_token")
    if not isinstance(token, str) or not auth.verify_csrf(user, token):
        raise HTTPException(status_code=403, detail="CSRF validation failed.")
    return form


def _redirect(url: str, *, status_code: int = 303) -> RedirectResponse:
    return RedirectResponse(url, status_code=status_code)


def _session_redirect(settings: Settings, token: str, next_path: str) -> RedirectResponse:
    response = _redirect(safe_next_path(next_path))
    response.headers["Cache-Control"] = "no-store"
    response.set_cookie(
        settings.session_cookie_name,
        token,
        max_age=settings.session_max_age_seconds,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )
    return response


def _render(
    request: Request,
    name: str,
    context: dict[str, Any],
    *,
    status_code: int = 200,
) -> HTMLResponse:
    response = templates.TemplateResponse(
        request=request,
        name=name,
        context=context,
        status_code=status_code,
    )
    return cast(HTMLResponse, response)


def _base_context(request: Request, user: SessionUser | None, **extra: Any) -> dict[str, Any]:
    settings = request.app.state.settings
    context: dict[str, Any] = {
        "user": user,
        "notice": _NOTICE_MESSAGES.get(request.query_params.get("notice", "")),
        "error": extra.pop("error", None),
        "timezone_name": settings.timezone,
    }
    context.update(extra)
    return context


@router.get("/", include_in_schema=False)
def index() -> RedirectResponse:
    return _redirect("/admin")


@router.get("/auth/login", response_class=HTMLResponse)
def login_get(
    request: Request,
    next: str = "/",
    error: str | None = None,
) -> Response:
    auth: AuthService = request.app.state.auth
    safe_next = safe_next_path(next)
    if auth.settings.auth_mode == "local":
        return _local_login_page(request, auth, safe_next)
    if not auth.configured:
        return _render(
            request,
            "login.html",
            _base_context(request, None, configured=False, next_path=safe_next),
            status_code=503,
        )
    if error is not None:
        message = _LOGIN_ERROR_MESSAGES.get(error, _LOGIN_ERROR_MESSAGES["login_failed"])
        status = 403 if error == "not_admin" else 400
        return _render(
            request,
            "login.html",
            _base_context(
                request,
                None,
                configured=True,
                error=message,
                next_path=safe_next,
            ),
            status_code=status,
        )
    try:
        authorization_url, state_token = auth.start_login(safe_next)
    except (AuthenticationError, AuthNotConfiguredError) as exc:
        logger.warning("OIDC login start failed: %s", type(exc).__name__)
        return _render(
            request,
            "login.html",
            _base_context(
                request,
                None,
                configured=True,
                error=(
                    "Sign-in is temporarily unavailable because the identity provider "
                    "could not be reached."
                ),
                next_path=safe_next,
            ),
            status_code=502,
        )
    response = _redirect(authorization_url, status_code=302)
    response.set_cookie(
        auth.state_cookie_name,
        state_token,
        max_age=300,
        httponly=True,
        secure=auth.settings.session_cookie_secure,
        samesite="lax",
        path="/auth",
    )
    return response


def _local_login_page(
    request: Request,
    auth: AuthService,
    next_path: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    local, signer = auth.local, auth.signer
    if local is None or signer is None:
        response = _render(
            request, "login_local.html", _base_context(request, None), status_code=503
        )
    else:
        state, state_cookie = signer.create_login_state(next_path)
        response = _render(
            request,
            "login_local.html",
            _base_context(request, None, csrf=state.state, mfa=local.mfa_enabled, error=error),
            status_code=status_code,
        )
        response.set_cookie(
            auth.local_state_cookie_name,
            state_cookie,
            max_age=300,
            httponly=True,
            secure=auth.settings.session_cookie_secure,
            samesite="lax",
            path="/auth/login",
        )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/auth/login", response_class=HTMLResponse)
async def local_login(request: Request) -> Response:
    auth: AuthService = request.app.state.auth
    if auth.settings.auth_mode != "local":
        raise HTTPException(405, "Local sign-in is not enabled.")
    if auth.local is None or auth.signer is None:
        return _local_login_page(request, auth, "/")

    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise HTTPException(415, "Expected a sign-in form.")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 8192:
            raise HTTPException(413, "Sign-in form is too large.")
        body.extend(chunk)
    try:
        form = parse_qs(body.decode("utf-8"), max_num_fields=4, errors="strict")
    except ValueError as exc:
        raise HTTPException(400, "Invalid sign-in form.") from exc

    state = auth.signer.load_login_state(request.cookies.get(auth.local_state_cookie_name))
    csrf = form.get("csrf_token", [""])[0]
    if state is None or not csrf.isascii() or not hmac.compare_digest(state.state, csrf):
        raise HTTPException(403, "Sign-in form expired or invalid. Reopen the sign-in page.")

    try:
        token = await run_in_threadpool(
            auth.complete_local_login,
            form.get("username", [""])[0],
            form.get("password", [""])[0],
            form.get("otp", [""])[0],
        )
    except LoginRateLimited:
        response = _local_login_page(
            request,
            auth,
            state.next_path,
            status_code=429,
            error="Too many sign-in attempts. Try again in one minute.",
        )
        response.headers["Retry-After"] = str(LOGIN_WINDOW_SECONDS)
        return response
    except DatabaseError:
        return _local_login_page(
            request,
            auth,
            state.next_path,
            status_code=503,
            error="Sign-in is temporarily unavailable.",
        )
    if token is None:
        return _local_login_page(
            request, auth, state.next_path, status_code=401, error="Sign-in failed."
        )
    redirect = _session_redirect(auth.settings, token, state.next_path)
    redirect.delete_cookie(auth.local_state_cookie_name, path="/auth/login")
    return redirect


@router.get("/auth/callback", response_class=HTMLResponse)
def auth_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> Response:
    auth: AuthService = request.app.state.auth
    if not auth.settings.oidc_configured or not auth.configured:
        return _redirect("/auth/login")
    if error is not None or not code or not state:
        response = _redirect("/auth/login?error=login_failed")
        response.delete_cookie(auth.state_cookie_name, path="/auth")
        return response
    state_cookie = request.cookies.get(auth.state_cookie_name)
    try:
        _user, session_token, next_path = auth.complete_login(code, state, state_cookie)
    except NotAuthorisedError:
        response = _redirect("/auth/login?error=not_admin")
    except (AuthenticationError, AuthNotConfiguredError) as exc:
        logger.warning("OIDC callback failed: %s", type(exc).__name__)
        response = _redirect("/auth/login?error=login_failed")
    else:
        response = _session_redirect(auth.settings, session_token, next_path)
    response.delete_cookie(auth.state_cookie_name, path="/auth")
    return response


@router.post("/auth/logout")
async def logout(request: Request, user: AdminUser) -> RedirectResponse:
    await _form_and_csrf(request, user)
    settings: Settings = request.app.state.settings
    response = _redirect("/auth/login")
    response.delete_cookie(settings.session_cookie_name, path="/")
    return response


@router.get("/admin", response_class=HTMLResponse)
def dashboard(request: Request, user: AdminUser) -> HTMLResponse:
    settings, _auth, runtime, _supervisor = _services(request)
    engine = _engine(request)
    snapshot = runtime.snapshot()
    error_message: str | None = None
    events: list[Any] = []
    active_credential_count = 0
    credential_names: dict[str, str] = {}
    try:
        events = engine.list_audit_events(limit=10)
        credentials = engine.list_credentials(include_revoked=True)
        credential_names = {credential.id: credential.name for credential in credentials}
        active_credential_count = sum(1 for item in credentials if item.revoked_at is None)
    except CredentialStoreError:
        error_message = "Credential storage is currently unavailable; access checks fail closed."
    return _render(
        request,
        "dashboard.html",
        _base_context(
            request,
            user,
            snapshot=snapshot,
            events=events,
            credential_names=credential_names,
            active_credential_count=active_credential_count,
            resources=system_resources(),
            dry_run=settings.dry_run,
            action_set_count=_action_set_count(request),
            error=error_message,
        ),
    )


@router.post("/admin/scanner")
async def toggle_scanner(request: Request, user: AdminUser) -> RedirectResponse:
    form = await _form_and_csrf(request, user)
    _settings, _auth, _runtime, supervisor = _services(request)
    action = _text(form, "action")
    if action == "enable":
        enabled = await run_in_threadpool(supervisor.enable)
        return _redirect(
            "/admin?notice=" + ("scanner_enabled" if enabled else "scanner_enable_failed")
        )
    if action == "disable":
        stopped = await run_in_threadpool(supervisor.disable)
        return _redirect("/admin?notice=" + ("scanner_disabled" if stopped else "scanner_stopping"))
    raise HTTPException(status_code=400, detail="Unknown scanner action.")


@router.get("/admin/scanner/lens", response_class=HTMLResponse)
def scanner_lens(request: Request, user: AdminUser) -> HTMLResponse:
    settings: Settings = request.app.state.settings
    try:
        correction = load_lens_correction(Database(settings.database_path))
    except DatabaseError as exc:
        raise HTTPException(503, "Saved lens settings are unavailable.") from exc
    return _render(
        request,
        "scanner_lens.html",
        _base_context(
            request,
            user,
            values=correction.model_dump()
            if correction is not None
            else settings.model_dump(include=set(LensCorrection.model_fields)),
            source="Saved override" if correction is not None else "Environment settings",
        ),
    )


@router.post("/admin/scanner/lens", response_class=HTMLResponse)
async def update_scanner_lens(request: Request, user: AdminUser) -> Response:
    form = await _form_and_csrf(request, user)
    action = _text(form, "action")
    correction = None
    if action == "save":
        values: dict[str, str | bool] = {
            name: _text(form, name) for name in LensCorrection.model_fields
        }
        values["scan_lens_correction"] = values["scan_lens_correction"] == "on"
        try:
            correction = LensCorrection.model_validate(values)
        except ValidationError:
            return _render(
                request,
                "scanner_lens.html",
                _base_context(
                    request,
                    user,
                    values=values,
                    source="Unsaved values",
                    error="Enter coefficients between -1 and 1 and center values between 0 and 1.",
                ),
                status_code=422,
            )
    elif action != "reset":
        raise HTTPException(400, "Unknown lens settings action.")

    settings: Settings = request.app.state.settings
    try:
        await run_in_threadpool(save_lens_correction, Database(settings.database_path), correction)
    except DatabaseError as exc:
        raise HTTPException(503, "Lens settings could not be saved.") from exc
    notice = "lens_saved" if action == "save" else "lens_reset"
    return _redirect(f"/admin/scanner/lens?notice={notice}")


def _action_form_values(form: Any) -> dict[str, Any]:
    enabled = form.get("enabled")
    return {
        "name": _text(form, "name"),
        "cooldown_seconds": _text(form, "cooldown_seconds"),
        "automations": _text(form, "automations"),
        "enabled": enabled in {"on", "1", "true", "yes"},
    }


def _parse_action_form(values: dict[str, Any]) -> tuple[float, list[str]]:
    try:
        cooldown = float(values["cooldown_seconds"])
    except (TypeError, ValueError) as exc:
        raise ActionValidationError("cooldown must be a number") from exc
    automations = [line.strip() for line in values["automations"].splitlines() if line.strip()]
    return cooldown, automations


def _action_context(
    request: Request,
    user: SessionUser,
    *,
    values: dict[str, Any] | None = None,
    action_set: Any | None = None,
    references: Any | None = None,
    error: str | None = None,
    test_report: DispatchReport | None = None,
) -> dict[str, Any]:
    if values is None:
        if action_set is not None:
            values = {
                "name": action_set.name,
                "cooldown_seconds": f"{action_set.cooldown_seconds:g}",
                "automations": "\n".join(action_set.automations),
                "enabled": action_set.enabled,
            }
        else:
            values = {
                "name": "",
                "cooldown_seconds": "30",
                "automations": "",
                "enabled": True,
            }
    return _base_context(
        request,
        user,
        values=values,
        action_set=action_set,
        references=references,
        error=error,
        test_report=test_report,
    )


def _render_actions_list(
    request: Request,
    user: SessionUser,
    *,
    error: str | None = None,
    policy_values: dict[str, str] | None = None,
    connection_result: TriggerOutcome | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    store = _actions(request)
    try:
        action_sets = store.list_sets()
        bindings = store.failure_bindings()
        generic_qr_binding_id = store.generic_qr_binding_id()
        good_qr_binding_id = store.good_qr_binding_id()
        references = {item.id: store.references(item.id) for item in action_sets}
        policy = store.dispatch_policy()
    except ActionStoreError:
        action_sets = []
        bindings = {}
        generic_qr_binding_id = None
        good_qr_binding_id = None
        references = {}
        policy = None
        error = error or "Action configuration is temporarily unavailable."
    if policy_values is None:
        policy_values = {
            "max_invocations": str(policy.failure_action_max_invocations) if policy else "",
            "window_seconds": (f"{policy.failure_action_window_seconds:g}" if policy else ""),
        }
    enabled_sets = [item for item in action_sets if item.enabled]
    return _render(
        request,
        "actions_list.html",
        _base_context(
            request,
            user,
            action_sets=action_sets,
            references=references,
            failure_reasons=list(FAILURE_REASONS),
            failure_bindings=bindings,
            generic_qr_binding_id=generic_qr_binding_id,
            good_qr_binding_id=good_qr_binding_id,
            enabled_action_sets=enabled_sets,
            policy_values=policy_values,
            ha_configured=request.app.state.settings.ha_configured,
            connection_result=connection_result,
            error=error,
        ),
        status_code=status_code,
    )


@router.get("/admin/actions", response_class=HTMLResponse)
def actions_list(request: Request, user: AdminUser) -> HTMLResponse:
    return _render_actions_list(request, user)


@router.post("/admin/actions/test-connection", response_class=HTMLResponse)
async def action_test_connection(request: Request, user: AdminUser) -> HTMLResponse:
    await _form_and_csrf(request, user)
    dispatcher: ActionDispatcher = request.app.state.action_dispatcher
    outcome = await run_in_threadpool(dispatcher.check_connection)
    runtime: RuntimeState = request.app.state.runtime
    if outcome.ha_reachable is not None:
        runtime.set_ha_connected(outcome.ha_reachable)
    logger.info("admin Home Assistant connection test result=%s", outcome.result.value)
    return _render_actions_list(request, user, connection_result=outcome)


@router.post("/admin/actions/dispatch-policy")
async def action_dispatch_policy_update(request: Request, user: AdminUser) -> Response:
    form = await _form_and_csrf(request, user)
    values = {
        "max_invocations": _text(form, "max_invocations"),
        "window_seconds": _text(form, "window_seconds"),
    }
    try:
        try:
            max_invocations = int(values["max_invocations"].strip())
            window_seconds = float(values["window_seconds"].strip())
        except ValueError as exc:
            raise ActionValidationError("budget values must be numbers") from exc
        _actions(request).update_dispatch_policy(
            max_invocations=max_invocations,
            window_seconds=window_seconds,
        )
    except ActionValidationError as exc:
        return _render_actions_list(
            request, user, error=str(exc), policy_values=values, status_code=400
        )
    except ActionStoreError:
        return _render_actions_list(
            request,
            user,
            error="Action configuration is temporarily unavailable.",
            policy_values=values,
            status_code=503,
        )
    return _redirect("/admin/actions?notice=dispatch_policy_saved")


@router.get("/admin/actions/new", response_class=HTMLResponse)
def action_new_form(request: Request, user: AdminUser) -> HTMLResponse:
    return _render(request, "action_form.html", _action_context(request, user))


@router.post("/admin/actions/new", response_class=HTMLResponse)
async def action_create(request: Request, user: AdminUser) -> Response:
    form = await _form_and_csrf(request, user)
    values = _action_form_values(form)
    try:
        cooldown, automations = _parse_action_form(values)
        created = _actions(request).create_set(
            name=values["name"],
            cooldown_seconds=cooldown,
            automations=automations,
            enabled=bool(values["enabled"]),
        )
    except ActionValidationError as exc:
        return _render(
            request,
            "action_form.html",
            _action_context(request, user, values=values, error=str(exc)),
            status_code=400,
        )
    except ActionStoreError:
        return _render(
            request,
            "action_form.html",
            _action_context(
                request,
                user,
                values=values,
                error="Action configuration is temporarily unavailable.",
            ),
            status_code=503,
        )
    return _redirect(f"/admin/actions/{created.id}?notice=action_saved")


@router.get("/admin/actions/{action_set_id}", response_class=HTMLResponse)
def action_detail(request: Request, action_set_id: str, user: AdminUser) -> HTMLResponse:
    store = _actions(request)
    try:
        action_set = store.get_set(action_set_id)
        if action_set is None:
            raise HTTPException(status_code=404, detail="Action set not found.")
        references = store.references(action_set_id)
    except ActionStoreError:
        raise HTTPException(
            status_code=503, detail="Action configuration is temporarily unavailable."
        ) from None
    return _render(
        request,
        "action_form.html",
        _action_context(request, user, action_set=action_set, references=references),
    )


@router.post("/admin/actions/{action_set_id}/test", response_class=HTMLResponse)
async def action_test(request: Request, action_set_id: str, user: AdminUser) -> HTMLResponse:
    await _form_and_csrf(request, user)
    store = _actions(request)
    try:
        action_set = store.get_set(action_set_id)
        if action_set is None:
            raise HTTPException(status_code=404, detail="Action set not found.")
        references = store.references(action_set_id)
    except ActionStoreError:
        raise HTTPException(
            status_code=503, detail="Action configuration is temporarily unavailable."
        ) from None
    dispatcher: ActionDispatcher = request.app.state.action_dispatcher
    report = await run_in_threadpool(dispatcher.test_plan, action_set.plan())
    runtime: RuntimeState = request.app.state.runtime
    if report.ha_reachable is not None:
        runtime.set_ha_connected(report.ha_reachable)
    logger.info(
        "admin action test action_set_id=%s result=%s",
        action_set_id,
        report.result.value,
    )
    return _render(
        request,
        "action_form.html",
        _action_context(
            request,
            user,
            action_set=action_set,
            references=references,
            test_report=report,
        ),
    )


@router.post("/admin/actions/generic-qr")
async def action_generic_qr_update(request: Request, user: AdminUser) -> Response:
    form = await _form_and_csrf(request, user)
    try:
        action_set_id = _text(form, "action_set_id").strip()
        if action_set_id:
            _actions(request).set_generic_qr_binding(action_set_id)
            notice = "generic_qr_saved"
        else:
            _actions(request).clear_generic_qr_binding()
            notice = "generic_qr_cleared"
    except (ValueError, ActionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except ActionStoreError:
        raise HTTPException(
            status_code=503, detail="Action configuration is temporarily unavailable."
        ) from None
    return _redirect(f"/admin/actions?notice={notice}")


@router.post("/admin/actions/good-qr")
async def action_good_qr_update(request: Request, user: AdminUser) -> Response:
    form = await _form_and_csrf(request, user)
    try:
        action_set_id = _text(form, "action_set_id").strip()
        if action_set_id:
            _actions(request).set_good_qr_binding(action_set_id)
            notice = "good_qr_saved"
        else:
            _actions(request).clear_good_qr_binding()
            notice = "good_qr_cleared"
    except (ValueError, ActionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except ActionStoreError:
        raise HTTPException(
            status_code=503, detail="Action configuration is temporarily unavailable."
        ) from None
    return _redirect(f"/admin/actions?notice={notice}")


@router.post("/admin/actions/{action_set_id}", response_class=HTMLResponse)
async def action_update(request: Request, action_set_id: str, user: AdminUser) -> Response:
    form = await _form_and_csrf(request, user)
    store = _actions(request)
    try:
        action_set = store.get_set(action_set_id)
        if action_set is None:
            raise HTTPException(status_code=404, detail="Action set not found.")
        references = store.references(action_set_id)
    except ActionStoreError:
        raise HTTPException(
            status_code=503, detail="Action configuration is temporarily unavailable."
        ) from None
    if _text(form, "action") == "delete":
        try:
            store.delete_set(action_set_id)
        except ActionSetInUseError as exc:
            return _render(
                request,
                "action_form.html",
                _action_context(
                    request,
                    user,
                    action_set=action_set,
                    references=references,
                    error=str(exc),
                ),
                status_code=400,
            )
        except ActionStoreError:
            raise HTTPException(
                status_code=503, detail="Action configuration is temporarily unavailable."
            ) from None
        return _redirect("/admin/actions?notice=action_deleted")
    values = _action_form_values(form)
    try:
        cooldown, automations = _parse_action_form(values)
        updated = store.update_set(
            action_set_id,
            name=values["name"],
            cooldown_seconds=cooldown,
            automations=automations,
            enabled=bool(values["enabled"]),
        )
    except ActionValidationError as exc:
        return _render(
            request,
            "action_form.html",
            _action_context(
                request,
                user,
                values=values,
                action_set=action_set,
                references=references,
                error=str(exc),
            ),
            status_code=400,
        )
    except ActionStoreError:
        raise HTTPException(
            status_code=503, detail="Action configuration is temporarily unavailable."
        ) from None
    return _redirect(f"/admin/actions/{updated.id}?notice=action_saved")


@router.post("/admin/actions/failures/{reason}")
async def action_failure_update(request: Request, reason: str, user: AdminUser) -> Response:
    form = await _form_and_csrf(request, user)
    try:
        denial_reason = DenialReason(reason)
        action_set_id = _text(form, "action_set_id").strip()
        if action_set_id:
            _actions(request).set_failure_binding(denial_reason, action_set_id)
            notice = "failure_saved"
        else:
            _actions(request).clear_failure_binding(denial_reason)
            notice = "failure_cleared"
    except (ValueError, ActionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except ActionStoreError:
        raise HTTPException(
            status_code=503, detail="Action configuration is temporarily unavailable."
        ) from None
    return _redirect(f"/admin/actions?notice={notice}")


@router.get("/admin/credentials", response_class=HTMLResponse)
def credentials_list(
    request: Request,
    user: AdminUser,
    include_revoked: str | None = None,
) -> HTMLResponse:
    engine = _engine(request)
    include = include_revoked in {"1", "true", "yes", "on"}
    error_message: str | None = None
    try:
        credentials = engine.list_credentials(include_revoked=include)
    except CredentialStoreError:
        credentials = []
        error_message = "Credential storage is currently unavailable."
    action_set_names = _all_action_set_names(request)
    return _render(
        request,
        "credentials_list.html",
        _base_context(
            request,
            user,
            credentials=credentials,
            action_set_names=action_set_names,
            include_revoked=include,
            error=error_message,
        ),
    )


def _new_credential_context(
    request: Request,
    user: SessionUser,
    *,
    form: dict[str, str] | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    action_sets = _enabled_action_sets(request)
    values = {
        "name": "",
        "credential_type": CredentialType.PERMANENT.value,
        "action_set_id": action_sets[0].id if action_sets else "",
        "valid_from": "",
        "valid_until": "",
        "max_uses": "",
        "recurring_windows": "",
        "notes": "",
    }
    if form is not None:
        values.update(form)
    return _base_context(
        request,
        user,
        form=values,
        credential_types=list(CredentialType),
        action_sets=action_sets,
        error=error,
    )


@router.get("/admin/credentials/new", response_class=HTMLResponse)
def credential_new_form(request: Request, user: AdminUser) -> HTMLResponse:
    return _render(request, "credential_new.html", _new_credential_context(request, user))


@router.post("/admin/credentials/new", response_class=HTMLResponse)
async def credential_create(request: Request, user: AdminUser) -> HTMLResponse:
    form = await _form_and_csrf(request, user)
    settings, _auth, _runtime, _supervisor = _services(request)
    values = {
        key: _text(form, key)
        for key in (
            "name",
            "credential_type",
            "action_set_id",
            "valid_from",
            "valid_until",
            "max_uses",
            "recurring_windows",
            "notes",
        )
    }
    engine = _engine(request)
    available = {item.id: item for item in _enabled_action_sets(request)}
    if values["action_set_id"] not in available:
        return _render(
            request,
            "credential_new.html",
            _new_credential_context(
                request,
                user,
                form=values,
                error="Choose an enabled action set.",
            ),
            status_code=400,
        )
    try:
        max_uses_raw = values["max_uses"].strip()
        max_uses: int | None = int(max_uses_raw) if max_uses_raw else None
        issued = engine.create_credential(
            name=values["name"],
            credential_type=values["credential_type"],
            valid_from=parse_local_datetime(values["valid_from"], settings.timezone),
            valid_until=parse_local_datetime(values["valid_until"], settings.timezone),
            max_uses=max_uses,
            recurring_windows=parse_recurring_windows(values["recurring_windows"]),
            notes=values["notes"],
            action_set_id=values["action_set_id"],
        )
    except (CredentialValidationError, ValueError) as exc:
        return _render(
            request,
            "credential_new.html",
            _new_credential_context(request, user, form=values, error=str(exc)),
            status_code=400,
        )
    except CredentialStoreError:
        return _render(
            request,
            "credential_new.html",
            _new_credential_context(
                request,
                user,
                form=values,
                error="Credential storage is currently unavailable.",
            ),
            status_code=503,
        )
    return _render_credential_issued(
        request,
        user,
        issued,
        action_set_name=available[values["action_set_id"]].name,
        regenerated=False,
    )


def _pass_data_for(credential: Credential, payload: str, timezone_name: str) -> VisitorPassData:
    return VisitorPassData(
        name=credential.name,
        valid_from=_localtime_filter(credential.valid_from, timezone_name),
        valid_until=(
            _localtime_filter(credential.valid_until, timezone_name)
            if credential.valid_until is not None
            else None
        ),
        max_uses=credential.max_uses,
        payload=payload,
    )


def _render_credential_issued(
    request: Request,
    user: SessionUser,
    issued: IssuedCredential,
    *,
    action_set_name: str,
    regenerated: bool,
) -> HTMLResponse:
    credential = issued.credential
    return _render(
        request,
        "credential_created.html",
        _base_context(
            request,
            user,
            credential=credential,
            action_set_name=action_set_name,
            payload=issued.payload,
            qr_data_uri=qr_data_uri(issued.payload),
            regenerated=regenerated,
        ),
    )


@router.post("/admin/credentials/{credential_id}/download")
async def credential_download(
    request: Request,
    credential_id: str,
    user: AdminUser,
) -> Response:
    form = await _form_and_csrf(request, user)
    asset = _text(form, "asset").strip()
    payload = _text(form, "payload").strip()
    engine = _engine(request)
    try:
        credential = engine.get_credential(credential_id)
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    if credential is None:
        raise HTTPException(status_code=404, detail="Credential not found.")
    candidate = parse_credential_payload(payload)
    if candidate is None or candidate.token_hash != credential.token_hash:
        raise HTTPException(status_code=400, detail="This QR code is no longer current.")
    settings: Settings = request.app.state.settings
    if asset == "qr-png":
        content = qr_png_bytes(payload)
        media_type = "image/png"
        filename = f"schimudtaccess-{credential.id}.png"
    elif asset == "qr-svg":
        content = qr_svg_text(payload).encode("utf-8")
        media_type = "image/svg+xml"
        filename = f"schimudtaccess-{credential.id}.svg"
    elif asset == "pass-png":
        content = render_visitor_pass_png(_pass_data_for(credential, payload, settings.timezone))
        media_type = "image/png"
        filename = f"schimudtaccess-pass-{credential.id}.png"
    elif asset == "pass-html":
        pass_data = _pass_data_for(credential, payload, settings.timezone)
        pass_html = templates.get_template("pass.html").render(
            pass_data=pass_data,
            qr_svg=qr_svg_text(payload),
            instructions=VISITOR_PASS_INSTRUCTIONS,
            warning=VISITOR_PASS_WARNING,
        )
        content = pass_html.encode("utf-8")
        media_type = "text/html; charset=utf-8"
        filename = f"schimudtaccess-pass-{credential.id}.html"
    else:
        raise HTTPException(status_code=400, detail="Unknown download format.")
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/admin/credentials/{credential_id}", response_class=HTMLResponse)
def credential_detail(
    request: Request,
    credential_id: str,
    user: AdminUser,
) -> HTMLResponse:
    engine = _engine(request)
    try:
        credential = engine.get_credential(credential_id)
        if credential is None:
            raise HTTPException(status_code=404, detail="Credential not found.")
        events = engine.list_audit_events(credential_id=credential_id, limit=100)
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    return _render(
        request,
        "credential_detail.html",
        _base_context(
            request,
            user,
            credential=credential,
            events=events,
            action_sets=_enabled_action_sets(request),
            action_set_names=_all_action_set_names(request),
        ),
    )


@router.post("/admin/credentials/{credential_id}/revoke")
async def credential_revoke(
    request: Request,
    credential_id: str,
    user: AdminUser,
) -> RedirectResponse:
    await _form_and_csrf(request, user)
    engine = _engine(request)
    try:
        engine.revoke_credential(credential_id)
    except CredentialNotFoundError:
        raise HTTPException(status_code=404, detail="Credential not found.") from None
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    return _redirect(f"/admin/credentials/{credential_id}?notice=revoked")


@router.post("/admin/credentials/{credential_id}/unrevoke")
async def credential_unrevoke(
    request: Request,
    credential_id: str,
    user: AdminUser,
) -> RedirectResponse:
    await _form_and_csrf(request, user)
    engine = _engine(request)
    try:
        engine.unrevoke_credential(credential_id)
    except CredentialNotFoundError:
        raise HTTPException(status_code=404, detail="Credential not found.") from None
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    return _redirect(f"/admin/credentials/{credential_id}?notice=unrevoked")


@router.post("/admin/credentials/{credential_id}/name")
async def credential_rename(
    request: Request,
    credential_id: str,
    user: AdminUser,
) -> RedirectResponse:
    form = await _form_and_csrf(request, user)
    try:
        _engine(request).rename_credential(credential_id, _text(form, "name"))
    except CredentialNotFoundError:
        raise HTTPException(status_code=404, detail="Credential not found.") from None
    except CredentialValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    return _redirect(f"/admin/credentials/{credential_id}?notice=renamed")


@router.post("/admin/credentials/{credential_id}/notes")
async def credential_update_notes(
    request: Request,
    credential_id: str,
    user: AdminUser,
) -> RedirectResponse:
    form = await _form_and_csrf(request, user)
    try:
        _engine(request).update_notes(credential_id, _text(form, "notes"))
    except CredentialNotFoundError:
        raise HTTPException(status_code=404, detail="Credential not found.") from None
    except CredentialValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    return _redirect(f"/admin/credentials/{credential_id}?notice=notes_updated")


@router.post("/admin/credentials/{credential_id}/max-uses")
async def credential_update_max_uses(
    request: Request,
    credential_id: str,
    user: AdminUser,
) -> RedirectResponse:
    form = await _form_and_csrf(request, user)
    raw = _text(form, "max_uses").strip()
    try:
        max_uses = int(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail="max_uses must be a positive integer") from None
    try:
        _engine(request).update_max_uses(credential_id, max_uses)
    except CredentialNotFoundError:
        raise HTTPException(status_code=404, detail="Credential not found.") from None
    except CredentialValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    return _redirect(f"/admin/credentials/{credential_id}?notice=max_uses_updated")


@router.post("/admin/credentials/{credential_id}/regenerate", response_class=HTMLResponse)
async def credential_regenerate(
    request: Request,
    credential_id: str,
    user: AdminUser,
) -> HTMLResponse:
    await _form_and_csrf(request, user)
    engine = _engine(request)
    try:
        issued = engine.regenerate_credential(credential_id)
    except CredentialNotFoundError:
        raise HTTPException(status_code=404, detail="Credential not found.") from None
    except CredentialValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    action_set_name = _all_action_set_names(request).get(
        issued.credential.action_set_id or "", "Not configured"
    )
    return _render_credential_issued(
        request,
        user,
        issued,
        action_set_name=action_set_name or "Not configured",
        regenerated=True,
    )


@router.post("/admin/credentials/{credential_id}/expiry")
async def credential_update_expiry(
    request: Request,
    credential_id: str,
    user: AdminUser,
) -> RedirectResponse:
    form = await _form_and_csrf(request, user)
    settings: Settings = request.app.state.settings
    try:
        valid_until = parse_local_datetime(_text(form, "valid_until"), settings.timezone)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    try:
        _engine(request).update_valid_until(credential_id, valid_until)
    except CredentialNotFoundError:
        raise HTTPException(status_code=404, detail="Credential not found.") from None
    except CredentialValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    return _redirect(f"/admin/credentials/{credential_id}?notice=expiry_updated")


@router.post("/admin/credentials/{credential_id}/action-set")
async def credential_assign_action_set(
    request: Request, credential_id: str, user: AdminUser
) -> RedirectResponse:
    form = await _form_and_csrf(request, user)
    action_set_id = _text(form, "action_set_id").strip()
    try:
        _engine(request).assign_action_set(credential_id, action_set_id)
    except CredentialNotFoundError:
        raise HTTPException(status_code=404, detail="Credential not found.") from None
    except CredentialValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except CredentialStoreError:
        raise HTTPException(
            status_code=503, detail="Credential storage is currently unavailable."
        ) from None
    return _redirect(f"/admin/credentials/{credential_id}?notice=action_assigned")


@router.get("/admin/audit", response_class=HTMLResponse)
def audit_log(
    request: Request,
    user: AdminUser,
    credential_id: str | None = None,
    limit: int = 100,
) -> HTMLResponse:
    engine = _engine(request)
    limit_value = max(1, min(int(limit), 500))
    selected = credential_id.strip() if credential_id and credential_id.strip() else None
    try:
        events = engine.list_audit_events(credential_id=selected, limit=limit_value)
        credentials = engine.list_credentials(include_revoked=True)
    except CredentialStoreError:
        events = []
        credentials = []
    names = {credential.id: credential.name for credential in credentials}
    return _render(
        request,
        "audit.html",
        _base_context(
            request,
            user,
            events=events,
            credentials=credentials,
            credential_names=names,
            selected_credential_id=selected,
            limit=limit_value,
        ),
    )


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(LoginRequired)
    async def login_required_handler(request: Request, exc: LoginRequired) -> RedirectResponse:
        query = urlencode({"next": exc.next_path})
        return _redirect(f"/auth/login?{query}")

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> HTMLResponse:
        if exc.status_code in {301, 302, 303, 307, 308} and exc.headers:
            location = exc.headers.get("Location")
            if location:
                return HTMLResponse(status_code=exc.status_code, headers={"Location": location})
        try:
            title = HTTPStatus(exc.status_code).phrase
        except ValueError:
            title = "Error"
        detail = exc.detail if isinstance(exc.detail, str) else "Request could not be completed."
        return _render(
            request,
            "error.html",
            {
                "user": None,
                "notice": None,
                "error": None,
                "status_code": exc.status_code,
                "title": title,
                "detail": detail,
                "timezone_name": request.app.state.settings.timezone
                if hasattr(request.app.state, "settings")
                else "UTC",
            },
            status_code=exc.status_code,
        )
