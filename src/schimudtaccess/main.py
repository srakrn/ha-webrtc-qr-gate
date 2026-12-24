"""Application entrypoint for the SchimudtACCESS administration service."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from schimudtaccess.access import AccessController
from schimudtaccess.action_dispatch import (
    ActionDispatcher,
    CooldownStore,
    DispatchLedger,
    FailureActionBudget,
    HttpAutomationClient,
)
from schimudtaccess.actions import ActionSetStore
from schimudtaccess.auth import AuthService
from schimudtaccess.config import Settings
from schimudtaccess.credentials import CredentialEngine, CredentialStoreError
from schimudtaccess.db import DatabaseError
from schimudtaccess.publisher import (
    MqttPublisher,
    NullPublisher,
    Publisher,
    StatusReporter,
)
from schimudtaccess.runtime import RuntimeState
from schimudtaccess.supervisor import ScannerSupervisor
from schimudtaccess.web.routes import install_error_handlers, router, static_files

logger = logging.getLogger(__name__)


def _build_services(
    app: FastAPI, settings: Settings
) -> tuple[
    CredentialEngine,
    RuntimeState,
    ActionSetStore,
    Publisher,
    AccessController,
    ScannerSupervisor,
    AuthService,
    StatusReporter | None,
]:
    runtime = RuntimeState()
    credential_engine = CredentialEngine.from_settings(settings)
    app.state.storage_initialised = False
    try:
        credential_engine.migrate()
    except Exception:
        # Credential operations fail closed on storage errors; the health
        # endpoint and scanner diagnostics remain available.
        logger.exception("database migration failed; credential operations will fail closed")
        runtime.set_service_healthy(False)
    else:
        app.state.storage_initialised = True
        try:
            removed = credential_engine.prune_audit_events(settings.audit_retention_days)
            if removed:
                logger.info("pruned %d audit events older than retention window", removed)
        except Exception:
            logger.exception("audit retention pruning failed; continuing with existing audit log")
        try:
            runtime.initialise_from_summary(credential_engine.audit_summary())
        except CredentialStoreError:
            logger.warning("could not load initial audit counters")

    action_store = ActionSetStore(credential_engine.database)
    cooldowns = CooldownStore(credential_engine.database)
    failure_budget = FailureActionBudget(credential_engine.database)
    dispatcher = ActionDispatcher(
        client=HttpAutomationClient(settings),
        ledger=DispatchLedger(credential_engine.database),
    )
    app.state.action_dispatcher = dispatcher

    def on_scanner_command(enable: bool) -> None:
        supervisor = getattr(app.state, "scanner_supervisor", None)
        publisher = getattr(app.state, "publisher", None)
        if supervisor is None:
            return
        if enable:
            supervisor.enable()
        else:
            supervisor.disable()
        if publisher is not None:
            publisher.publish_snapshot(runtime.snapshot())

    publisher: Publisher
    mqtt_publisher: MqttPublisher | None = None
    if settings.mqtt_configured:
        mqtt_publisher = MqttPublisher(
            settings,
            on_scanner_command=on_scanner_command,
        )
        publisher = mqtt_publisher
    else:
        publisher = NullPublisher()

    access_controller = AccessController(
        settings=settings,
        engine=credential_engine,
        action_store=action_store,
        dispatcher=dispatcher,
        cooldowns=cooldowns,
        failure_budget=failure_budget,
        runtime=runtime,
        publisher=publisher,
    )
    scanner_supervisor = ScannerSupervisor(
        settings=settings,
        access_controller=access_controller,
        runtime=runtime,
    )
    auth = AuthService(settings)

    reporter: StatusReporter | None = None
    if mqtt_publisher is not None:
        reporter = StatusReporter(
            publisher=mqtt_publisher,
            get_snapshot=runtime.snapshot,
            interval_seconds=settings.mqtt_publish_interval_seconds,
        )
    return (
        credential_engine,
        runtime,
        action_store,
        publisher,
        access_controller,
        scanner_supervisor,
        auth,
        reporter,
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    app = FastAPI(title="SchimudtACCESS")

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        current_settings = settings if settings is not None else Settings()
        (
            credential_engine,
            runtime,
            action_store,
            publisher,
            access_controller,
            scanner_supervisor,
            auth,
            reporter,
        ) = _build_services(application, current_settings)
        application.state.settings = current_settings
        application.state.credential_engine = credential_engine
        application.state.runtime = runtime
        application.state.action_store = action_store
        application.state.publisher = publisher
        application.state.access_controller = access_controller
        application.state.auth = auth
        application.state.scanner_supervisor = scanner_supervisor
        application.state.reporter = reporter
        # Backwards-compatible diagnostics attributes from Phase 1.
        application.state.scanner_thread = None
        application.state.scanner_lock = None
        try:
            if reporter is not None:
                reporter.start()
            if isinstance(publisher, MqttPublisher):
                publisher.start()
            if current_settings.scanner_enabled and application.state.storage_initialised:
                scanner_supervisor.enable()
            yield
        finally:
            if reporter is not None:
                reporter.stop()
            scanner_supervisor.shutdown()
            publisher.close()
            auth.close()

    app.router.lifespan_context = lifespan
    app.include_router(router)
    app.mount("/static", static_files, name="static")
    install_error_handlers(app)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        """Liveness probe. Must never expose sensitive information."""
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz(request: Request) -> JSONResponse:
        """Report storage readiness without exposing configuration or errors."""
        if getattr(request.app.state, "storage_initialised", False):
            engine: CredentialEngine = request.app.state.credential_engine
            try:
                engine.database.check_writable()
            except DatabaseError:
                pass
            else:
                return JSONResponse({"status": "ready"})
        return JSONResponse({"status": "unavailable"}, status_code=503)

    return app


app = create_app()
