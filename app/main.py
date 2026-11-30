"""FastAPI application factory for TrailOps."""

from __future__ import annotations

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import audit, auth, changes, incidents, problems, rules
from app.api.errors import install_error_handlers
from app.api.security import LoginRateLimiter, SecurityHeadersMiddleware
from app.audit_anchors import AnchorStore
from app.audit_integrity import default_anchor_store
from app.config import Settings, get_settings, load_yaml_config
from app.logging_utils import configure_logging
from app.remediation import FakeRemediator
from app.rules_service import RuleServices, default_rule_services
from app.sla import SlaTargets, load_targets

MIN_SECRET_LENGTH = 32


def create_app(
    settings: Settings | None = None,
    remediator: object | None = None,
    dsn: str | None = None,
    limiter: LoginRateLimiter | None = None,
    sla_targets: SlaTargets | None = None,
    rule_services: RuleServices | None = None,
    anchor_store: AnchorStore | None = None,
) -> FastAPI:
    """Build the app. ``dsn``/``remediator``/``limiter`` can be injected (tests, aws mode)."""
    settings = settings or get_settings()
    if len(settings.jwt_secret) < MIN_SECRET_LENGTH:
        raise RuntimeError(f"JWT_SECRET must be at least {MIN_SECRET_LENGTH} characters")
    local = settings.trailops_mode == "local"
    app = FastAPI(
        title="TrailOps",
        docs_url="/api/docs" if local else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if local else None,
    )
    app.state.settings = settings
    app.state.dsn = dsn or settings.app_dsn
    app.state.remediator = remediator if remediator is not None else _default_remediator(settings)
    app.state.limiter = limiter or LoginRateLimiter()
    app.state.sla_targets = sla_targets or load_targets(load_yaml_config().get("sla"))
    app.state.rule_services = rule_services or default_rule_services(settings)
    app.state.anchor_store = anchor_store or default_anchor_store(settings)

    app.add_middleware(SecurityHeadersMiddleware, docs_enabled=local)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.web_origin],
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    install_error_handlers(app)

    api = APIRouter(prefix="/api")

    @api.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    for module in (auth, incidents, problems, changes, audit, rules):
        api.include_router(module.router)
    app.include_router(api)
    return app


def _default_remediator(settings: Settings) -> object:
    if settings.trailops_mode == "local":
        return FakeRemediator()
    from app.remediation import IamRemediator

    allowed = load_yaml_config().get("remediation", {}).get("allowed_users", [])
    return IamRemediator(allowed)


def build_default_app() -> FastAPI:
    """Entry point for uvicorn (``app.main:app``)."""
    configure_logging()
    return create_app()


def __getattr__(name: str) -> FastAPI:  # lazy module attribute so importing app.main needs no env
    if name == "app":
        instance = build_default_app()
        globals()["app"] = instance
        return instance
    raise AttributeError(name)
