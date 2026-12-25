import logging
import re
import uuid
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import HTTPException, RequestValidationError
from sqlalchemy import select
from app.core.config import settings
from app.core.deps import get_db, get_session
from app.core.network_security import authenticate_operator_request, token_matches
from app.core.database import get_pool_status
from app.core import runtime_mode
from app.services.core import presence
from app.api.healthz import router as healthz_router
from app.models.soc_auth import SocUser
from app.services.auth.jwt_service import uses_ephemeral_key
from app.initializers.init_db import ensure_activity_schema, ensure_ai_run_schema, ensure_asset_criticality_columns, ensure_cve_agent_job_schema, ensure_network_evidence_columns, ensure_presence_path_column, ensure_process_instance_column, ensure_vuln_intel_schema, init_db
from app.routers.v1 import api_router
from app.websocket.agent_ws import agent_websocket_endpoint
from app.websocket.dashboard_ws import router as dashboard_ws_router
from app.services.core.scheduler import start_background_tasks
from app.core.exceptions import AppException
from app.core.response_outcome import AUTHORIZATION_FAILED, VALIDATION_ERROR, error_body

# ⚠️ QUAN TRỌNG: Import Base từ nơi models THỰC SỰ kế thừa
# Nếu project dùng app/core/database.py:
from app.core.database import async_engine as engine
from app.models.base import Base

# Nếu project dùng app/database.py (như file hiện tại):
# from app.database import engine, Base

# Import tất cả models để Base.metadata biết hết các bảng
import app.models  # noqa: F401 — quan trọng!


# ===== Logging =====
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("larp_manager")


async def create_schema() -> None:
    """Tạo tất cả bảng (idempotent — không xóa dữ liệu cũ). Dùng lúc khởi động và trong service ``migrate``."""
    logger.info("[STARTUP] Creating database tables (if not exist)...")
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(ensure_process_instance_column)
            await conn.run_sync(ensure_network_evidence_columns)
            await conn.run_sync(ensure_activity_schema)
            await conn.run_sync(ensure_ai_run_schema)
            await conn.run_sync(ensure_vuln_intel_schema)
            await conn.run_sync(ensure_asset_criticality_columns)
            await conn.run_sync(ensure_cve_agent_job_schema)
            await conn.run_sync(ensure_presence_path_column)
        logger.info(f"[STARTUP] ✓ Tables ready: {len(Base.metadata.tables)} tables")
    except Exception as e:
        logger.error(f"[STARTUP] ✗ Failed to create tables: {e}")
        raise  # Không start app nếu không tạo được bảng


async def seed_data() -> None:
    logger.info("[STARTUP] Seeding initial data (rules, policies, groups)...")
    try:
        await init_db()
        logger.info("[STARTUP] ✓ Seed data ready")
    except Exception as e:
        # Seed fail không nên block app (có thể rules đã tồn tại)
        logger.warning(f"[STARTUP] Seed warning: {e}")


async def start_jobs():
    """Việc nền định kỳ + lịch CVE + bot Telegram. Trả về Scheduler để dừng lúc tắt."""
    logger.info("[STARTUP] Starting background tasks...")
    scheduler = await start_background_tasks()
    # CVE lookup agent: periodic public CVE/KEV load (no-op unless AI_CVE_AGENT_ENABLED).
    try:
        from app.core.database import AsyncSessionLocal as _CveSessions
        from app.services.cve_agent.scheduler import register as register_cve_agent
        register_cve_agent(scheduler, _CveSessions)
    except Exception as e:  # noqa: BLE001 - a dormant feature must never block startup
        logger.warning(f"[STARTUP] CVE agent scheduler not started: {e}")
    # Telegram incident-alert bot: new-incident alerts + inline buttons (no-op unless TELEGRAM_ALERT_ENABLED).
    try:
        from app.core.database import AsyncSessionLocal as _TgSessions
        from app.services.telegram.scheduler import register as register_telegram
        register_telegram(scheduler, _TgSessions)
    except Exception as e:  # noqa: BLE001 - a dormant feature must never block startup
        logger.warning(f"[STARTUP] Telegram alert bot not started: {e}")
    return scheduler


# ===== Lifespan DUY NHẤT =====
@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Startup order:
      1. Tạo tất cả bảng (idempotent — không xóa dữ liệu cũ)
      2. Seed data (rules, policies, groups — idempotent)
      3. Khởi động background tasks
    """
    # Nhiều Manager (chia tải): LARP_BACKGROUND / LARP_SCHEMA_INIT / LARP_SHARED_PRESENCE. Không đặt biến nào thì
    # mode == "on", tự tạo bảng, không dùng chung danh sách Agent — đúng thứ tự khởi động như trước nay.
    mode = runtime_mode.background_mode()
    runtime_mode.require_shared_keys(settings)
    from app.core.database import AsyncSessionLocal

    # ── STEP 1: Tạo bảng ─────────────────────────────────────
    if runtime_mode.schema_init():
        await create_schema()
    else:
        logger.info("[STARTUP] LARP_SCHEMA_INIT=off — bảng do service 'migrate' tạo, tiến trình này không tự tạo.")

    # Work that was RUNNING when the previous Manager process stopped can never finish: close it durably.
    if mode == "on":
        try:
            from app.services.vuln_intel.assessment import recover_interrupted
            await recover_interrupted(AsyncSessionLocal)
        except Exception as e:
            logger.error(f"[STARTUP] vulnerability work recovery failed: {e}")

    # ── STEP 2: Seed data ────────────────────────────────────
    if runtime_mode.schema_init():
        await seed_data()

    # ── STEP 3: Background tasks ─────────────────────────────
    scheduler, background_owner = None, None
    if mode == "on":
        scheduler = await start_jobs()
    elif mode == "only":
        # Worker: chỉ MỘT tiến trình được chạy việc nền (advisory lock). Việc RUNNING của tiến trình đã chết được
        # đóng theo heartbeat cũ (only_stale): các Manager web vẫn đang sống và có thể đang chạy việc của chúng.
        from app.services.core import background_lock

        async def start_worker_jobs():
            try:
                from app.services.vuln_intel.assessment import recover_interrupted
                await recover_interrupted(AsyncSessionLocal, only_stale=True)
            except Exception as e:
                logger.error(f"[STARTUP] vulnerability work recovery failed: {e}")
            return await start_jobs()

        background_owner = background_lock.start(engine, start_worker_jobs, lambda running: running.stop_all())
    else:
        logger.info("[STARTUP] LARP_BACKGROUND=off — tiến trình này chỉ nhận Agent và web; việc nền do worker chạy.")
    presence.start(AsyncSessionLocal)      # không làm gì khi LARP_SHARED_PRESENCE tắt
    from app.services.core import cluster_events
    cluster_events.start()                 # không làm gì khi LARP_CLUSTER_EVENTS tắt
    # Load the AI model into RAM now (one-token request, background, failures only logged).
    from app.services.ai.ollama_json import start_warmup
    app.state.ai_warmup = start_warmup()
    if uses_ephemeral_key():
        logger.warning(
            "[STARTUP] JWT_SECRET_KEY is not configured; using an ephemeral per-process signing key. "
            "Set JWT_SECRET_KEY (>=32 chars) in .env so user sessions survive Manager restarts."
        )

    logger.info("🚀 LAN Active Response Manager startup complete.")
    yield

    # ── SHUTDOWN ─────────────────────────────────────────────
    logger.info("🛑 Shutting down LAN Active Response Manager...")
    try:
        if background_owner is not None:
            background_owner.cancel()
        await presence.stop()
        cluster_events.stop()
        if scheduler is not None:
            scheduler.stop_all()
    except Exception as e:
        logger.warning(f"[SHUTDOWN] {e}")


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    lifespan=lifespan,
    redirect_slashes=False
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    """Attach unique request ID for distributed tracing and structured logs."""
    request_id = request.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:12]}"
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    if presence.shared():   # nhiều Manager: cho biết Manager nào trả lời (không có khi chạy một Manager)
        response.headers["X-Manager"] = presence.manager_id()
    return response


_V1 = re.escape(settings.API_V1_STR)
_ID = r"[^/]+"
# Routes that authenticate and scope the operator themselves (Agent scope, read/write role).
OWN_AUTHORIZATION = [re.compile(p) for p in (
    rf"{_V1}/auth/(login|refresh|logout|logout-all|me|session)/?",
    rf"{_V1}/network/agents/.*",
    rf"{_V1}/incidents/{_ID}/response-proposals(/batch)?/?",
    rf"{_V1}/response-actions/{_ID}/(approve|reject|execute|rollback)/?",
    rf"{_V1}/response-actions/batch/(approve|reject)/?",
    rf"{_V1}/access-control/.*",
    rf"{_V1}/ai/.*",
    rf"{_V1}/containment/.*",
    rf"{_V1}/cve-agent/.*",   # each CVE-agent route self-authorizes (read for chat/draft/validate; admin for sync)
)]
# Only these candidate mutations grant write access to scoped SOC operators.
_AI_RULES = r"/api/(?:v1/)?rules"
RULE_WRITES = {
    "POST": re.compile(rf"{_AI_RULES}/(?:harvest|assistant(?:/create|/runs)?|{_ID}/(?:validate|activate|reject|disable))/?"),
    "PUT": re.compile(rf"{_AI_RULES}/{_ID}/?"),
}
# Incident workflow calls any configured operator (analyst or admin) may make. They change incident
# bookkeeping or request read-only analysis; none dispatches a command to an endpoint.
ANALYST_WRITE = [(frozenset(methods), re.compile(p)) for methods, p in (
    ({"POST"}, rf"{_V1}/incidents/{_ID}/(assign|close|contain|false-positive|resolve|notes)/?"),
    ({"POST"}, rf"{_V1}/incidents/{_ID}/ai-analysis/(rate|regenerate|suggest-response|dismiss-suggestion)/?"),
    ({"POST"}, rf"{_V1}/incidents/bulk-resolve/?"),
    ({"PUT", "PATCH"}, rf"{_V1}/incidents/{_ID}/?"),
    ({"POST"}, rf"{_V1}/threat-intel/check/?"),
    ({"POST"}, rf"{_V1}/reports/generate/?"),
    # Read-only AI explanation of an Agent's CVE findings (Agent scope is checked by the route).
    ({"POST"}, rf"{_V1}/vuln-intel/agents/[A-Za-z0-9_.:-]{{1,64}}/analyses/?"),
    # Dry-run allowlist match check: does not create/modify any allowlist entry.
    ({"POST"}, rf"{_V1}/allowlist/network/test/?"),
)]


def analyst_write(method, path):
    return any(method in methods and rule.fullmatch(path) for methods, rule in ANALYST_WRITE)


async def _open_middleware_db():
    provider = (
        app.dependency_overrides.get(get_db)
        or app.dependency_overrides.get(get_session)
        or get_db
    )
    gen = provider()
    db = await anext(gen)
    return db, gen


@app.middleware("http")
async def protect_sensitive_legacy_apis(request: Request, call_next):
    """Authorize every state-changing API call once credentials are configured.

    Default deny: a mutating request needs an admin operator (or the legacy admin token) unless it is
    an AI rule candidate write (RULE_WRITES), an analyst workflow (ANALYST_WRITE), or a route with its own checks
    (OWN_AUTHORIZATION). The authenticated identity is exposed as ``request.state.operator`` so
    routes record it as the actor instead of trusting a client-supplied name.
    """
    path = request.url.path
    network = path.startswith(f"{settings.API_V1_STR}/network/agents/")
    request.state.operator = None
    if path.startswith("/api/") and request.method not in {"GET", "HEAD", "OPTIONS"}:
        auth_header = request.headers.get("authorization", "")
        if path.startswith(f"{settings.API_V1_STR}/commands"):
            has_legacy_or_prod = bool(
                not settings.DEBUG
                or settings.NETWORK_LEGACY_ADMIN_TOKEN
                or settings.NETWORK_OPERATORS
            )
            if has_legacy_or_prod:
                # Legacy raw command endpoints stay restricted to the legacy administrator token.
                kind, _, token = auth_header.partition(" ")
                if kind.lower() != "bearer" or not token_matches(
                    token.strip(), settings.NETWORK_LEGACY_ADMIN_TOKEN
                ):
                    return JSONResponse(
                        {
                            "detail": "Legacy administration requires its administrator token",
                            "outcome_code": AUTHORIZATION_FAILED,
                        },
                        status_code=401,
                    )
                request.state.operator = "legacy_admin"
        elif not any(rule.fullmatch(path) for rule in OWN_AUTHORIZATION):
            db, gen = await _open_middleware_db()
            try:
                has_soc_users = (await db.scalar(select(SocUser.id).limit(1))) is not None
                rule_write = RULE_WRITES.get(request.method)
                is_rule_write = bool(rule_write and rule_write.fullmatch(path))
                has_auth_configured = bool(
                    is_rule_write
                    or not settings.DEBUG
                    or has_soc_users
                    or (settings.ALLOW_LEGACY_OPERATOR_TOKENS and (settings.NETWORK_LEGACY_ADMIN_TOKEN or settings.NETWORK_OPERATORS))
                    or auth_header.strip()
                )
                if has_auth_configured:
                    try:
                        identity, _ = await authenticate_operator_request(
                            auth_header,
                            db,
                            write=not analyst_write(request.method, path),
                            allowed_write_roles={"admin", "operator"} if is_rule_write else None,
                        )
                    except HTTPException as exc:
                        return JSONResponse(
                            {
                                "detail": exc.detail,
                                "outcome_code": getattr(exc, "outcome", AUTHORIZATION_FAILED),
                            },
                            status_code=exc.status_code,
                            headers=exc.headers or {},
                        )
                    request.state.operator = identity
            finally:
                await gen.aclose()

    response = await call_next(request)
    if network:
        response.headers["Cache-Control"] = "private, no-store"
    return response


@app.exception_handler(AppException)
async def app_exception_handler(request: Request, exc: AppException):
    req_id = getattr(request.state, "request_id", None)
    return JSONResponse(
        status_code=exc.status_code,
        content=error_body(exc.status_code, exc.message, req_id, exc.outcome, exc.extra),
    )


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    req_id = getattr(request.state, "request_id", None)
    return JSONResponse(
        status_code=exc.status_code,
        content=error_body(exc.status_code, exc.detail, req_id, getattr(exc, "outcome", None), getattr(exc, "extra", None)),
        headers=exc.headers or {}
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    req_id = getattr(request.state, "request_id", None)
    return JSONResponse(status_code=422, content={
        "detail": jsonable_encoder(exc.errors()), "status_code": 422, "request_id": req_id,
        "outcome_code": VALIDATION_ERROR})

# Routers
from app.api.routes.rules import router as ai_rules_router
from app.api.routes.dashboard import router as ai_dashboard_router
from app.routers.v1.detection_rule_router import router as detection_rule_router

# LARP_BACKGROUND=only (worker chạy việc nền): không có API, không nhận Agent, không có /ws — chỉ /health, /healthz.
if runtime_mode.background_mode() != "only":
    # Core Risk Rules (bảng detection_rules) PHẢI đăng ký TRƯỚC ai_rules_router: literal
    # /rules/detection khớp router này trước khi rơi vào /rules/{rule_id} (UUID) của AI rules.
    app.include_router(detection_rule_router, prefix="/api/rules/detection", tags=["Detection Rules"])
    app.include_router(detection_rule_router, prefix="/api/v1/rules/detection", tags=["Detection Rules"])

    app.include_router(ai_rules_router, prefix="/api/rules", tags=["AI Rules"])
    app.include_router(ai_rules_router, prefix="/api/v1/rules", tags=["AI Rules"])
    app.include_router(ai_dashboard_router, prefix="/api/dashboard", tags=["AI Dashboard"])
    app.include_router(ai_dashboard_router, prefix="/api/v1/dashboard", tags=["AI Dashboard"])
    app.include_router(api_router, prefix=settings.API_V1_STR)

    app.add_api_websocket_route("/ws/agent", agent_websocket_endpoint)
    app.include_router(dashboard_ws_router)

app.include_router(healthz_router)   # /healthz: chỉ trả trạng thái, dùng cho Nginx /health và script chuyển máy


@app.get("/health", tags=["System"])
async def health():
    return {
        "status": "ok",
        "project": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "database_pool": get_pool_status(),
    }


@app.get(f"{settings.API_V1_STR}/system/db-pool", tags=["System"])
async def system_db_pool_status():
    return get_pool_status()