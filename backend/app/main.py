import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import RequestResponseEndpoint
from starlette.middleware.gzip import GZipMiddleware

from app.api.dependencies import get_local_store
from app.api.ecr_routes import ecr_router
from app.api.monitoring_routes import monitoring_router
from app.api.report_routes import report_router
from app.api.routes import router
from app.api.scan_routes import scan_router
from app.core.config import get_settings
from app.services.scan_manager import ScanManager
from app.services.trivy_scanner import TrivyScanner


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    logging.basicConfig(
        level=settings.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    store_provider = application.dependency_overrides.get(
        get_local_store, get_local_store
    )
    local_store = store_provider()
    local_store.initialize()
    local_store.recover_incomplete_scans()
    scan_manager = ScanManager(
        local_store,
        TrivyScanner(settings),
        max_workers=settings.scan_workers,
    )
    application.state.scan_manager = scan_manager
    try:
        yield
    finally:
        scan_manager.shutdown()


app = FastAPI(
    title="DockBastion API",
    version="0.1.0",
    description="Local Docker and Amazon ECR image inventory and scan API.",
    lifespan=lifespan,
)
app.add_middleware(GZipMiddleware, minimum_size=1024)
app.include_router(router)
app.include_router(scan_router)
app.include_router(monitoring_router)
app.include_router(report_router)
app.include_router(ecr_router)


@app.get("/health/live", include_in_schema=False)
def liveness() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/healthz", include_in_schema=False)
def frontend_liveness() -> PlainTextResponse:
    return PlainTextResponse("ok\n")


@app.middleware("http")
async def add_security_headers(
    request: Request,
    call_next: RequestResponseEndpoint,
) -> Response:
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'self'; connect-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; "
        "object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'",
    )
    if request.url.path.startswith("/assets/"):
        response.headers.setdefault(
            "Cache-Control",
            "public, max-age=31536000, immutable",
        )
    elif request.url.path in {"/", "/index.html"}:
        response.headers.setdefault("Cache-Control", "no-cache")
    return response


_static_dir = Path(__file__).parent / "static"
if _static_dir.is_dir():
    app.mount("/", StaticFiles(directory=_static_dir, html=True), name="frontend")
