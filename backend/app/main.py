import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI

from app.api.dependencies import get_local_store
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
    scan_manager = ScanManager(local_store, TrivyScanner(settings))
    application.state.scan_manager = scan_manager
    try:
        yield
    finally:
        scan_manager.shutdown()


app = FastAPI(
    title="DockBastion API",
    version="0.1.0",
    description="Local Docker image inventory API.",
    lifespan=lifespan,
)
app.include_router(router)
app.include_router(scan_router)
app.include_router(monitoring_router)
app.include_router(report_router)


@app.get("/health/live", include_in_schema=False)
def liveness() -> dict[str, str]:
    return {"status": "alive"}
