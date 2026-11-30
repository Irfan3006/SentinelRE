from __future__ import annotations

from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import ensure_runtime_directories, settings
from app.database import init_db
from app.routers import (
    dashboard,
    dataset,
    graph,
    hyperv,
    investigations,
    osint,
    reports,
    settings as settings_router,
    static_scanner,
    url_infra,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_runtime_directories()
    init_db()
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Locally hosted Malware Audit, Infrastructure Intelligence, VTGraph, Dataset Labeling, Hyper-V Lab & PDF Reporting API.",
    lifespan=lifespan,
)

# Restrict CORS strictly to localhost web UI origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(settings_router.router)
app.include_router(dashboard.router)
app.include_router(investigations.router)
app.include_router(url_infra.router)
app.include_router(graph.router)
app.include_router(static_scanner.router)
app.include_router(osint.router)
app.include_router(dataset.router)
app.include_router(hyperv.router)
app.include_router(reports.router)

_FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if _FRONTEND_DIST.exists():
    _ASSETS_DIR = _FRONTEND_DIST / "assets"
    if _ASSETS_DIR.exists():
        app.mount("/assets", StaticFiles(directory=str(_ASSETS_DIR)), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API route not found")
        index_file = _FRONTEND_DIST / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file))
        raise HTTPException(status_code=404, detail="Frontend bundle not found")
