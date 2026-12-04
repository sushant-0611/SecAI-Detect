import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from app.core.config import settings
from app.database.mongodb import db_instance, get_database, close_mongo_connection
from app.database.indexes import create_mongodb_indexes
from app.api.routes import auth, scans, findings, reports, dashboard
from app.services.ml_service import ml_service

FRONTEND_DIST = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "frontend", "dist")
)
INDEX_FILE = os.path.join(FRONTEND_DIST, "index.html")
FRONTEND_AVAILABLE = os.path.isfile(INDEX_FILE)


def _status_payload():
    return {
        "status": "online",
        "project": "Explainable AI-Based Framework for Early Detection of Vulnerabilities in Source Code",
        "version": "1.0.0",
        "docs_url": "/docs",
    }


@asynccontextmanager
async def lifespan(app: FastAPI):
    get_database()
    create_mongodb_indexes()
    yield
    close_mongo_connection()


app = FastAPI(
    title=settings.PROJECT_NAME,
    version="1.0.0",
    description="Explainable AI-Based Framework for Early Detection of Vulnerabilities in Source Code API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.CORS_ORIGINS.split(",") if origin.strip()],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/status")
def read_status():
    return _status_payload()


@app.get("/health")
def health_check():
    get_database()
    model = ml_service.info()
    return {
        "status": "healthy",
        "database": db_instance.backend,
        "database_target": db_instance.target,
        "ai_engine": "enabled" if settings.ENABLE_AI_ENGINE else "disabled",
        "ml_model": model["model_name"] if model["available"] else "unavailable",
        "ml_available": model["available"],
    }


app.include_router(auth.router, prefix=settings.API_V1_STR)
app.include_router(scans.router, prefix=settings.API_V1_STR)
app.include_router(findings.router, prefix=settings.API_V1_STR)
app.include_router(reports.router, prefix=settings.API_V1_STR)
app.include_router(dashboard.router, prefix=settings.API_V1_STR)


if FRONTEND_AVAILABLE:
    @app.get("/", include_in_schema=False)
    def serve_frontend():
        return FileResponse(INDEX_FILE)

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_static_or_spa(full_path: str):
        if full_path.startswith("api/") or full_path in {"health", "status"}:
            raise HTTPException(status_code=404, detail="Not Found")
        candidate = os.path.abspath(os.path.join(FRONTEND_DIST, full_path))
        if full_path and candidate.startswith(FRONTEND_DIST + os.sep) and os.path.isfile(candidate):
            return FileResponse(candidate)
        return FileResponse(INDEX_FILE)
else:
    @app.get("/", include_in_schema=False)
    def serve_api_info():
        return _status_payload()
