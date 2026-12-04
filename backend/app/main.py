from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.database.mongodb import db_instance, get_database, close_mongo_connection
from app.database.indexes import create_mongodb_indexes
from app.api.routes import auth, scans, findings, reports, dashboard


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


@app.get("/")
def read_root():
    return {
        "status": "online",
        "project": "Explainable AI-Based Framework for Early Detection of Vulnerabilities in Source Code",
        "version": "1.0.0",
        "docs_url": "/docs"
    }


@app.get("/health")
def health_check():
    get_database()
    return {
        "status": "healthy",
        "database": db_instance.backend,
        "ai_engine": "enabled" if settings.ENABLE_AI_ENGINE else "disabled"
    }


app.include_router(auth.router, prefix=settings.API_V1_STR)
app.include_router(scans.router, prefix=settings.API_V1_STR)
app.include_router(findings.router, prefix=settings.API_V1_STR)
app.include_router(reports.router, prefix=settings.API_V1_STR)
app.include_router(dashboard.router, prefix=settings.API_V1_STR)
