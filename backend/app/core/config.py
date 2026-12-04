import os
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    PROJECT_NAME: str = "Explainable AI Vulnerability Detection API"
    API_V1_STR: str = "/api"
    MONGODB_URL: str = "mongodb://localhost:27017"
    DATABASE_NAME: str = "explainable_ai_vulnerability_db"
    SECRET_KEY: str = "supersecretkeyforjwttokengeneration12345"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440
    STORAGE_UPLOAD_DIR: str = "./storage/uploads"
    STORAGE_REPORT_DIR: str = "./storage/reports"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    ENABLE_REAL_SCANNERS: bool = False
    ENABLE_AI_ENGINE: bool = True

settings = Settings()

os.makedirs(settings.STORAGE_UPLOAD_DIR, exist_ok=True)
os.makedirs(settings.STORAGE_REPORT_DIR, exist_ok=True)
