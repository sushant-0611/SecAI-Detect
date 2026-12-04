from pydantic import BaseModel
from typing import Optional, List, Dict
from datetime import datetime
from app.schemas.findings import FindingResponse

class ScanSeveritySummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0

class ScanResponse(BaseModel):
    id: str
    user_id: str
    filename: str
    programming_language: str
    file_size: int
    status: str
    total_findings: int
    severity_summary: ScanSeveritySummary
    scan_duration: float
    created_at: datetime
    completed_at: Optional[datetime] = None
    security_score: float = 100.0

class ScanDetailResponse(ScanResponse):
    findings: List[FindingResponse] = []
    source_code: Optional[str] = None
