from pydantic import BaseModel
from typing import Optional, List, Dict, Any
from datetime import datetime

class AIExplanationResponse(BaseModel):
    id: str
    finding_id: str
    scan_id: str
    model_name: str
    model_version: str
    explanation_type: str
    important_tokens: List[str]
    token_importance: Dict[str, float]
    shap_values: Optional[List[float]] = None
    lime_explanation: Optional[Dict[str, float]] = None
    explanation_summary: str
    model_confidence: Optional[float] = None
    created_at: datetime

class FindingResponse(BaseModel):
    id: str
    scan_id: str
    user_id: str
    vulnerability_name: str
    cwe_id: str
    severity: str
    file_path: str
    start_line: int
    end_line: int
    vulnerable_code: str
    technical_explanation: str
    security_impact: str
    detection_method: str
    ai_confidence: Optional[float] = None
    ml_probability: Optional[float] = None
    ml_label: Optional[str] = None
    suggested_fix: str
    references: List[str]
    created_at: datetime
    explanation: Optional[AIExplanationResponse] = None
