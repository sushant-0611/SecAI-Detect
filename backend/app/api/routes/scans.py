import os
import time
import uuid
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, status
from typing import List, Optional
from app.database.mongodb import get_database, to_object_id
from app.dependencies.auth import get_current_user
from app.schemas.scans import ScanResponse, ScanDetailResponse, ScanSeveritySummary
from app.schemas.findings import FindingResponse, AIExplanationResponse
from app.services.scanner_service import HybridScannerService
from app.services.ai_engine import AIEngineService
from app.core.config import settings

router = APIRouter(prefix="/scans", tags=["Scans"])

ALLOWED_EXTENSIONS = {"py", "java", "php"}
SUPPORTED_LANGUAGES = {"python", "java", "php"}
MAX_UPLOAD_BYTES = 2 * 1024 * 1024

@router.post("/upload", response_model=ScanDetailResponse)
async def upload_and_scan(
    file: UploadFile = File(...),
    programming_language: Optional[str] = Form(None),
    current_user: dict = Depends(get_current_user)
):
    start_time = time.time()
    user_id = str(current_user.get("_id"))

    filename = file.filename or "uploaded_code.py"
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file type '.{extension}'. Allowed: .py, .java, .php"
        )

    if programming_language and programming_language.lower() not in SUPPORTED_LANGUAGES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported language '{programming_language}'. Allowed: python, java, php"
        )

    # Read file content
    try:
        content_bytes = await file.read()
        content = content_bytes.decode('utf-8', errors='ignore')
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to read uploaded file: {e}")

    if len(content_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File exceeds the 2 MB upload limit."
        )

    if not content.strip():
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    file_size = len(content_bytes)

    # Identify language if not provided
    lang = (programming_language or HybridScannerService.identify_language(filename, content)).lower()

    # Save file to storage
    os.makedirs(settings.STORAGE_UPLOAD_DIR, exist_ok=True)
    stored_filename = f"{int(time.time())}_{uuid.uuid4().hex[:8]}_{filename}"
    file_path = os.path.join(settings.STORAGE_UPLOAD_DIR, stored_filename)
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(content)

    # Run Hybrid Scanner
    raw_findings = HybridScannerService.scan_code(filename, content, lang)

    # Summary counts
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in raw_findings:
        sev = f.get("severity", "Medium").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1

    total_findings = len(raw_findings)
    # Calculate security score (0-100)
    penalty = (severity_counts["critical"] * 25) + (severity_counts["high"] * 15) + (severity_counts["medium"] * 8) + (severity_counts["low"] * 3)
    security_score = max(0.0, float(100.0 - penalty))

    scan_duration = round(time.time() - start_time, 2)
    now = datetime.utcnow()

    db = get_database()
    scan_doc = {
        "user_id": user_id,
        "filename": filename,
        "programming_language": lang,
        "file_size": file_size,
        "status": "completed",
        "total_findings": total_findings,
        "severity_summary": severity_counts,
        "scan_duration": scan_duration,
        "security_score": security_score,
        "source_code": content,
        "created_at": now,
        "completed_at": now
    }
    scan_result = db.scans.insert_one(scan_doc)
    scan_id = str(scan_result.inserted_id)

    saved_findings = []
    for f in raw_findings:
        finding_doc = {
            "scan_id": scan_id,
            "user_id": user_id,
            "vulnerability_name": f["vulnerability_name"],
            "cwe_id": f["cwe_id"],
            "severity": f["severity"],
            "file_path": f["file_path"],
            "start_line": f["start_line"],
            "end_line": f["end_line"],
            "vulnerable_code": f["vulnerable_code"],
            "technical_explanation": f["technical_explanation"],
            "security_impact": f["security_impact"],
            "detection_method": f["detection_method"],
            "ai_confidence": f.get("ai_confidence", 0.92),
            "ml_probability": f.get("ml_probability"),
            "ml_label": f.get("ml_label"),
            "suggested_fix": f["suggested_fix"],
            "references": f["references"],
            "created_at": now
        }
        f_res = db.findings.insert_one(finding_doc)
        finding_id = str(f_res.inserted_id)

        # Generate AI explanation (trained detector attribution)
        ai_exp = AIEngineService.predict_vulnerability(
            f["vulnerable_code"], f["vulnerability_name"], language=lang, cwe_id=f["cwe_id"]
        )
        exp_doc = {
            "finding_id": finding_id,
            "scan_id": scan_id,
            "model_name": ai_exp["model_name"],
            "model_version": ai_exp["model_version"],
            "explanation_type": ai_exp["explanation_type"],
            "important_tokens": ai_exp["important_tokens"],
            "token_importance": ai_exp["token_importance"],
            "shap_values": ai_exp["shap_values"],
            "lime_explanation": ai_exp["lime_explanation"],
            "explanation_summary": ai_exp["explanation_summary"],
            "model_confidence": ai_exp.get("model_confidence"),
            "created_at": now
        }
        exp_res = db.ai_explanations.insert_one(exp_doc)
        exp_id = str(exp_res.inserted_id)

        explanation_response = AIExplanationResponse(
            id=exp_id,
            finding_id=finding_id,
            scan_id=scan_id,
            model_name=ai_exp["model_name"],
            model_version=ai_exp["model_version"],
            explanation_type=ai_exp["explanation_type"],
            important_tokens=ai_exp["important_tokens"],
            token_importance=ai_exp["token_importance"],
            shap_values=ai_exp["shap_values"],
            lime_explanation=ai_exp["lime_explanation"],
            explanation_summary=ai_exp["explanation_summary"],
            model_confidence=ai_exp.get("model_confidence"),
            created_at=now
        )

        saved_findings.append(FindingResponse(
            id=finding_id,
            scan_id=scan_id,
            user_id=user_id,
            vulnerability_name=f["vulnerability_name"],
            cwe_id=f["cwe_id"],
            severity=f["severity"],
            file_path=f["file_path"],
            start_line=f["start_line"],
            end_line=f["end_line"],
            vulnerable_code=f["vulnerable_code"],
            technical_explanation=f["technical_explanation"],
            security_impact=f["security_impact"],
            detection_method=f["detection_method"],
            ai_confidence=f.get("ai_confidence", 0.92),
            ml_probability=f.get("ml_probability"),
            ml_label=f.get("ml_label"),
            suggested_fix=f["suggested_fix"],
            references=f["references"],
            created_at=now,
            explanation=explanation_response
        ))

    return ScanDetailResponse(
        id=scan_id,
        user_id=user_id,
        filename=filename,
        programming_language=lang,
        file_size=file_size,
        status="completed",
        total_findings=total_findings,
        severity_summary=ScanSeveritySummary(**severity_counts),
        scan_duration=scan_duration,
        created_at=now,
        completed_at=now,
        security_score=security_score,
        findings=saved_findings,
        source_code=content
    )

@router.get("", response_model=List[ScanResponse])
def get_user_scans(current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user.get("_id"))
    scans_cursor = db.scans.find({"user_id": user_id}).sort("created_at", -1)

    results = []
    for s in scans_cursor:
        results.append(ScanResponse(
            id=str(s.get("_id")),
            user_id=s.get("user_id"),
            filename=s.get("filename"),
            programming_language=s.get("programming_language"),
            file_size=s.get("file_size", 0),
            status=s.get("status", "completed"),
            total_findings=s.get("total_findings", 0),
            severity_summary=ScanSeveritySummary(**s.get("severity_summary", {})),
            scan_duration=s.get("scan_duration", 0.0),
            created_at=s.get("created_at", datetime.utcnow()),
            completed_at=s.get("completed_at"),
            security_score=s.get("security_score", 100.0)
        ))
    return results

@router.get("/{scan_id}", response_model=ScanDetailResponse)
def get_scan_detail(scan_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user.get("_id"))
    scan = db.scans.find_one({"_id": to_object_id(scan_id), "user_id": user_id})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings_cursor = db.findings.find({"scan_id": scan_id})
    findings = []
    for f in findings_cursor:
        f_id = str(f.get("_id"))
        exp = db.ai_explanations.find_one({"finding_id": f_id})
        exp_res = None
        if exp:
            exp_res = AIExplanationResponse(
                id=str(exp.get("_id")),
                finding_id=f_id,
                scan_id=scan_id,
                model_name=exp.get("model_name", "Heuristic-Token-Attribution-Engine"),
                model_version=exp.get("model_version", "v1.0"),
                explanation_type=exp.get("explanation_type", "SHAP"),
                important_tokens=exp.get("important_tokens", []),
                token_importance=exp.get("token_importance", {}),
                shap_values=exp.get("shap_values"),
                lime_explanation=exp.get("lime_explanation"),
                explanation_summary=exp.get("explanation_summary", ""),
                model_confidence=exp.get("model_confidence"),
                created_at=exp.get("created_at", datetime.utcnow())
            )

        findings.append(FindingResponse(
            id=f_id,
            scan_id=scan_id,
            user_id=user_id,
            vulnerability_name=f.get("vulnerability_name"),
            cwe_id=f.get("cwe_id"),
            severity=f.get("severity"),
            file_path=f.get("file_path"),
            start_line=f.get("start_line"),
            end_line=f.get("end_line"),
            vulnerable_code=f.get("vulnerable_code"),
            technical_explanation=f.get("technical_explanation"),
            security_impact=f.get("security_impact"),
            detection_method=f.get("detection_method"),
            ai_confidence=f.get("ai_confidence"),
            ml_probability=f.get("ml_probability"),
            ml_label=f.get("ml_label"),
            suggested_fix=f.get("suggested_fix"),
            references=f.get("references", []),
            created_at=f.get("created_at", datetime.utcnow()),
            explanation=exp_res
        ))

    return ScanDetailResponse(
        id=str(scan.get("_id")),
        user_id=scan.get("user_id"),
        filename=scan.get("filename"),
        programming_language=scan.get("programming_language"),
        file_size=scan.get("file_size", 0),
        status=scan.get("status", "completed"),
        total_findings=scan.get("total_findings", 0),
        severity_summary=ScanSeveritySummary(**scan.get("severity_summary", {})),
        scan_duration=scan.get("scan_duration", 0.0),
        created_at=scan.get("created_at", datetime.utcnow()),
        completed_at=scan.get("completed_at"),
        security_score=scan.get("security_score", 100.0),
        findings=findings,
        source_code=scan.get("source_code", "")
    )

@router.delete("/{scan_id}")
def delete_scan(scan_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user.get("_id"))
    res = db.scans.delete_one({"_id": to_object_id(scan_id), "user_id": user_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.findings.delete_many({"scan_id": scan_id})
    db.ai_explanations.delete_many({"scan_id": scan_id})
    return {"message": "Scan deleted successfully"}
