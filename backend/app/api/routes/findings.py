from fastapi import APIRouter, Depends, HTTPException
from typing import List
from app.database.mongodb import get_database, to_object_id
from app.dependencies.auth import get_current_user
from app.schemas.findings import FindingResponse, AIExplanationResponse

router = APIRouter(prefix="/findings", tags=["Findings"])

@router.get("", response_model=List[FindingResponse])
def get_all_findings(current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user.get("_id"))
    findings_cursor = db.findings.find({"user_id": user_id})

    results = []
    for f in findings_cursor:
        f_id = str(f.get("_id"))
        scan_id = f.get("scan_id")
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
                created_at=exp.get("created_at")
            )

        results.append(FindingResponse(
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
            created_at=f.get("created_at"),
            explanation=exp_res
        ))
    return results

@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding_detail(finding_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user.get("_id"))
    f = db.findings.find_one({"_id": to_object_id(finding_id), "user_id": user_id})
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")

    scan_id = f.get("scan_id")
    exp = db.ai_explanations.find_one({"finding_id": finding_id})
    exp_res = None
    if exp:
        exp_res = AIExplanationResponse(
            id=str(exp.get("_id")),
            finding_id=finding_id,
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
            created_at=exp.get("created_at")
        )

    return FindingResponse(
        id=finding_id,
        scan_id=scan_id,
        user_id=f.get("user_id"),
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
        created_at=f.get("created_at"),
        explanation=exp_res
    )
