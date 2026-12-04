from fastapi import APIRouter, Depends
from app.database.mongodb import get_database
from app.dependencies.auth import get_current_user

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])

@router.get("/summary")
def get_dashboard_summary(current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user.get("_id"))

    scans = list(db.scans.find({"user_id": user_id}))
    total_scans = len(scans)

    total_vulnerabilities = sum(s.get("total_findings", 0) for s in scans)
    critical_findings = sum(s.get("severity_summary", {}).get("critical", 0) for s in scans)
    high_findings = sum(s.get("severity_summary", {}).get("high", 0) for s in scans)
    medium_findings = sum(s.get("severity_summary", {}).get("medium", 0) for s in scans)
    low_findings = sum(s.get("severity_summary", {}).get("low", 0) for s in scans)

    avg_security_score = round(sum(s.get("security_score", 100.0) for s in scans) / total_scans, 1) if total_scans > 0 else 100.0

    return {
        "total_scans": total_scans,
        "total_vulnerabilities": total_vulnerabilities,
        "critical_findings": critical_findings,
        "high_findings": high_findings,
        "medium_findings": medium_findings,
        "low_findings": low_findings,
        "average_security_score": avg_security_score
    }

@router.get("/statistics")
def get_dashboard_statistics(current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user.get("_id"))
    scans = list(db.scans.find({"user_id": user_id}))

    language_stats = {}
    for s in scans:
        lang = s.get("programming_language", "python")
        language_stats[lang] = language_stats.get(lang, 0) + 1

    recent_scans = []
    for s in sorted(scans, key=lambda x: x.get("created_at", ""), reverse=True)[:5]:
        recent_scans.append({
            "id": str(s.get("_id")),
            "filename": s.get("filename"),
            "programming_language": s.get("programming_language"),
            "total_findings": s.get("total_findings", 0),
            "security_score": s.get("security_score", 100.0),
            "created_at": s.get("created_at")
        })

    return {
        "language_distribution": language_stats,
        "recent_scans": recent_scans,
        "model_metrics": {
            "model_name": "Heuristic-Token-Attribution-Engine",
            "model_version": "1.0.0",
            "detection_engine": "Rule-based static analysis",
            "explanation_method": "Deterministic token attribution (SHAP-style)",
            "supported_languages": ["python", "java", "php"],
            "detection_categories": 6
        }
    }
