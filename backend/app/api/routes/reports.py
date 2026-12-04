import os
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from datetime import datetime
from app.database.mongodb import get_database, to_object_id
from app.dependencies.auth import get_current_user
from app.services.report_service import ReportService
from app.core.config import settings

router = APIRouter(prefix="/reports", tags=["Reports"])

@router.post("/generate")
def generate_report(data: dict, current_user: dict = Depends(get_current_user)):
    scan_id = data.get("scan_id")
    if not scan_id:
        raise HTTPException(status_code=400, detail="scan_id is required")

    db = get_database()
    user_id = str(current_user.get("_id"))
    scan = db.scans.find_one({"_id": to_object_id(scan_id), "user_id": user_id})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings = list(db.findings.find({"scan_id": scan_id}))

    filename = f"security_report_{scan_id}.pdf"
    pdf_path = ReportService.generate_pdf_report(scan, findings, filename)

    report_doc = {
        "scan_id": scan_id,
        "user_id": user_id,
        "report_filename": filename,
        "report_path": pdf_path,
        "report_status": "generated",
        "created_at": datetime.utcnow()
    }
    r_res = db.reports.insert_one(report_doc)
    report_id = str(r_res.inserted_id)

    return {
        "report_id": report_id,
        "scan_id": scan_id,
        "filename": filename,
        "download_url": f"/api/reports/{report_id}/download",
        "message": "PDF security report successfully generated."
    }

@router.get("/{report_id}/download")
def download_report(report_id: str, current_user: dict = Depends(get_current_user)):
    db = get_database()
    user_id = str(current_user.get("_id"))
    report = db.reports.find_one({"_id": to_object_id(report_id), "user_id": user_id})
    if not report:
        # fallback search by scan_id
        report = db.reports.find_one({"scan_id": report_id, "user_id": user_id})
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    report_path = report.get("report_path")
    if not report_path or not os.path.exists(report_path):
        # generate on the fly if missing
        scan_id = report.get("scan_id")
        scan = db.scans.find_one({"_id": to_object_id(scan_id), "user_id": user_id})
        if scan:
            findings = list(db.findings.find({"scan_id": scan_id}))
            filename = report.get("report_filename", f"security_report_{scan_id}.pdf")
            report_path = ReportService.generate_pdf_report(scan, findings, filename)
        else:
            raise HTTPException(status_code=404, detail="Report file not found on disk")

    return FileResponse(
        path=report_path,
        filename=os.path.basename(report_path),
        media_type="application/pdf"
    )
