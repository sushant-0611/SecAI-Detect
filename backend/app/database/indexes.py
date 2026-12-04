import logging
from app.database.mongodb import get_database

logger = logging.getLogger(__name__)

def create_mongodb_indexes():
    """Initializes MongoDB collections and required indexes."""
    db = get_database()
    try:
        # Users collection indexes
        db.users.create_index("email", unique=True)
        db.users.create_index("created_at")

        # Scans collection indexes
        db.scans.create_index("user_id")
        db.scans.create_index("created_at")
        db.scans.create_index([("user_id", 1), ("created_at", -1)])

        # Findings collection indexes
        db.findings.create_index("scan_id")
        db.findings.create_index("user_id")
        db.findings.create_index("severity")
        db.findings.create_index("cwe_id")

        # AI Explanations indexes
        db.ai_explanations.create_index("finding_id")
        db.ai_explanations.create_index("scan_id")

        # Reports collection indexes
        db.reports.create_index("scan_id")
        db.reports.create_index("user_id")

        # Model metrics indexes
        db.model_metrics.create_index("model_name")

        # Audit logs indexes
        db.audit_logs.create_index("user_id")
        db.audit_logs.create_index("timestamp")

        logger.info("MongoDB collections and indexes successfully initialized.")
    except Exception as e:
        logger.warning(f"Note on index creation: {e}")
