import logging
from bson import ObjectId
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure
from app.core.config import settings

logger = logging.getLogger(__name__)

class MongoDB:
    client: MongoClient = None
    db = None
    backend = "unknown"

db_instance = MongoDB()

def to_object_id(value):
    """Convert a 24-char hex string to ObjectId for real MongoDB; leave others untouched.

    The in-memory fallback stores UUID strings, so non-ObjectId values must pass through.
    """
    if isinstance(value, ObjectId):
        return value
    try:
        return ObjectId(str(value))
    except Exception:
        return value

def get_database():
    if db_instance.db is not None:
        return db_instance.db

    try:
        db_instance.client = MongoClient(settings.MONGODB_URL, serverSelectionTimeoutMS=2000)
        # Test connection
        db_instance.client.admin.command('ping')
        db_instance.db = db_instance.client[settings.DATABASE_NAME]
        db_instance.backend = "mongodb"
        logger.info("Successfully connected to MongoDB.")
    except ConnectionFailure as e:
        logger.warning(f"Could not connect to MongoDB server: {e}. Falling back to in-memory/file document store simulation for resilience.")
        from app.database.mock_mongodb import MockDatabase
        db_instance.db = MockDatabase(settings.DATABASE_NAME)
        db_instance.backend = "in-memory"
    except Exception as e:
        logger.warning(f"MongoDB connection error: {e}. Using mock database fallback.")
        from app.database.mock_mongodb import MockDatabase
        db_instance.db = MockDatabase(settings.DATABASE_NAME)
        db_instance.backend = "in-memory"

    return db_instance.db

def close_mongo_connection():
    if db_instance.client:
        db_instance.client.close()
        logger.info("Closed MongoDB connection.")
