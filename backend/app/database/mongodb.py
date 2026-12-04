import logging

from bson import ObjectId
from pymongo import MongoClient
from pymongo.errors import ConfigurationError, PyMongoError

from app.core.config import settings

logger = logging.getLogger(__name__)


class MongoDB:
    client: MongoClient = None
    db = None
    backend = "unknown"
    target = "unknown"


db_instance = MongoDB()


def _target_name(url: str) -> str:
    if url.startswith("mongodb+srv://"):
        return "atlas"
    if "localhost" in url or "127.0.0.1" in url:
        return "local"
    return "remote"


def _masked_url(url: str) -> str:
    scheme, _, rest = url.partition("://")
    if "@" in rest:
        rest = "****@" + rest.split("@", 1)[1]
    return f"{scheme}://{rest}"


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


def _fallback(reason: Exception) -> None:
    if not settings.MONGODB_ALLOW_FALLBACK:
        raise RuntimeError(
            "MongoDB is required but unreachable. Fix MONGODB_URL / Atlas network access, "
            "or set MONGODB_ALLOW_FALLBACK=true for the local JSON fallback. "
            f"Connection target: {_masked_url(settings.MONGODB_URL)}. Reason: {reason}"
        ) from reason
    logger.warning(
        "Could not connect to MongoDB at %s (%s). Falling back to the local JSON document "
        "store. Set MONGODB_ALLOW_FALLBACK=false in production to fail fast.",
        _masked_url(settings.MONGODB_URL),
        reason,
    )
    from app.database.mock_mongodb import MockDatabase

    db_instance.db = MockDatabase(settings.DATABASE_NAME)
    db_instance.backend = "in-memory"
    db_instance.target = "mock"


def get_database():
    if db_instance.db is not None:
        return db_instance.db

    target = _target_name(settings.MONGODB_URL)
    try:
        db_instance.client = MongoClient(
            settings.MONGODB_URL,
            serverSelectionTimeoutMS=settings.MONGODB_CONNECT_TIMEOUT_MS,
            connectTimeoutMS=settings.MONGODB_CONNECT_TIMEOUT_MS,
            appname=settings.MONGODB_APP_NAME,
        )
        db_instance.client.admin.command("ping")
        db_instance.db = db_instance.client[settings.DATABASE_NAME]
        db_instance.backend = "mongodb"
        db_instance.target = target
        logger.info("Connected to MongoDB (%s) database '%s'.", target, settings.DATABASE_NAME)
    except ConfigurationError as exc:
        _fallback(exc)
    except PyMongoError as exc:
        _fallback(exc)
    except Exception as exc:
        _fallback(exc)

    return db_instance.db


def close_mongo_connection():
    if db_instance.client:
        db_instance.client.close()
        logger.info("Closed MongoDB connection.")
