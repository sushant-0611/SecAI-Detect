"""Verify the configured MongoDB (local or Atlas) before starting the app.

Run from the backend directory:
    python scripts/check_mongodb.py

Exits with code 0 when ping + read/write succeed, 1 otherwise. Works with both
mongodb:// and mongodb+srv:// URIs.
"""

import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pymongo import MongoClient  # noqa: E402
from pymongo.errors import PyMongoError  # noqa: E402

from app.core.config import settings  # noqa: E402


def masked(url: str) -> str:
    scheme, _, rest = url.partition("://")
    if "@" in rest:
        rest = "****@" + rest.split("@", 1)[1]
    return f"{scheme}://{rest}"


def main() -> int:
    url = settings.MONGODB_URL
    print(f"Target     : {masked(url)}")
    print(f"Database   : {settings.DATABASE_NAME}")
    print(f"Timeout    : {settings.MONGODB_CONNECT_TIMEOUT_MS} ms")

    client = MongoClient(
        url,
        serverSelectionTimeoutMS=settings.MONGODB_CONNECT_TIMEOUT_MS,
        connectTimeoutMS=settings.MONGODB_CONNECT_TIMEOUT_MS,
        appname=f"{settings.MONGODB_APP_NAME}-check",
    )
    try:
        client.admin.command("ping")
        build = client.admin.command("buildInfo")
        print(f"Connected  : yes (MongoDB {build.get('version', 'unknown')})")

        database = client[settings.DATABASE_NAME]
        probe = database["_healthcheck"]
        marker = {"source": "check_mongodb", "checked_at": datetime.now(timezone.utc).isoformat()}
        inserted = probe.insert_one(marker)
        stored = probe.find_one({"_id": inserted.inserted_id})
        probe.delete_one({"_id": inserted.inserted_id})
        if not stored or stored.get("source") != "check_mongodb":
            print("Read/write  : FAILED (probe document not returned)")
            return 1
        print("Read/write  : ok")

        collections = sorted(database.list_collection_names())
        print(f"Collections : {', '.join(collections) if collections else '(none yet)'}")
        users_indexes = [index["name"] for index in database.users.list_indexes()]
        print(f"User indexes: {', '.join(users_indexes)}")
        print("Result      : READY")
        return 0
    except PyMongoError as exc:
        print(f"Connected  : NO ({exc})")
        print()
        print("Checklist for MongoDB Atlas:")
        print("  1. Cluster is created and not paused.")
        print("  2. Database user exists (Database Access) and the password in the URI is correct.")
        print("  3. Network Access allows your current public IP (or 0.0.0.0/0 for a demo).")
        print("  4. MONGODB_URL starts with mongodb+srv:// and contains the cluster hostname.")
        print("  5. Special characters in the password are URL-encoded.")
        print("  6. Outbound TCP 27017 / DNS is not blocked by the client network.")
        return 1
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
