import json
import os
import threading
import uuid
from datetime import datetime

COLLECTIONS = ["users", "scans", "findings", "ai_explanations", "reports", "model_metrics", "audit_logs"]

DEFAULT_STORAGE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "storage",
    "mock_db.json",
)


def _json_ready(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _json_ready(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_ready(item) for item in value]
    return value


class MockObjectId(str):
    @classmethod
    def __get_validators__(cls):
        yield cls.validate

    @classmethod
    def validate(cls, v, info=None):
        return str(v)


class MockCursor:
    def __init__(self, data):
        self.data = data
        self._skip = 0
        self._limit = 0
        self._sort = None

    def sort(self, key_or_list, direction=1):
        self._sort = (key_or_list, direction)
        if isinstance(key_or_list, str):
            reverse = (direction == -1)
            try:
                self.data = sorted(self.data, key=lambda x: x.get(key_or_list, ""), reverse=reverse)
            except Exception:
                pass
        return self

    def skip(self, skip_val):
        self._skip = skip_val
        return self

    def limit(self, limit_val):
        self._limit = limit_val
        return self

    def to_list(self, length=None):
        res = self.data[self._skip:]
        if self._limit > 0:
            res = res[:self._limit]
        return res

    def __iter__(self):
        res = self.data[self._skip:]
        if self._limit > 0:
            res = res[:self._limit]
        return iter(res)


class MockCollection:
    def __init__(self, name, database):
        self.name = name
        self.db = database
        self.store = database._store
        if self.name not in self.store:
            self.store[self.name] = []

    def _get_docs(self):
        return self.store[self.name]

    def insert_one(self, document):
        doc = _json_ready(dict(document))
        if "_id" not in doc:
            doc["_id"] = str(uuid.uuid4())
        else:
            doc["_id"] = str(doc["_id"])
        self._get_docs().append(doc)
        self.db.save()

        class Res:
            inserted_id = doc["_id"]

        return Res()

    def find_one(self, query=None):
        docs = self._get_docs()
        if not query:
            return dict(docs[0]) if docs else None
        for doc in docs:
            if all(doc.get(k) == v for k, v in query.items()):
                return dict(doc)
        return None

    def find(self, query=None):
        docs = self._get_docs()
        if not query:
            return MockCursor([dict(d) for d in docs])
        filtered = [dict(d) for d in docs if all(d.get(k) == v for k, v in query.items())]
        return MockCursor(filtered)

    def update_one(self, query, update):
        doc = self.find_one(query)
        if doc:
            for stored in self._get_docs():
                if stored["_id"] == doc["_id"]:
                    if "$set" in update:
                        stored.update(_json_ready(update["$set"]))
                    break
            self.db.save()

        class Res:
            modified_count = 1 if doc else 0

        return Res()

    def delete_one(self, query):
        doc = self.find_one(query)
        if doc:
            self.store[self.name] = [d for d in self._get_docs() if d["_id"] != doc["_id"]]
            self.db.save()

        class Res:
            deleted_count = 1 if doc else 0

        return Res()

    def delete_many(self, query):
        docs = self._get_docs()
        matched = [d for d in docs if all(d.get(k) == v for k, v in (query or {}).items())]
        if matched:
            self.store[self.name] = [d for d in self._get_docs() if d not in matched]
            self.db.save()

        class Res:
            deleted_count = len(matched)

        return Res()

    def count_documents(self, query):
        return len(self.find(query).data)

    def create_index(self, keys, **kwargs):
        return "index_created"

    def aggregate(self, pipeline):
        docs = self._get_docs()
        return iter([
            {
                "_id": None,
                "total_scans": len(docs),
                "total_vulnerabilities": sum(d.get("total_findings", 0) for d in docs),
            }
        ])


class MockDatabase(dict):
    """Tiny MongoDB-compatible store used when no MongoDB server is available.

    State is persisted to a JSON file so demo data survives restarts.
    """

    def __init__(self, db_name, storage_path=DEFAULT_STORAGE_PATH):
        super().__init__()
        self.db_name = db_name
        self._path = storage_path
        self._lock = threading.RLock()
        self._store = {name: [] for name in COLLECTIONS}
        self._load()

    def _load(self):
        if not self._path or not os.path.isfile(self._path):
            return
        try:
            with open(self._path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            for name in COLLECTIONS:
                if isinstance(data.get(name), list):
                    self._store[name] = data[name]
        except Exception:
            # Corrupt state should never block startup.
            pass

    def save(self):
        if not self._path:
            return
        with self._lock:
            try:
                os.makedirs(os.path.dirname(self._path), exist_ok=True)
                tmp_path = f"{self._path}.tmp"
                with open(tmp_path, "w", encoding="utf-8") as handle:
                    json.dump(self._store, handle, ensure_ascii=False)
                os.replace(tmp_path, self._path)
            except Exception:
                pass

    def __getitem__(self, name):
        return MockCollection(name, self)

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return MockCollection(name, self)
