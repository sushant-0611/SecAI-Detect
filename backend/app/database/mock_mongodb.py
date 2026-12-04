import json
import os
import uuid
from datetime import datetime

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
    def __init__(self, name, store):
        self.name = name
        self.store = store
        if self.name not in self.store:
            self.store[self.name] = []

    def _get_docs(self):
        return self.store[self.name]

    def insert_one(self, document):
        doc = dict(document)
        if "_id" not in doc:
            doc["_id"] = str(uuid.uuid4())
        else:
            doc["_id"] = str(doc["_id"])
        self._get_docs().append(doc)
        class Res:
            inserted_id = doc["_id"]
        return Res()

    def find_one(self, query=None):
        docs = self._get_docs()
        if not query:
            return docs[0] if docs else None
        for doc in docs:
            match = True
            for k, v in query.items():
                if doc.get(k) != v:
                    match = False
                    break
            if match:
                return dict(doc)
        return None

    def find(self, query=None):
        docs = self._get_docs()
        if not query:
            return MockCursor([dict(d) for d in docs])
        filtered = []
        for doc in docs:
            match = True
            for k, v in query.items():
                if doc.get(k) != v:
                    match = False
                    break
            if match:
                filtered.append(dict(doc))
        return MockCursor(filtered)

    def update_one(self, query, update):
        doc = self.find_one(query)
        if doc:
            docs = self._get_docs()
            for d in docs:
                if d["_id"] == doc["_id"]:
                    if "$set" in update:
                        d.update(update["$set"])
                    break
        class Res:
            modified_count = 1 if doc else 0
        return Res()

    def delete_one(self, query):
        doc = self.find_one(query)
        if doc:
            docs = self._get_docs()
            self.store[self.name] = [d for d in docs if d["_id"] != doc["_id"]]
        class Res:
            deleted_count = 1 if doc else 0
        return Res()

    def delete_many(self, query):
        docs = self._get_docs()
        matched = [d for d in docs if all(d.get(k) == v for k, v in (query or {}).items())]
        if matched:
            self.store[self.name] = [d for d in docs if d not in matched]
        class Res:
            deleted_count = len(matched)
        return Res()

    def count_documents(self, query):
        cursor = self.find(query)
        return len(cursor.data)

    def create_index(self, keys, **kwargs):
        return "index_created"

    def aggregate(self, pipeline):
        # Basic support for stats aggregation
        docs = self._get_docs()
        # If pipeline has $group or similar
        return iter([
            {
                "_id": None,
                "total_scans": len(docs),
                "total_vulnerabilities": sum(d.get("total_findings", 0) for d in docs)
            }
        ])

class MockDatabase(dict):
    def __init__(self, db_name):
        super().__init__()
        self.db_name = db_name
        self._store = {}
        # Prepopulate collections
        for col in ["users", "scans", "findings", "ai_explanations", "reports", "model_metrics", "audit_logs"]:
            self._store[col] = []

    def __getitem__(self, name):
        return MockCollection(name, self._store)

    def __getattr__(self, name):
        return MockCollection(name, self._store)
