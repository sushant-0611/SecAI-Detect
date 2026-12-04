"""Runtime access to the trained per-CWE detectors.

The artifact is loaded lazily and cached for the process lifetime. If the
artifact or scikit-learn is missing the service reports itself unavailable and
callers fall back to the deterministic heuristic explainer.
"""

import json
import os
import re
import threading
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_ARTIFACT = os.path.join(BACKEND_DIR, "ml", "artifacts", "model.joblib")
DEFAULT_METRICS = os.path.join(BACKEND_DIR, "ml", "artifacts", "metrics.json")

VULNERABILITY_TO_CWE = {
    "SQL Injection": "CWE-89",
    "Cross-Site Scripting (XSS)": "CWE-79",
    "Hardcoded Credentials": "CWE-798",
    "Command Injection": "CWE-78",
    "Path Traversal": "CWE-22",
    "Weak Cryptographic Algorithm": "CWE-327",
}

_TOKEN_RE = re.compile(r"^\$?([A-Za-z_][A-Za-z0-9_]*|\d+)$")


class MLService:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._artifact: Optional[dict] = None
        self._metrics: Optional[dict] = None
        self._attempted = False
        self._error: Optional[str] = None

    def _load(self) -> None:
        if self._attempted:
            return
        with self._lock:
            if self._attempted:
                return
            self._attempted = True
            if not settings.ENABLE_ML_ENGINE:
                self._error = "ML engine disabled in settings"
                return
            artifact_path = settings.ML_ARTIFACT_PATH or DEFAULT_ARTIFACT
            if not os.path.isfile(artifact_path):
                self._error = f"Artifact not found: {artifact_path}"
                return
            try:
                import joblib

                self._artifact = joblib.load(artifact_path)
                metrics_path = os.path.join(os.path.dirname(artifact_path), "metrics.json")
                if os.path.isfile(metrics_path):
                    with open(metrics_path, "r", encoding="utf-8") as handle:
                        self._metrics = json.load(handle)
            except Exception as exc:  # pragma: no cover - environment dependent
                self._error = f"Failed to load model: {exc}"
                self._artifact = None

    @property
    def available(self) -> bool:
        self._load()
        return self._artifact is not None

    @property
    def error(self) -> Optional[str]:
        self._load()
        return self._error

    def _detector(self, language: str, cwe: str):
        if not self.available:
            return None
        detectors = self._artifact.get("detectors", {})
        return detectors.get(language, {}).get(cwe)

    def info(self) -> Dict[str, Any]:
        if not self.available:
            return {
                "available": False,
                "model_name": "Heuristic-Token-Attribution-Engine",
                "model_version": "1.0.0",
                "error": self.error,
            }
        evaluation = (self._metrics or {}).get("evaluation", {})
        overall = evaluation.get("overall", {})
        return {
            "available": True,
            "model_name": self._artifact.get("model_name", "SecAI-CWE-Detectors"),
            "model_version": self._artifact.get("model_version", "1.0.0"),
            "trained_at": self._artifact.get("trained_at"),
            "languages": self._artifact.get("languages", []),
            "labels": self._artifact.get("labels", []),
            "mean_roc_auc": overall.get("mean_roc_auc"),
            "cwe_attribution_accuracy": overall.get("cwe_attribution_accuracy"),
            "evaluation_protocol": evaluation.get("protocol", "StratifiedGroupKFold by template"),
        }

    def metrics(self) -> Optional[Dict[str, Any]]:
        self._load()
        return self._metrics

    def score(self, language: str, code: str, cwe: str) -> Optional[float]:
        """Probability that the snippet belongs to ``cwe`` (None when unavailable)."""
        detector = self._detector(language, cwe)
        if detector is None or not code.strip():
            return None
        try:
            probability = float(detector.predict_proba([code])[0][1])
        except Exception:
            return None
        return round(probability, 4)

    def score_all(self, language: str, code: str) -> Dict[str, float]:
        if not self.available:
            return {}
        labels = self._artifact.get("labels", [])
        scores = {}
        for cwe in labels:
            value = self.score(language, code, cwe)
            if value is not None:
                scores[cwe] = value
        return scores

    @staticmethod
    def _tokenize_contributions(detector, code: str, top_k: int) -> Tuple[List[str], List[float]]:
        """Linear coefficient x feature-value attribution for the positive class."""
        feature_union = detector.named_steps["features"]
        classifier = detector.named_steps["classifier"]
        coefficients = classifier.coef_[0]

        token_scores: Dict[str, float] = {}
        offset = 0
        for name, transformer in feature_union.transformer_list:
            block = transformer.transform([code])
            if name == "char":
                offset += block.shape[1]
                continue
            feature_names = transformer.get_feature_names_out()
            if hasattr(block, "tocoo"):
                sparse_row = block.tocoo()
                columns = sparse_row.col
                values = sparse_row.data
            else:
                dense_row = block[0]
                columns = dense_row.nonzero()[0]
                values = dense_row[columns]
            for column, value in zip(columns, values):
                weight = float(coefficients[offset + column]) * float(value)
                label = str(feature_names[column])
                match = _TOKEN_RE.match(label.strip())
                if not match:
                    continue
                token = match.group(1).lstrip("$")
                token_scores[token] = token_scores.get(token, 0.0) + weight
            offset += block.shape[1]

        positive = [(token, weight) for token, weight in token_scores.items() if weight > 0]
        positive.sort(key=lambda item: item[1], reverse=True)
        if len(positive) < 3:
            fallback_tokens = [
                token.lstrip("$")
                for token in re.findall(r"\$?[A-Za-z_][A-Za-z0-9_]*", code)
                if token.lstrip("$")
            ]
            seen = {token for token, _ in positive}
            for token in fallback_tokens:
                if token not in seen:
                    positive.append((token, 0.0))
                    seen.add(token)
                if len(positive) >= 3:
                    break

        selected = positive[:top_k]
        return [token for token, _ in selected], [round(weight, 4) for _, weight in selected]

    def explain(self, language: str, code: str, cwe: str, vulnerability_name: str) -> Optional[Dict[str, Any]]:
        detector = self._detector(language, cwe)
        if detector is None or not code.strip():
            return None
        try:
            probability = float(detector.predict_proba([code])[0][1])
        except Exception:
            return None

        tokens, shap_values = self._tokenize_contributions(detector, code, top_k=8)
        peak = max([abs(value) for value in shap_values] + [1e-9])
        token_importance = {
            token: round(min(1.0, abs(value) / peak), 3) for token, value in zip(tokens, shap_values)
        }
        ranked = sorted(token_importance.items(), key=lambda item: item[1], reverse=True)
        top_tokens = [token for token, _ in ranked[:6]]
        summary = (
            f"The trained CWE detector assigns a {probability * 100:.1f}% probability that this "
            f"snippet is {vulnerability_name} ({cwe}). Highest-contributing tokens: "
            f"{', '.join(top_tokens[:5]) or 'n/a'}. Contribution is computed from the logistic "
            f"model coefficients on word TF-IDF and structural security features."
        )
        return {
            "model_name": self._artifact.get("model_name", "SecAI-CWE-Detectors"),
            "model_version": self._artifact.get("model_version", "1.0.0"),
            "explanation_type": "Linear Coefficient Attribution (TF-IDF + structural features)",
            "important_tokens": tokens or ["code"],
            "token_importance": token_importance or {"code": 0.0},
            "shap_values": shap_values or [0.0],
            "lime_explanation": dict(ranked),
            "model_confidence": round(probability, 4),
            "explanation_summary": summary,
        }


ml_service = MLService()
