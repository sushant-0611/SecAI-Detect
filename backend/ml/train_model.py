"""Train the per-language SecAI CWE detectors and write deployable artifacts.

The classifier is a set of one-vs-rest detectors per language, one for each
supported CWE. At serving time the rule engine decides *that* a line is
suspicious and the detector answers *how likely* that line is an instance of
the reported CWE. This keeps the ML layer aligned with what the product does
and makes the per-CWE probabilities meaningful.

Run from the backend directory:
    python -m ml.train_model

Outputs:
    ml/artifacts/model.joblib   (per-language per-CWE sklearn pipelines)
    ml/artifacts/metrics.json   (grouped cross-validation metrics + provenance)
"""

import argparse
import json
import os
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

from ml.dataset import CWE_LABELS, LABELS, LANGUAGES, build_samples, dataset_summary
from ml.features import FEATURE_NAMES, StructuralFeatures

MODEL_NAME = "SecAI-CWE-Detectors"
MODEL_VERSION = "1.0.0"
ARTIFACT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "artifacts")


def build_pipeline() -> Pipeline:
    features = FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    analyzer="word",
                    token_pattern=r"(?u)\$?[A-Za-z_][A-Za-z0-9_]*|\d+",
                    lowercase=True,
                    ngram_range=(1, 2),
                    min_df=1,
                    max_features=20000,
                    sublinear_tf=True,
                ),
            ),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    lowercase=True,
                    ngram_range=(3, 5),
                    min_df=2,
                    max_features=20000,
                    sublinear_tf=True,
                ),
            ),
            ("structural", StructuralFeatures()),
        ]
    )
    classifier = LogisticRegression(
        C=1.0,
        max_iter=4000,
        class_weight="balanced",
        solver="lbfgs",
    )
    return Pipeline([("features", features), ("classifier", classifier)])


def _binary_scores(y_true, y_score, threshold=0.5):
    y_pred = (y_score >= threshold).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", zero_division=0
    )
    return {
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4),
        "average_precision": round(float(average_precision_score(y_true, y_score)), 4),
        "precision_at_0_5": round(float(precision), 4),
        "recall_at_0_5": round(float(recall), 4),
        "f1_at_0_5": round(float(f1), 4),
    }


def evaluate_language(samples, language, folds: int):
    rows = [s for s in samples if s.language == language]
    codes = [s.code for s in rows]
    labels = np.array([s.label for s in rows])
    groups = np.array([s.group for s in rows])
    splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=42)
    splits = list(splitter.split(codes, labels, groups))

    oof_scores = np.zeros((len(rows), len(CWE_LABELS)), dtype=float)
    per_cwe = {}
    for column, cwe in enumerate(CWE_LABELS):
        truth = (labels == cwe).astype(int)
        for train_idx, test_idx in splits:
            pipeline = build_pipeline()
            pipeline.fit([codes[i] for i in train_idx], (labels[train_idx] == cwe).astype(int))
            oof_scores[test_idx, column] = pipeline.predict_proba([codes[i] for i in test_idx])[:, 1]
        per_cwe[cwe] = {
            **_binary_scores(truth, oof_scores[:, column]),
            "positive_samples": int(truth.sum()),
        }

    vulnerable = labels != "safe"
    predicted_columns = oof_scores[vulnerable].argmax(axis=1)
    true_columns = np.array([CWE_LABELS.index(label) for label in labels[vulnerable]])
    attribution_accuracy = float((predicted_columns == true_columns).mean()) if vulnerable.any() else 0.0
    true_scores = oof_scores[vulnerable, true_columns]
    safe_max_scores = oof_scores[~vulnerable].max(axis=1) if (~vulnerable).any() else np.array([0.0])

    mean_auc = float(np.mean([per_cwe[cwe]["roc_auc"] for cwe in CWE_LABELS]))
    mean_ap = float(np.mean([per_cwe[cwe]["average_precision"] for cwe in CWE_LABELS]))
    return {
        "strategy": "StratifiedGroupKFold by source template (unseen code templates)",
        "folds": folds,
        "samples": len(rows),
        "safe_samples": int((~vulnerable).sum()),
        "vulnerable_samples": int(vulnerable.sum()),
        "mean_roc_auc": round(mean_auc, 4),
        "mean_average_precision": round(mean_ap, 4),
        "cwe_attribution_accuracy": round(attribution_accuracy, 4),
        "mean_probability_for_true_cwe": round(float(true_scores.mean()), 4),
        "mean_max_score_on_safe": round(float(safe_max_scores.mean()), 4),
        "per_cwe": per_cwe,
    }


def train(variants: int = 10, folds: int = 5):
    samples = build_samples(variants_per_template=variants)
    print(f"Dataset: {len(samples)} samples, {len({s.group for s in samples})} template groups")

    per_language = {}
    detectors = {}
    for language in LANGUAGES:
        print(f"Training {language} ...")
        per_language[language] = evaluate_language(samples, language, folds)
        metrics = per_language[language]
        print(
            f"  {language}: meanAUC={metrics['mean_roc_auc']:.3f} "
            f"attribution={metrics['cwe_attribution_accuracy']:.3f}"
        )
        rows = [s for s in samples if s.language == language]
        language_detectors = {}
        for cwe in CWE_LABELS:
            pipeline = build_pipeline()
            pipeline.fit([s.code for s in rows], [1 if s.label == cwe else 0 for s in rows])
            language_detectors[cwe] = pipeline
        detectors[language] = language_detectors

    overall = {
        "mean_roc_auc": round(
            float(np.mean([m["mean_roc_auc"] for m in per_language.values()])), 4
        ),
        "mean_average_precision": round(
            float(np.mean([m["mean_average_precision"] for m in per_language.values()])), 4
        ),
        "cwe_attribution_accuracy": round(
            float(np.mean([m["cwe_attribution_accuracy"] for m in per_language.values()])), 4
        ),
        "mean_probability_for_true_cwe": round(
            float(np.mean([m["mean_probability_for_true_cwe"] for m in per_language.values()])), 4
        ),
    }

    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    trained_at = datetime.now(timezone.utc).isoformat()
    artifact = {
        "model_name": MODEL_NAME,
        "model_version": MODEL_VERSION,
        "labels": CWE_LABELS,
        "languages": LANGUAGES,
        "trained_at": trained_at,
        "feature_names": FEATURE_NAMES,
        "detectors": detectors,
    }
    model_path = os.path.join(ARTIFACT_DIR, "model.joblib")
    joblib.dump(artifact, model_path, compress=3)

    metrics = {
        "model_name": MODEL_NAME,
        "model_version": MODEL_VERSION,
        "algorithm": "Per-CWE logistic regression over word TF-IDF, char TF-IDF and structural security features",
        "trained_at": trained_at,
        "languages": LANGUAGES,
        "labels": CWE_LABELS,
        "dataset": {
            **dataset_summary(),
            "source": "Curated CWE templates with mutation augmentation (benchmark corpus, not scraped repositories)",
            "variants_per_template": variants,
        },
        "feature_blocks": {
            "word_tfidf": "word 1-2 grams, lowercase, sublinear tf",
            "char_tfidf": "char_wb 3-5 grams, lowercase, sublinear tf",
            "structural": FEATURE_NAMES,
        },
        "evaluation": {
            "protocol": "One-vs-rest per CWE; 5-fold StratifiedGroupKFold hides entire templates",
            "usage": "Scores the CWE reported by the rule engine; it is not a stand-alone detector",
            "overall": overall,
            "per_language": per_language,
        },
        "artifact": "ml/artifacts/model.joblib",
    }
    metrics_path = os.path.join(ARTIFACT_DIR, "metrics.json")
    with open(metrics_path, "w", encoding="utf-8") as handle:
        json.dump(metrics, handle, indent=2)
        handle.write("\n")

    print(f"Saved model  -> {model_path}")
    print(f"Saved metrics -> {metrics_path}")
    print(json.dumps(overall, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the SecAI CWE detectors")
    parser.add_argument("--variants", type=int, default=10, help="variants per template")
    parser.add_argument("--folds", type=int, default=5, help="GroupKFold splits")
    args = parser.parse_args()
    train(variants=args.variants, folds=args.folds)
