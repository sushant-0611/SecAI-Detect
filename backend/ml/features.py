"""Structural (non-token) features shared by training and inference.

The lexical TF-IDF blocks capture vocabulary; these boolean features capture
the sink/source/concatenation structure that separates a dangerous call from
its safe near-miss (for example a parameterized query). Keeping them in a
single module guarantees the training-time and serving-time vectors match.
"""

import re
from typing import List

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

STRUCTURAL_PATTERNS = [
    (
        "sql_dynamic_concat",
        r"(execute|executeQuery|executeUpdate|query|raw)\s*\([^)]*(\+|\.format\s*\(|%\s*[\(\w\"]|\$\{)",
    ),
    ("sql_select_dynamic", r"SELECT\s+[^;]*(\+\s*[A-Za-z_$]|\$\{|\.\s*\$_)|\.\s*\$[A-Za-z_]"),
    (
        "xss_reflection",
        r"render_template_string|innerHTML\s*=|document\.write|dangerouslySetInnerHTML|"
        r"echo\s+\$_(GET|POST|REQUEST|COOKIE)|print\s*\([^)]*request\.|"
        r"response\.write\s*\([^)]*request|<%=\s*request\.",
    ),
    (
        "secret_literal",
        r"(?i)\b(api[_-]?key|password|passwd|secret|token)\b\s*[:=]\s*[\"'][^\"']{8,}[\"']",
    ),
    (
        "command_sink",
        r"\b(os\.system|os\.popen|subprocess\.(Popen|call|run|check_output)|shell_exec|passthru|"
        r"\bsystem\s*\(|\bexec\s*\(|\beval\s*\()",
    ),
    (
        "path_taint",
        r"\b(open|file_get_contents|fopen|readfile|include|include_once|require|require_once|"
        r"FileInputStream)\s*\([^)]*(\$_GET|\$_POST|\$_REQUEST|"
        r"request\.(args|form|GET|POST|values|query|params)|input\(|argv)",
    ),
    ("weak_crypto", r"\b(md5|sha1)\s*\("),
    ("safe_parameterized", r"\b(prepare|PreparedStatement|bind_param)\b|\?\s*\"\s*,|\"[^\"]*%s\"\s*,"),
    (
        "safe_output_encoding",
        r"htmlspecialchars|htmlentities|Encode\.forHtml|escape\(|markupsafe|bleach\.clean",
    ),
    (
        "safe_strong_crypto",
        r"password_hash|bcrypt|argon2|sha256|PBKDF2|SecretKeySpec|"
        r"MessageDigest\.getInstance\(\"SHA-256\"",
    ),
    ("safe_subprocess_list", r"subprocess\.(run|call|check_output)\(\["),
    (
        "taint_source",
        r"\$_GET|\$_POST|\$_REQUEST|request\.(args|form|values|json|GET|POST|query|params)|"
        r"getParameter|input\(|argv",
    ),
    ("string_interpolation", r"\.format\s*\(|\+\s*[A-Za-z_$]|\$\{|\bf[\"']|%\s*[\(\w\"]|\s\.\s*\$"),
]

FEATURE_NAMES: List[str] = [name for name, _ in STRUCTURAL_PATTERNS]
_COMPILED = [(name, re.compile(pattern, re.IGNORECASE | re.MULTILINE)) for name, pattern in STRUCTURAL_PATTERNS]


def structural_vector(code: str) -> List[float]:
    """Return the 0/1 structural feature vector for one snippet."""
    return [1.0 if pattern.search(code) else 0.0 for _, pattern in _COMPILED]


class StructuralFeatures(BaseEstimator, TransformerMixin):
    """sklearn-compatible transformer so the vectorizer layout is pickled once."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return np.asarray([structural_vector(code) for code in X], dtype=float)

    def get_feature_names_out(self, input_features=None):
        return np.asarray(FEATURE_NAMES, dtype=object)
