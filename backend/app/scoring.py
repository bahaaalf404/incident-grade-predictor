"""Grading an alert.

ModelScorer uses the trained model from notebook 3.0 (models/incident_grade_rf.pkl):
a random forest with its preprocessing, plus the decision threshold for real attacks.
The file is large and not in Git. If it is missing, the site falls back to
PlaceholderScorer: a few fixed, made-up rules, labelled as a placeholder on every page.
"""
import hashlib
import logging
import pickle
import threading
from dataclasses import dataclass
from pathlib import Path

from .config import get_settings
from .features import model_row
from .models import GRADE_BP, GRADE_FP, GRADE_TP

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ScoreResult:
    grade: str            # the most likely of the three grades
    confidence: float     # probability of that grade, 0..1
    probabilities: dict   # {grade: probability} for all three grades
    priority: int         # 0..100 = chance of a real attack x 100


def result_from_probabilities(p_tp: float, p_bp: float, p_fp: float,
                              tp_threshold: float | None = None) -> ScoreResult:
    """Pick the most likely grade. With tp_threshold, a real-attack chance of at least
    that value is enough to call it a real attack (section 10 of notebook 3.0)."""
    total = p_tp + p_bp + p_fp
    probs = {GRADE_TP: p_tp / total, GRADE_BP: p_bp / total, GRADE_FP: p_fp / total}
    grade = max(probs, key=probs.get)
    if tp_threshold is not None and probs[GRADE_TP] >= tp_threshold:
        grade = GRADE_TP
    return ScoreResult(
        grade=grade,
        confidence=round(probs[grade], 4),
        probabilities={k: round(v, 4) for k, v in probs.items()},
        priority=round(probs[GRADE_TP] * 100),
    )


class PlaceholderScorer:
    """Stand-in rules. NOT the capstone model."""

    name = "Placeholder rules (trained model not connected yet)"
    is_placeholder = True

    # Made-up starting chances of a real attack per alert category.
    _BASE = {
        "Ransomware": 0.65, "CommandAndControl": 0.45, "LateralMovement": 0.45,
        "Impact": 0.40, "Exploit": 0.40, "InitialAccess": 0.35, "CredentialAccess": 0.35,
        "PrivilegeEscalation": 0.35, "Exfiltration": 0.30, "Execution": 0.30,
        "Persistence": 0.30, "Malware": 0.25, "DefenseEvasion": 0.25, "Collection": 0.20,
        "SuspiciousActivity": 0.15, "Discovery": 0.12, "UnwantedSoftware": 0.08,
    }

    def score(self, payload: dict) -> ScoreResult:
        p_tp = self._BASE.get(str(payload.get("category", "")), 0.20)
        if int(payload.get("evidence_count") or 0) > 5:
            p_tp += 0.10
        if int(payload.get("alert_count") or 0) > 3:
            p_tp += 0.10
        if float(payload.get("suspicious_share") or 0) > 0:
            p_tp += 0.10
        if float(payload.get("malicious_share") or 0) > 0:
            p_tp += 0.15
        p_tp = min(max(p_tp, 0.02), 0.97)
        # Split what is left between "harmless" and "false alarm" in a fixed, repeatable way.
        digest = hashlib.sha256(str(payload.get("incident_id", "")).encode("utf-8")).digest()
        share_bp = 0.15 + (digest[0] / 255) * 0.70
        rest = 1.0 - p_tp
        return result_from_probabilities(p_tp, rest * share_bp, rest * (1.0 - share_bp))

    def info(self) -> dict:
        return {
            "name": self.name,
            "is_placeholder": True,
            "trained_on": None,
            "metrics": None,
            "factors": [
                {"label": "Alert category", "weight": 0.50,
                 "note": "Some kinds of alert are more often real attacks than others."},
                {"label": "Verdict from the security tool", "weight": 0.15,
                 "note": "The tool that raised the alert already judged a file or address as malicious."},
                {"label": "Amount of evidence", "weight": 0.12,
                 "note": "More files, accounts or devices involved."},
                {"label": "Number of related alerts", "weight": 0.12,
                 "note": "Several alerts joined into one incident."},
                {"label": "Suspicion level", "weight": 0.11,
                 "note": "The security tool marked the evidence as suspicious."},
            ],
        }


FACTORS_FROM_SHAP = [
    {"label": "Track record of this kind of alert", "weight": 0.357,
     "note": "How often alerts with the same title turned out to be real attacks, harmless or false alarms in the past."},
    {"label": "Track record of the detector", "weight": 0.230,
     "note": "How often the security tool's detector that raised the first alert was right before."},
    {"label": "What is involved", "weight": 0.103,
     "note": "The kinds of evidence: users, IP addresses, machines, files, mailboxes and so on."},
    {"label": "Size and spread of the incident", "weight": 0.091,
     "note": "Number of alerts, pieces of evidence, devices, accounts and countries involved."},
    {"label": "Kind of alert", "weight": 0.062,
     "note": "The category, such as initial access, malware or command and control."},
    {"label": "Time and duration", "weight": 0.056,
     "note": "Hour of day, day of the week and how long the incident lasted."},
    {"label": "Security tool's own judgement", "weight": 0.052,
     "note": "Evidence the tool marked as impacted, suspicious or malicious, or linked to a known threat."},
    {"label": "Cloud sign-in evidence", "weight": 0.048,
     "note": "Cloud sign-in activity. When it is present, the incident is less often a real attack."},
]


class ModelScorer:
    """The trained model from notebook 3.0."""

    name = "Random forest (GUIDE, notebook 3.0)"
    is_placeholder = False

    # Measured once on the 303,220 unseen test incidents (notebook 3.0, section 11).
    METRICS = {
        "real attacks caught": 0.811,
        "real-attack flags that were right": 0.535,
        "macro-F1 score": 0.759,
    }

    # Average SHAP push towards "Real attack", grouped into plain-language factors
    # (notebook 3.0, section 12.2, 200 validation incidents). Shares of the total.
    FACTORS = FACTORS_FROM_SHAP

    def __init__(self, path: Path):
        import pandas as pd  # only needed when the real model is used

        self._pd = pd
        with open(path, "rb") as handle:
            saved = pickle.load(handle)
        self.pipeline = saved["pipeline"]
        self.threshold = float(saved["threshold"])
        self.columns = list(saved["columns"])
        self.classes = list(self.pipeline.classes_)
        self._lock = threading.Lock()

    def probabilities(self, payload: dict) -> dict:
        frame = self._pd.DataFrame([model_row(payload, self.columns)], columns=self.columns)
        with self._lock:  # the web server and the syslog listener may score at the same time
            proba = self.pipeline.predict_proba(frame)[0]
        return dict(zip(self.classes, (float(p) for p in proba)))

    def score(self, payload: dict) -> ScoreResult:
        p = self.probabilities(payload)
        return result_from_probabilities(p[GRADE_TP], p[GRADE_BP], p[GRADE_FP], self.threshold)

    def info(self) -> dict:
        return {
            "name": self.name,
            "is_placeholder": False,
            "trained_on": "565,686 graded GUIDE incidents",
            "threshold": self.threshold,
            "metrics": self.METRICS,
            "factors": self.FACTORS,
        }


_scorer = None
_scorer_lock = threading.Lock()


def get_scorer():
    """The real model if its file is there, otherwise the placeholder rules."""
    global _scorer
    if _scorer is None:
        with _scorer_lock:
            if _scorer is None:
                path = get_settings().model_path
                if path.is_file():
                    log.info("Loading the trained model from %s", path)
                    _scorer = ModelScorer(path)
                else:
                    log.warning("No trained model at %s: using the placeholder rules", path)
                    _scorer = PlaceholderScorer()
    return _scorer
