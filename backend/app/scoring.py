"""Grading an alert.

IMPORTANT: the trained GUIDE model does not exist yet. Until it does, the site uses
PlaceholderScorer: a few fixed, made-up rules so that the queue, the pages and the
syslog connector can be built and tested. Its numbers mean nothing and it is labelled
as a placeholder on every page.

When the real model is trained (see docs/PLAN.md, phase 3), add a scorer class here that
loads the saved model file and returns the same ScoreResult, then return it from
get_scorer(). Nothing else in the site needs to change.
"""
import hashlib
from dataclasses import dataclass

from .models import GRADE_BP, GRADE_FP, GRADE_TP


@dataclass(frozen=True)
class ScoreResult:
    grade: str            # the most likely of the three grades
    confidence: float     # probability of that grade, 0..1
    probabilities: dict   # {grade: probability} for all three grades
    priority: int         # 0..100 = chance of a real attack x 100


def result_from_probabilities(p_tp: float, p_bp: float, p_fp: float) -> ScoreResult:
    total = p_tp + p_bp + p_fp
    probs = {GRADE_TP: p_tp / total, GRADE_BP: p_bp / total, GRADE_FP: p_fp / total}
    grade = max(probs, key=probs.get)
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
        if payload.get("suspicion_level") == "Suspicious":
            p_tp += 0.10
        if payload.get("last_verdict") == "Malicious":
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


_scorer = PlaceholderScorer()


def get_scorer():
    return _scorer
