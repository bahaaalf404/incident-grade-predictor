"""The trained model in the site.

The model file and the held-back alerts are not in Git, so the tests that need them
are skipped on a computer that does not have them.
"""
import csv
import json

import pytest
from pydantic import ValidationError

from app.config import ROOT
from app.models import GRADE_BP, GRADE_TP
from app.schemas import AlertIn
from app.scoring import ModelScorer, result_from_probabilities

MODEL = ROOT / "models" / "incident_grade_rf.pkl"
ALERTS = ROOT / "data" / "held_back_alerts.jsonl"
TRUTH = ROOT / "data" / "held_back_truth.csv"
needs_model = pytest.mark.skipif(not MODEL.is_file(), reason="trained model file not on this computer")


def test_threshold_calls_a_likely_enough_attack_a_real_attack():
    assert result_from_probabilities(0.33, 0.40, 0.27).grade == GRADE_BP
    result = result_from_probabilities(0.33, 0.40, 0.27, tp_threshold=0.32)
    assert result.grade == GRADE_TP and result.confidence == 0.33 and result.priority == 33


def test_alert_fields_are_checked():
    AlertIn.model_validate({"incident_id": "x-1", "category": "Malware",
                            "entity_type_shares": {"User": 0.5, "Ip": 0.5}})
    for bad in ({"impacted_share": 1.5}, {"file_count": -1}, {"category_shares": {"<b>": 1.0}}):
        with pytest.raises(ValidationError):
            AlertIn.model_validate({"incident_id": "x-1", "category": "Malware", **bad})


@pytest.fixture(scope="module")
def scorer():
    return ModelScorer(MODEL)


@needs_model
def test_model_scores_a_small_alert(scorer):
    payload = AlertIn.model_validate({"incident_id": "x-1", "category": "InitialAccess"}).model_dump(mode="json")
    result = scorer.score(payload)
    assert abs(sum(result.probabilities.values()) - 1) < 1e-3
    assert 0 <= result.priority <= 100
    assert scorer.info()["is_placeholder"] is False


@needs_model
@pytest.mark.skipif(not (ALERTS.is_file() and TRUTH.is_file()), reason="held-back alerts not exported")
def test_held_back_alerts_score_like_the_notebook(scorer):
    """Same incidents, same pipeline: the site should match notebook 3.0's test results
    (macro-F1 0.759, 81% of real attacks caught), allowing for the smaller sample."""
    from sklearn.metrics import f1_score, recall_score

    with open(TRUTH, encoding="utf-8") as handle:
        truth = {row["incident_id"]: row["true_grade"] for row in csv.DictReader(handle)}
    y_true, y_pred = [], []
    with open(ALERTS, encoding="utf-8") as handle:
        for line in handle:
            payload = AlertIn.model_validate(json.loads(line)).model_dump(mode="json")
            y_true.append(truth[payload["incident_id"]])
            y_pred.append(scorer.score(payload).grade)
    assert f1_score(y_true, y_pred, average="macro") > 0.70
    assert recall_score(y_true, y_pred, labels=[GRADE_TP], average="macro") > 0.75
