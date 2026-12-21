"""Turn one incoming alert into the row the trained model expects.

This repeats, for a single incident, what the notebooks do to the whole dataset:
  - notebook 1.0 makes one row per incident (counts, shares, first alert);
  - notebook 2.0 (add_features) adds hour and weekday as sine/cosine, groups the number
    of alerts into bins, and replaces counts and duration by log(1 + x).
If those notebooks change, this file must change with them. tests/test_model_scorer.py
checks that both give the same predictions.
"""
import math
from datetime import UTC, datetime

COUNT_FIELDS = {
    "n_evidence": "evidence_count",
    "n_alerts": "alert_count",
    "n_detectors": "detector_count",
    "n_alert_titles": "alert_title_count",
    "n_categories": "category_count",
    "n_entity_types": "entity_type_count",
    "n_devices": "device_count",
    "n_ips": "ip_count",
    "n_accounts": "account_count",
    "n_files": "file_count",
    "n_urls": "url_count",
    "n_emails": "email_count",
    "n_countries": "country_count",
}

SHARE_FIELDS = {
    "share_impacted": "impacted_share",
    "share_mitre": "mitre_share",
    "share_suspicious": "suspicious_share",
    "share_malicious": "malicious_share",
    "share_threat_family": "threat_family_share",
}

# Used for a code the alert does not give: never seen in training, so the model
# treats it like any new detector or alert title (the average of the training data).
UNKNOWN_CODE = -1


def _utc(value) -> datetime | None:
    if value is None:
        return None
    moment = datetime.fromisoformat(value) if isinstance(value, str) else value
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def alerts_bin(alert_count: int) -> str:
    """Same groups as pd.cut(bins=[0, 1, 5, inf]) in notebook 2.0."""
    if alert_count <= 1:
        return "one"
    if alert_count <= 5:
        return "two_to_five"
    return "six_plus"


def model_row(payload: dict, columns: list[str]) -> dict:
    """Values for every column the model was trained on, in the notebooks' form."""
    row: dict = {name: 0.0 for name in columns}

    for column, field in COUNT_FIELDS.items():
        row[column] = math.log1p(int(payload.get(field) or 0))
    for column, field in SHARE_FIELDS.items():
        row[column] = float(payload.get(field) or 0.0)

    first = _utc(payload.get("first_seen")) or datetime.now(UTC)
    last = _utc(payload.get("last_seen")) or first
    duration_min = max((last - first).total_seconds() / 60, 0.0)
    row["duration_min"] = math.log1p(duration_min)
    row["hour_sin"] = math.sin(2 * math.pi * first.hour / 24)
    row["hour_cos"] = math.cos(2 * math.pi * first.hour / 24)
    row["day_sin"] = math.sin(2 * math.pi * first.weekday() / 7)
    row["day_cos"] = math.cos(2 * math.pi * first.weekday() / 7)

    row["alerts_bin"] = alerts_bin(int(payload.get("alert_count") or 1))
    row["first_category"] = str(payload.get("category", ""))
    detector = payload.get("detector_id")
    title = payload.get("alert_title_id")
    row["first_detector"] = UNKNOWN_CODE if detector is None else int(detector)
    row["first_alert_title"] = UNKNOWN_CODE if title is None else int(title)

    category_shares = payload.get("category_shares") or {row["first_category"]: 1.0}
    for name, share in category_shares.items():
        if f"cat_{name}" in row:
            row[f"cat_{name}"] = float(share)
    for name, share in (payload.get("entity_type_shares") or {}).items():
        if f"ent_{name}" in row:
            row[f"ent_{name}"] = float(share)

    # Only the columns the model knows, in its order.
    return {name: row[name] for name in columns}
