"""Export held-back GUIDE test incidents as alerts for the demo.

Reads the test incidents made by notebook 1.0 (data/interim/incidents_test.parquet), takes
a random sample, and writes:

  data/held_back_alerts.jsonl   one alert per line, in the shape the site accepts
                                (replay it with send_alerts.py --file)
  data/held_back_truth.csv      the real grade of each exported incident, kept apart so
                                the site never sees it; used to check the site's figures

The model never saw these incidents: they come from GUIDE_Test.csv. Both files stay
outside Git. Run with the notebook environment (it needs pandas and pyarrow):

  python sender/export_held_back.py --count 500

The "Add 50 test incidents" button on the site draws from a larger file, data/test_pool.jsonl:

  python sender/export_held_back.py --count 5000 --seed 7 --name test_pool
"""
import argparse
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data" / "interim" / "incidents_test.parquet"

COUNTS = {
    "evidence_count": "n_evidence", "alert_count": "n_alerts", "detector_count": "n_detectors",
    "alert_title_count": "n_alert_titles", "category_count": "n_categories",
    "entity_type_count": "n_entity_types", "device_count": "n_devices", "ip_count": "n_ips",
    "account_count": "n_accounts", "file_count": "n_files", "url_count": "n_urls",
    "email_count": "n_emails", "country_count": "n_countries",
}
SHARES = {
    "impacted_share": "share_impacted", "mitre_share": "share_mitre",
    "suspicious_share": "share_suspicious", "malicious_share": "share_malicious",
    "threat_family_share": "share_threat_family",
}


def to_alert(row: pd.Series, cat_cols: list[str], ent_cols: list[str]) -> dict:
    """One incident row from notebook 1.0 as one alert for the site."""
    alert = {
        "incident_id": f"guide-{int(row['OrgId'])}-{int(row['IncidentId'])}",
        "category": row["first_category"],
        "first_seen": row["first_time"].isoformat(),
        "last_seen": row["last_time"].isoformat(),
        "org_id": int(row["OrgId"]),
        "detector_id": int(row["first_detector"]),
        "alert_title_id": int(row["first_alert_title"]),
    }
    alert.update({field: int(row[column]) for field, column in COUNTS.items()})
    alert.update({field: float(row[column]) for field, column in SHARES.items()})
    alert["category_shares"] = {c[4:]: float(row[c]) for c in cat_cols if row[c] > 0}
    alert["entity_type_shares"] = {c[4:]: float(row[c]) for c in ent_cols if row[c] > 0}
    return alert


def main() -> None:
    parser = argparse.ArgumentParser(description="Export held-back test incidents for the demo.")
    parser.add_argument("--count", type=int, default=500, help="how many incidents (default 500)")
    parser.add_argument("--seed", type=int, default=42, help="random seed for the sample")
    parser.add_argument("--name", default="held_back_alerts", help="output file name, without .jsonl")
    args = parser.parse_args()

    incidents = pd.read_parquet(SOURCE)
    sample = incidents.sample(n=min(args.count, len(incidents)), random_state=args.seed)
    cat_cols = [c for c in incidents.columns if c.startswith("cat_")]
    ent_cols = [c for c in incidents.columns if c.startswith("ent_")]

    alerts = [to_alert(row, cat_cols, ent_cols) for _, row in sample.iterrows()]
    out_alerts = ROOT / "data" / f"{args.name}.jsonl"
    out_truth = ROOT / "data" / ("held_back_truth.csv" if args.name == "held_back_alerts" else f"{args.name}_truth.csv")
    with open(out_alerts, "w", encoding="utf-8", newline="\n") as handle:
        for alert in alerts:
            handle.write(json.dumps(alert, separators=(",", ":")) + "\n")

    truth = pd.DataFrame({
        "incident_id": [a["incident_id"] for a in alerts],
        "true_grade": sample["IncidentGrade"].values,
        "test_row": sample.index,
    })
    truth.to_csv(out_truth, index=False)
    print(f"Wrote {len(alerts)} alerts to {out_alerts.relative_to(ROOT)} and their grades to {out_truth.relative_to(ROOT)}")
    print(truth["true_grade"].value_counts(normalize=True).round(3).to_string())


if __name__ == "__main__":
    main()
