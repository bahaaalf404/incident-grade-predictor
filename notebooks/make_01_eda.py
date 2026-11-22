"""Builds notebooks/01_eda.ipynb (Lightning Talk 2 EDA). Run: python make_01_eda.py"""
import nbformat as nbf

cells = []
md = lambda s: cells.append(nbf.v4.new_markdown_cell(s.strip()))
code = lambda s: cells.append(nbf.v4.new_code_cell(s.strip()))

md(r"""
# Incident Grade Predictor: Exploratory Data Analysis (Lightning Talk 2)

**Data:** Microsoft GUIDE, real security incidents from Microsoft Defender XDR customers.
Source: [Kaggle: Microsoft Security Incident Prediction](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction) · paper: arXiv 2407.09017 · licence CDLA-Permissive-2.0.

## Updated problem statement
Security analysts (SOC teams) get more incidents than they can investigate, and most of them turn out **not** to be real attacks.
Using **707,108 incidents already graded by SOC teams in 5,340 organisations**, predict each new incident's grade:
**Real attack** (TruePositive), **Harmless** (BenignPositive) or **False alarm** (FalsePositive), so the analyst's queue shows the likely real attacks first.

**Success:** a clearly higher macro-F1 than always guessing the most common grade, with high recall on real attacks (missing a real attack is the costliest mistake).

**Unit of analysis:** one row per **incident** (`OrgId` + `IncidentId`), because that is what an analyst works on and what the website's queue shows. The raw file has one row per piece of *evidence* (an IP, a user, a file...) inside an alert.
""")

code(r"""
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.csv as pv
import pyarrow.parquet as pq
import matplotlib.pyplot as plt
import seaborn as sns
from matplotlib.colors import LinearSegmentedColormap
from scipy.stats.contingency import association

DATA = Path("../data")            # git-ignored: put archive.zip from Kaggle here
FIGS = Path("figures"); FIGS.mkdir(exist_ok=True)
ZIP = DATA / "archive.zip"
TRAIN_PARQUET = DATA / "guide_train.parquet"

pd.set_option("display.max_columns", 60, "display.width", 160)

# Website palette (same colours as the site)
NAVY, TEAL, INK2, GRID = "#14213D", "#0B7285", "#5B6472", "#E3E8EF"
GRADE_ORDER = ["TruePositive", "FalsePositive", "BenignPositive"]
GRADE_NAME = {"TruePositive": "Real attack", "BenignPositive": "Harmless", "FalsePositive": "False alarm"}
GRADE_COLOR = {"TruePositive": "#B42318", "FalsePositive": "#5B6472", "BenignPositive": "#18794E"}
DIVERGE = LinearSegmentedColormap.from_list("div", ["#B35806", "#F1F1F1", "#2166AC"])

plt.rcParams.update({
    "figure.dpi": 110, "savefig.dpi": 160, "savefig.bbox": "tight",
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.edgecolor": "#B8C0CC", "axes.labelcolor": NAVY, "axes.titlecolor": NAVY,
    "axes.titleweight": "bold", "axes.titlesize": 13, "axes.titlelocation": "left",
    "xtick.color": INK2, "ytick.color": INK2, "axes.grid": True, "grid.color": GRID,
    "grid.linewidth": 0.8, "axes.axisbelow": True, "font.size": 11,
})
""")

md(r"""
## Load the data
The training file is 2.4 GB of CSV inside the zip. The first run converts it to Parquet (about 30 s) so later runs load in seconds.
""")

code(r"""
if not TRAIN_PARQUET.exists():
    with zipfile.ZipFile(ZIP) as z:
        pq.write_table(pv.read_csv(z.open("GUIDE_Train.csv")), TRAIN_PARQUET)

raw = pd.read_parquet(TRAIN_PARQUET)
raw["Timestamp"] = pd.to_datetime(raw["Timestamp"], utc=True)
# Cleaning step: the CSV writes missing text as an empty string, so turn "" into a real missing value
for c in raw.select_dtypes(include=["object", "string"]).columns:
    raw[c] = raw[c].mask(raw[c].eq(""))
print(f"{raw.shape[0]:,} evidence rows x {raw.shape[1]} columns, "
      f"{raw.Timestamp.min():%Y-%m-%d} to {raw.Timestamp.max():%Y-%m-%d}")
raw.head(3)
""")

md(r"""
## Data dictionary (short)
| Column(s) | What it is |
|---|---|
| `Id`, `AlertId`, `IncidentId`, `OrgId` | Row, alert, incident and organisation keys |
| `IncidentGrade` | **Target**: the SOC's verdict on the whole incident |
| `Timestamp` | When the alert was raised (UTC; Microsoft added noise to it) |
| `DetectorId`, `AlertTitle` | Which detection rule fired (hashed IDs) |
| `Category`, `MitreTechniques` | Attack stage (e.g. InitialAccess) and MITRE ATT&CK technique codes |
| `EntityType`, `EvidenceRole` | What the evidence is (IP, user, file, mail...) and whether it was *Impacted* or just *Related* |
| `SuspicionLevel`, `LastVerdict`, `ThreatFamily` | Defender's own opinion about the evidence |
| `ActionGrouped`, `ActionGranular` | Response action taken (e.g. ContainAccount) |
| `DeviceId` ... `City` | 27 hashed identifiers of the device, file, IP, URL, account, mail, app, registry, OS and location |
""")

md(r"""
## 1. Target: what is it, is it categorical, is it balanced?
`IncidentGrade` is the grade a SOC analyst gave the incident after investigating it. It is **categorical with 3 classes**, so this is **multi-class classification**.
* **Real attack (TruePositive):** malicious activity.
* **Harmless (BenignPositive):** the activity really happened but was allowed (e.g. an admin tool, a security test).
* **False alarm (FalsePositive):** the detector was wrong.
""")

code(r"""
KEY = ["OrgId", "IncidentId"]
n_null_grade = raw.IncidentGrade.isna().sum()
print(f"Rows without a grade: {n_null_grade:,} ({n_null_grade / len(raw):.2%}) -> dropped")
raw = raw[raw.IncidentGrade.notna()].copy()

# IncidentId is only unique inside an organisation, so an incident = OrgId + IncidentId
grades_per_incident = raw.groupby(KEY).IncidentGrade.nunique()
print(f"Incidents (OrgId + IncidentId): {len(grades_per_incident):,}  "
      f"(IncidentId alone would give {raw.IncidentId.nunique():,})")
print(f"Incidents with more than one grade: {(grades_per_incident > 1).sum()}")

inc_grade = raw.groupby(KEY).IncidentGrade.first()
target = pd.DataFrame({
    "evidence rows %": raw.IncidentGrade.value_counts(normalize=True).mul(100).round(1),
    "incidents": inc_grade.value_counts(),
    "incidents %": inc_grade.value_counts(normalize=True).mul(100).round(1),
}).loc[GRADE_ORDER].rename(index=GRADE_NAME)
target
""")

code(r"""
counts = inc_grade.value_counts().loc[GRADE_ORDER]
fig, ax = plt.subplots(figsize=(8, 2.8))
y = np.arange(len(counts))[::-1]
ax.barh(y, counts.values, color=[GRADE_COLOR[g] for g in counts.index], height=0.6)
for yi, (g, v) in zip(y, counts.items()):
    ax.text(v + counts.max() * 0.01, yi, f"{v:,}  ({v / counts.sum():.0%})", va="center", color=NAVY)
ax.set_yticks(y, [GRADE_NAME[g] for g in counts.index])
ax.set_xlim(0, counts.max() * 1.25); ax.grid(axis="y", visible=False)
ax.xaxis.set_major_formatter(lambda x, _: f"{x:,.0f}")
ax.set_xlabel("Incidents"); ax.set_title("Grade of each incident (training set)")
fig.savefig(FIGS / "target_distribution.png"); plt.show()
""")

code(r"""
# The held-back test file (with labels) is used only at the very end, to check the model
with zipfile.ZipFile(ZIP) as z:
    test = pv.read_csv(z.open("GUIDE_Test.csv"),
                       convert_options=pv.ConvertOptions(include_columns=KEY + ["IncidentGrade"])).to_pandas()
test_inc = test.groupby(KEY).IncidentGrade.first()
test_inc = test_inc[test_inc.ne("") & test_inc.notna()]
print(f"Test set: {len(test):,} evidence rows, {len(test_inc):,} graded incidents")
(test_inc.value_counts(normalize=True).mul(100).round(1).loc[GRADE_ORDER].rename(index=GRADE_NAME))
""")

md(r"""
**Takeaway:** the classes are **moderately imbalanced, not severely**: the smallest class still has hundreds of thousands of incidents, and the test set has the same mix.
No resampling is needed; use stratified splits and class weights, and judge the model with macro-F1 (each class counts equally) rather than accuracy.
""")

md(r"""
## 2. What types of features do we have?
Every identifier in GUIDE was hashed and replaced by a random number. They **look numeric but are categorical**: `City = 10630` is a label, not a quantity. So the raw file has **no true numerical features**. Numbers (counts, durations, shares) are created when we roll the evidence up to one row per incident (section 5).
""")

code(r"""
KEYS = ["Id", "OrgId", "IncidentId", "AlertId"]
TEXT_CATS = ["Category", "MitreTechniques", "EntityType", "EvidenceRole", "SuspicionLevel", "LastVerdict",
             "ThreatFamily", "ActionGrouped", "ActionGranular", "AntispamDirection", "Roles", "ResourceType"]
HASHED_CATS = ["DetectorId", "AlertTitle", "DeviceId", "Sha256", "IpAddress", "Url", "AccountSid", "AccountUpn",
               "AccountObjectId", "AccountName", "DeviceName", "NetworkMessageId", "EmailClusterId", "RegistryKey",
               "RegistryValueName", "RegistryValueData", "ApplicationId", "ApplicationName", "OAuthApplicationId",
               "FileName", "FolderPath", "ResourceIdName", "OSFamily", "OSVersion", "CountryCode", "State", "City"]
groups = {"Keys (row / alert / incident / org IDs)": KEYS, "Target": ["IncidentGrade"], "Date-time": ["Timestamp"],
          "Categorical: text labels": TEXT_CATS, "Categorical: hashed IDs stored as numbers": HASHED_CATS,
          "Numerical (true quantities)": []}
assert sum(map(len, groups.values())) == raw.shape[1]
pd.DataFrame({"columns": [len(v) for v in groups.values()]}, index=groups.keys())
""")

md(r"""
## 3. Unique values of each categorical feature, and their percentages
""")

code(r"""
def top_values(s, n=6):
    vc = s.fillna("(empty)").value_counts(normalize=True).head(n).mul(100)
    return ", ".join(f"{k} {v:.1f}%" for k, v in vc.items())

text_summary = pd.DataFrame({
    "unique values": [raw[c].nunique() for c in TEXT_CATS],
    "top values (% of evidence rows)": [top_values(raw[c]) for c in TEXT_CATS],
}, index=TEXT_CATS)
with pd.option_context("display.max_colwidth", 140):
    display(text_summary)
""")

code(r"""
# MitreTechniques holds several codes per row ("T1078;T1110"): count each technique separately
mitre = raw.MitreTechniques.dropna().str.split(";").explode()
print(f"{mitre.nunique()} distinct MITRE techniques; rows with any technique: {raw.MitreTechniques.notna().mean():.1%}")
mitre.value_counts(normalize=True).head(8).mul(100).round(1).rename("% of technique mentions")
""")

code(r"""
# Category (attack stage) is the most readable feature: how does each stage split by grade?
top_cats = raw.drop_duplicates(KEY + ["AlertId"]).Category.value_counts().head(8).index
inc_cat = raw[raw.Category.isin(top_cats)].drop_duplicates(KEY + ["AlertId"])
mix = pd.crosstab(inc_cat.Category, inc_cat.IncidentGrade, normalize="index")[GRADE_ORDER].loc[top_cats[::-1]]

fig, ax = plt.subplots(figsize=(9, 4.2))
left = np.zeros(len(mix))
for g in GRADE_ORDER:
    ax.barh(mix.index, mix[g], left=left, color=GRADE_COLOR[g], label=GRADE_NAME[g], height=0.65,
            edgecolor="white", linewidth=2)
    for i, (l, v) in enumerate(zip(left, mix[g])):
        if v > 0.08:
            ax.text(l + v / 2, i, f"{v:.0%}", ha="center", va="center", color="white", fontsize=10)
    left += mix[g].values
ax.set_xlim(0, 1); ax.xaxis.set_major_formatter(lambda x, _: f"{x:.0%}"); ax.grid(False)
ax.legend(ncols=3, loc="lower left", bbox_to_anchor=(0, 1.0), frameon=False)
ax.set_title("Grade mix of alerts by attack stage (8 most common stages)", pad=28)
fig.savefig(FIGS / "category_by_grade.png"); plt.show()
""")

code(r"""
# Hashed IDs: how many distinct values, and how often is the single most common value used?
hashed_summary = pd.DataFrame({
    "unique values": [raw[c].nunique() for c in HASHED_CATS],
    "most common value": [int(raw[c].mode().iloc[0]) for c in HASHED_CATS],
    "% rows with that value": [raw[c].value_counts(normalize=True).iloc[0] * 100 for c in HASHED_CATS],
}, index=HASHED_CATS).round(2)
hashed_summary
""")

md(r"""
## 4. How many null values does each feature have?
Two kinds of "missing":
1. **Real nulls** (empty cells) in the text columns.
2. **Hidden nulls:** the hashed ID columns show 0 nulls, but one value fills most rows (e.g. `DeviceId 98799` in 96% of rows, also on *User* and *Mail* evidence that cannot have a device). That value is the hash of "nothing", so it is treated as missing.

The evidence row only describes one kind of thing (an IP *or* a user *or* a file), so most of these columns are empty by design, not by error.
""")

code(r"""
PLACEHOLDER = {c: raw[c].mode().iloc[0] for c in HASHED_CATS if c not in ("DetectorId", "AlertTitle", "EmailClusterId")}
missing = pd.DataFrame({
    "real nulls %": raw.isna().mean() * 100,
    "hidden nulls (placeholder) %": pd.Series({c: (raw[c] == v).mean() * 100 for c, v in PLACEHOLDER.items()}),
}).fillna(0)
missing["total missing %"] = missing.sum(axis=1)
missing = missing.sort_values("total missing %", ascending=False).round(2)
missing[missing["total missing %"] > 0]
""")

code(r"""
m = missing[missing["total missing %"] > 0].iloc[::-1]
fig, ax = plt.subplots(figsize=(9, 9))
ax.barh(m.index, m["real nulls %"], color=NAVY, label="Empty cell", height=0.7)
ax.barh(m.index, m["hidden nulls (placeholder) %"], left=m["real nulls %"], color=TEAL,
        label="Placeholder ID (hidden null)", height=0.7)
ax.set_xlim(0, 100); ax.xaxis.set_major_formatter(lambda x, _: f"{x:.0f}%"); ax.grid(axis="y", visible=False)
ax.legend(ncols=2, loc="lower left", bbox_to_anchor=(0, 1.0), frameon=False)
ax.set_title("Share of evidence rows with no value, per column", pad=28)
fig.savefig(FIGS / "missing_values.png"); plt.show()
""")

md(r"""
**Plan for missing values:** drop columns over ~97% empty as single columns (keep them only as yes/no flags at incident level, e.g. "a response action was taken"), keep the placeholder as its own "none" category, and turn the rest into counts per incident.
""")

md(r"""
## 5. One row per incident (first engineered features)
The model and the website work per incident, so the evidence rows are rolled up. Each new column is a **number** we can correlate and check for outliers.
""")

code(r"""
r = raw
flags = pd.DataFrame({
    "n_impacted": r.EvidenceRole.eq("Impacted"),
    "n_with_mitre": r.MitreTechniques.notna(),
    "n_verdict_malicious": r.LastVerdict.eq("Malicious"),
    "n_verdict_suspicious": r.LastVerdict.eq("Suspicious"),
    "n_verdict_clean": r.LastVerdict.eq("NoThreatsFound"),
    "n_threat_family": r.ThreatFamily.notna(),
    "n_action_taken": r.ActionGrouped.notna(),
    "n_real_device": r.DeviceId.ne(PLACEHOLDER["DeviceId"]),
    "n_real_ip": r.IpAddress.ne(PLACEHOLDER["IpAddress"]),
    "n_real_user": r.AccountUpn.ne(PLACEHOLDER["AccountUpn"]),
    "n_real_file": r.Sha256.ne(PLACEHOLDER["Sha256"]),
    "n_real_url": r.Url.ne(PLACEHOLDER["Url"]),
    "n_real_email": r.NetworkMessageId.ne(PLACEHOLDER["NetworkMessageId"]),
}).astype("int32")
flags[KEY] = r[KEY]

g = r.groupby(KEY, sort=False)
inc = g.agg(grade=("IncidentGrade", "first"), n_evidence=("Id", "size"), n_alerts=("AlertId", "nunique"),
            n_detectors=("DetectorId", "nunique"), n_categories=("Category", "nunique"),
            n_entity_types=("EntityType", "nunique"), first_seen=("Timestamp", "min"),
            last_seen=("Timestamp", "max"), first_category=("Category", "first"))
inc = inc.join(flags.groupby(KEY, sort=False).sum())
inc["duration_hours"] = (inc.last_seen - inc.first_seen).dt.total_seconds() / 3600
inc["share_impacted"] = inc.n_impacted / inc.n_evidence
inc["first_hour_utc"] = inc.first_seen.dt.hour
inc["org_incidents"] = inc.groupby(level="OrgId").n_evidence.transform("size")   # size of the organisation's history
inc = inc.drop(columns=["first_seen", "last_seen", "n_impacted"]).reset_index()
NUM = [c for c in inc.columns if c not in KEY + ["grade", "first_category"]]
print(f"{len(inc):,} incidents x {len(NUM)} numerical features")
inc[NUM].describe(percentiles=[.5, .9, .99]).T.round(2)
""")

md(r"""
## 6. Which features are most correlated with the target, and with each other?
* **Categorical vs target:** Cramér's V (0 = no link, 1 = the feature decides the grade). Measured per alert.
* **Numerical (incident) vs target:** Spearman correlation with each grade (one grade vs the rest), because the counts are very skewed.
* **Feature vs feature:** Spearman correlation between the incident features.
""")

code(r"""
alerts = raw.drop_duplicates(KEY + ["AlertId"])   # one row per alert, so big incidents don't dominate
def cramers_v(col, df):
    return association(pd.crosstab(df[col].fillna("(empty)"), df.IncidentGrade).values, method="cramer")

cv_cols = ["DetectorId", "AlertTitle", "OrgId"] + [c for c in TEXT_CATS if c != "ActionGranular"]
cv = pd.Series({c: cramers_v(c, alerts) for c in cv_cols}).sort_values()
fig, ax = plt.subplots(figsize=(8, 5))
ax.barh(cv.index, cv.values, color=TEAL, height=0.65)
for i, v in enumerate(cv.values):
    ax.text(v + 0.01, i, f"{v:.2f}", va="center", color=NAVY, fontsize=10)
ax.set_xlim(0, 1); ax.grid(axis="y", visible=False)
ax.set_title("Link between each categorical feature and the grade (Cramér's V)")
fig.savefig(FIGS / "cramers_v.png"); plt.show()
print("Note: DetectorId, AlertTitle and OrgId have thousands of values, which inflates Cramér's V;"
      " they still need care (target encoding, grouping rare values).")
""")

code(r"""
onehot = pd.get_dummies(inc.grade)[GRADE_ORDER].astype(int)
corr_t = pd.DataFrame({GRADE_NAME[gr]: inc[NUM].corrwith(onehot[gr], method="spearman") for gr in GRADE_ORDER})
corr_t = corr_t.reindex(corr_t["Real attack"].abs().sort_values(ascending=False).index)

fig, ax = plt.subplots(figsize=(6.5, 7))
sns.heatmap(corr_t, cmap=DIVERGE, vmin=-0.6, vmax=0.6, annot=True, fmt=".2f", linewidths=2, linecolor="white",
            cbar_kws={"label": "Spearman correlation", "shrink": 0.6}, ax=ax, annot_kws={"fontsize": 9})
ax.set_title("Incident features vs each grade"); ax.tick_params(length=0)
fig.savefig(FIGS / "corr_with_target.png"); plt.show()
""")

code(r"""
corr_f = inc[NUM].corr(method="spearman")
fig, ax = plt.subplots(figsize=(10, 8.5))
sns.heatmap(corr_f, cmap=DIVERGE, vmin=-1, vmax=1, mask=np.triu(np.ones_like(corr_f, bool)), linewidths=1,
            linecolor="white", cbar_kws={"label": "Spearman correlation", "shrink": 0.6}, ax=ax)
ax.set_title("Correlation between incident features"); ax.tick_params(length=0)
fig.savefig(FIGS / "corr_between_features.png"); plt.show()

pairs = corr_f.where(np.triu(np.ones_like(corr_f, bool), k=1)).stack().rename("rho")
pairs.reindex(pairs.abs().sort_values(ascending=False).index).head(8).round(2)
""")

md(r"""
**Takeaways on correlation**
* The strongest links to the grade are **categorical**: the organisation (`OrgId`), the detection rule (`AlertTitle`, `DetectorId`), the attack stage (`Category`) and the MITRE technique. E.g. *InitialAccess* alerts are mostly real attacks, *Impact* and *CommandAndControl* alerts are mostly harmless.
* The incident **counts** are only weakly linked to the grade on their own (|ρ| ≤ 0.24). False alarms tend to involve fewer impacted users, URLs and devices. They will help in combination, not alone.
* Some features repeat each other: `n_alerts` and `duration_hours` (a one-alert incident always lasts 0 h), suspicious verdicts and real devices (0.83). Keep one of each pair for a linear model; trees cope.
* The high values for `OrgId` and `AlertTitle` are partly because they have thousands of values. Use them carefully (target encoding inside cross-validation) to avoid overfitting.
""")

md(r"""
## 7. Are there outliers?
The raw file has no true numbers, so outliers are checked on the incident features. Counts per incident are heavily right-skewed: most incidents are tiny, a few are huge.
""")

code(r"""
def iqr_outlier_share(s):
    # Counts are very skewed (most incidents have 1 alert), so the IQR rule is applied on log(1 + x)
    l = np.log1p(s.clip(lower=0)); q1, q3 = l.quantile([.25, .75]); hi = q3 + 1.5 * (q3 - q1)
    return (l > hi).mean() * 100, np.expm1(hi)

out = pd.DataFrame({c: dict(zip(["% outliers (IQR on log scale)", "upper fence"], iqr_outlier_share(inc[c])),
                            median=inc[c].median(), p99=inc[c].quantile(.99), max=inc[c].max())
                    for c in ["n_evidence", "n_alerts", "n_detectors", "n_entity_types", "duration_hours", "org_incidents"]}).T
out.round(2)
""")

code(r"""
print(f"Incidents with a single alert: {(inc.n_alerts == 1).mean():.0%}")
fig, ax = plt.subplots(figsize=(8, 4))
data = [inc.loc[inc.grade == gr, "n_evidence"] for gr in GRADE_ORDER]
bp = ax.boxplot(data, orientation="horizontal", patch_artist=True, widths=0.55,
                flierprops=dict(marker="o", markersize=2, alpha=0.15, markeredgecolor=INK2),
                medianprops=dict(color=NAVY, linewidth=2))
for patch, gr in zip(bp["boxes"], GRADE_ORDER):
    patch.set_facecolor(GRADE_COLOR[gr]); patch.set_edgecolor(GRADE_COLOR[gr]); patch.set_alpha(0.85)
ax.set_xscale("log"); ax.set_yticks([1, 2, 3], [GRADE_NAME[gr] for gr in GRADE_ORDER]); ax.invert_yaxis()
ax.xaxis.set_major_formatter(lambda x, _: f"{x:,.0f}"); ax.grid(axis="y", visible=False)
ax.set_xlabel("Evidence rows per incident (log scale)")
ax.set_title("Outliers: most incidents are small, a few have thousands of evidence rows")
fig.savefig(FIGS / "outliers.png"); plt.show()
""")

md(r"""
**Takeaway:** the median incident has 1 alert and 4 pieces of evidence, but the largest has thousands. The outliers are **real** (large multi-stage incidents, long campaigns), not data errors, so they are kept. Tree models (LightGBM/XGBoost) are not bothered by them; for any linear baseline use `log1p` of the counts or cap at the 99th percentile.
""")

md(r"""
## 8. Feature engineering: what else can be built?
Already built above (section 5): evidence/alert/detector/category counts, duration, share of impacted evidence, Defender verdict counts, response-action flag, counts of real devices/IPs/users/files/URLs/emails, first hour, organisation history size.

Next ideas:
* **Detector track record:** how often each `DetectorId` / `AlertTitle` was a real attack in the *training* folds (target encoding inside cross-validation, to avoid leakage).
* **Organisation habits:** each organisation's past share of false alarms (some SOCs grade differently).
* **MITRE techniques:** one-hot of the ~30 most common techniques, plus number of distinct techniques and tactics.
* **Attack-stage mix:** share of the incident's alerts per `Category`; number of stages (more stages often = a real kill chain).
* **Time features:** weekday, night vs office hours, alerts per hour (burstiness), time between first and second alert.
* **Repeat entities:** has this device / user / IP been in an earlier incident in the same organisation?
""")

md(r"""
## 9. How will the model be evaluated?
""")

code(r"""
share = inc.grade.value_counts(normalize=True)
majority = share.idxmax()
f1_majority = 2 * share[majority] / (share[majority] + 1)
print(f"Baseline 'always guess {GRADE_NAME[majority]}': accuracy {share[majority]:.1%}, "
      f"macro-F1 {f1_majority / 3:.3f}, recall on real attacks 0%")
""")

md(r"""
| Metric | Why it matters for a SOC |
|---|---|
| **Recall on Real attack** (main) | A real attack graded as harmless is never investigated: the costliest mistake |
| **Macro-F1** (main, also used by the GUIDE paper) | Treats the three grades equally despite the imbalance |
| Precision on Real attack | Each wrong "real attack" wastes analyst time |
| Confusion matrix | Shows *which* mistakes happen (e.g. False alarm vs Harmless confusion is cheap) |

Validation: stratified train/validation split **grouped by incident**, then one final check on the labelled `GUIDE_Test.csv` (236k incidents) that the model never sees during training.
""")

md(r"""
## 10. Limitations
* **Hashed and noised data:** IDs are random numbers and timestamps were noised for privacy, so we cannot read the actual IP, user or file, only whether they repeat.
* **Microsoft customers only:** all incidents come from Defender XDR; other security tools (and other SOCs' grading habits) may behave differently.
* **Labels are human judgements:** different SOC teams grade differently, and some grades are wrong.
* **Dated:** Nov 2023 to Jun 2024; attacks and detectors change.
* **Sparse:** most columns are empty for most rows (section 4).
* **Messy values:** some text columns contain stray hashed tokens (e.g. `DomainPII_...` in `LastVerdict` and `AntispamDirection`) that need cleaning.
* **Not a log stream:** these are Defender incident records, not raw syslog; the website replays held-back GUIDE alerts to imitate a live feed.
""")

md(r"""
## 11. Final output: how will people use it?
**The Incident Grade Predictor website.** Alerts arrive over syslog, the model grades each incident as **Real attack / Harmless / False alarm** with a confidence %, and the queue shows the most likely real attacks first.
An analyst opens an incident, records their own verdict, and the site tracks how often the model was right. A "How the model decides" page shows the most important factors in plain words.
""")

nb = nbf.v4.new_notebook(cells=cells, metadata={"kernelspec": {
    "name": "incident-grade-predictor-nb", "display_name": "Python (incident-grade-predictor notebooks)", "language": "python"}})
nbf.write(nb, "01_eda.ipynb")
print("wrote 01_eda.ipynb with", len(cells), "cells")
