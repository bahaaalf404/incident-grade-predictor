# Step-by-step plan

Submission: **27 December 2026, 5:00 pm** (notebook + slides + working app). Presentations: 28 to 30 December, 15 minutes.
First written 17 November 2026; rewritten 9 December 2026 for the final capstone guidelines; notebook layout updated 14 December 2026.

Tick each step when it is done. "You" is the user. "Claude" drafts and explains; you run, adjust and decide.

## What the course asks for

- A complete notebook report (the technical report) that follows the course's section list, well commented. Split into three notebooks in the Cookiecutter Data Science layout (`notebooks/README.md`); whether one combined file is required is to be asked.
- **At least three models**, one of them an **ensemble** and one a **support vector machine**. Each starts as a base version and is improved (GridSearch and other techniques). Compare the best versions and pick one.
- The chosen model deployed as a working, easy-to-use application: this website.
- Slides that tell the same story as the notebook.
- **All data and model code uses the same libraries and style as the course**: pandas, matplotlib/seaborn, scikit-learn (`Pipeline`, `ColumnTransformer`, `GridSearchCV`, `RandomizedSearchCV`), imbalanced-learn, `shap`, `pickle`.

Weekly targets from the instructors: week 1 clean the data and build and tune one model; week 2 the other models and the comparison; week 3 test on unseen data, finish everything, working app.

## Where things stand

- [x] Website written: sign-in with username and password (authenticator step removed 21 Dec), roles, queue, alert detail, overview, "How the model decides", admin pages, syslog listener (UDP and TCP), alert sender
- [x] API tested: 31 automatic tests pass
- [x] Git repository on GitHub (private) since 18 November 2026
- [x] First look at the data for Lightning Talk 2 (in Git history; removed on 14 December 2026, the whole process is redone)
- [x] Cookiecutter Data Science folders and three outline notebooks (14 December 2026)
- [x] Docker removed (9 December 2026). The site runs as one Python program with a SQLite file; the backend serves the built pages.
- [ ] Trained model: **not started**. The site uses stand-in rules and says so on every page.

## Phase 1: run the site on the host computer (Claude, you check)

- [x] 1.1 Git and GitHub CLI, sign in, first push (18 Nov)
- [x] 1.2 Node.js (portable) and the web packages; `frontend/package-lock.json` created (9 Dec)
- [ ] 1.3 `.env` from `.env.example`; build the pages; start the site; you create your admin
- [ ] 1.4 Look at every page. Say what to change: colours, wording, layout
- [x] 1.5 GUIDE dataset in `data/raw/` on the host computer (outside Git)

## Phase 2: data and Model 1 (week 1)

Course references are folders in the course repository.

- [x] 2.1 **Data overview and EDA of the evidence rows** (`1.0-eda-cleaning`): source, format, `.head()`/`.info()`/`.describe()`, distributions
- [x] 2.2 **Cleaning (your decisions)** (`1.0`): rows without a grade, hidden placeholder IDs as missing, duplicates, timestamp, column types, outliers (`05-eda-for-modeling`, `02-python/06-eda-project`)
- [x] 2.3 **Feature engineering part 1: one row per incident** (`1.0`): check one grade per incident (`OrgId` + `IncidentId`); counts of alerts and evidence, category and entity-type shares, first and last time; same steps on the test file; EDA on incidents; insights; save to `data/interim/` (`06-feature-engineering`)
- [x] 2.3b **Feature engineering part 2** (`2.0-preprocessing`): time of day as a cyclical feature, binning, power transforms, how common each scrambled ID is (learned on training data only)
- [x] 2.4 **Split** (`2.0`) the training file by incident into training and validation. `GUIDE_Test.csv` stays untouched as the unseen test set
- [x] 2.5 **Preprocessing pipeline**: scaling, encoding, class imbalance (class weights vs SMOTE), feature selection (`VarianceThreshold`, `SelectKBest`) (`13-gridsearch-pipelines`, `11-imbalanced-data`)
- [x] 2.6 **Model 1: logistic regression** (`3.0-modeling`). Base version first (the baseline), then `GridSearchCV` (`09-logistic-regression`, `10-classification-metrics`). Done: baseline 0.43, tuned 0.74 macro-F1

## Phase 3: Models 2 and 3, comparison (week 2)

- [x] 3.1 **Model 2: SVM.** `LinearSVC` on all incidents, or `SVC` with a kernel on a sample; then GridSearch (`17-svms`)
- [x] 3.2 **Model 3: ensemble.** `RandomForestClassifier`, tuned with `RandomizedSearchCV`; optionally voting or stacking (`15-ensembles-bagging-random-forests`)
- [x] 3.3 **Compare** the best version of each: macro-F1, recall on real attacks, overfitting check. Pick the final model. Chosen: tuned random forest, macro-F1 0.78, real attacks caught 70.5% (validation); with real-attack threshold 0.32: macro-F1 0.759, real attacks caught 81.1%

## Phase 4: final model and the site (week 3)

- [x] 4.1 **Evaluate on the unseen test set**; check the success criteria; table of mistakes in plain words. Done 20 Dec: test macro-F1 0.759, real attacks caught 81.1%, precision 53.5% (threshold 0.32); matches validation
- [x] 4.2 **Explain** the final model: feature importance and SHAP (`16-model-explainability`)
- [x] 4.3 **Save** the model and its preparation steps as one file with `pickle` in `models/` (not committed)
- [x] 4.4 **Export test incidents** to `data/held_back_alerts.jsonl` (not committed) in the shape the site expects
- [x] 4.5 Fix the alert fields in `backend/app/schemas.py`; add the real scorer in `backend/app/scoring.py` (the stand-in banner disappears by itself)
- [x] 4.6 Real factors and scores on "How the model decides"
- [x] 4.7 Replay test incidents: `python sender/send_alerts.py --file data/held_back_alerts.jsonl`. Done 21 Dec: 500 held-back incidents replayed over syslog (TCP)
- [x] 4.8 Check that the site's "model agreed" figure is in line with the notebook's numbers. Done 21 Dec: site grades identical to the notebook for all 500; vs real grades: 77.6% agree, macro-F1 0.766, 87% of real attacks caught, precision 0.53 (notebook test: 0.759, 81%, 0.535)

## Phase 5: finish and harden

- [ ] 5.1 Wording pass: every label readable by a non-IT person
- [ ] 5.2 Security pass: admin pages as an analyst, wrong passwords, expired session, bad syslog messages
- [ ] 5.3 Update tests for the real model
- [ ] 5.4 Remote access for the demo: the site reachable from the presentation laptop through a private remote-access tool, never the open internet; firewall allows the web port only from that tool
- [ ] 5.5 Secrets check of the whole Git history; you approve; make the repository **public**
- [ ] 5.6 README: final numbers and two screenshots

## Phase 6: hand-in and presentation

- [ ] 6.1 Notebook complete: every section of the course guideline, comments, runs end to end
- [ ] 6.2 Slides: introduction, problem, data, EDA, approach, one slide per model (best version vs base), comparison, conclusion
- [ ] 6.3 Record a backup video of the demo
- [ ] 6.4 Full rehearsal from the presentation laptop
- [ ] 6.5 Submit by 27 December, 5:00 pm
- [ ] 6.6 Demo script: reset demo data, start sender, open top alert, record verdict, show overview

## If time runs short, cut in this order

The models, the notebook, the queue, sign-in and the sender are never cut.

1. Activity log page (the log is still recorded)
2. Charts on the Overview page (plain counts stay)
3. TCP syslog (UDP stays)
4. Reset-demo-data button (a command does it instead)
5. ~~Authenticator step~~: removed on 21 December at your request

## Decisions used so far (say if any should change)

| Decision | Value |
|---|---|
| One queue item | One GUIDE incident (a group of related alerts) |
| Word on the site | "Alert" |
| Grades | Real attack (TruePositive), Harmless (BenignPositive), False alarm (FalsePositive) |
| Models | Logistic regression, SVM, random forest (course libraries only) |
| Unseen test data | `GUIDE_Test.csv` |
| Lockout | 15 minutes after 5 wrong attempts |
| Idle sign-out | 15 minutes |
| Model file | Kept out of the repository |
| Where the site runs | One host computer, reached from the presentation laptop through a private remote-access tool |
| Database | SQLite |
| Design | Proposed colours used directly; no Figma step |

## Not checked yet

- How the pages look on a projector
- The site reached from another device through the remote-access tool
