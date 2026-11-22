# Step-by-step plan

Presentation day: **25 December 2026**. Written 17 November 2026.

Tick each step when it is done. "You" is the user. "Claude" drafts and explains; you run, adjust and decide.

## Where things stand

- [x] Project folder created (17 Nov 2026)
- [x] Python environment kept in `C:\Developer\envs\incident-grade-predictor` (run tests with `C:\Developer\envs\incident-grade-predictor\Scripts\python -m pytest` from `backend`).
- [x] First version of the site written: sign-in with authenticator step, roles, queue, alert detail, overview, "How the model decides", admin pages, syslog listener (UDP and TCP), alert sender
- [x] API tested: 31 automatic tests pass
- [x] Pages tried in a browser against the running API: sign-in, queue, alert, verdict, overview, connector, activity log, creating a user
- [ ] Trained model: **not started**. The site uses stand-in rules and says so on every page.
- [ ] Docker build: **not run yet** (Docker is not installed on the PC)
- [x] Git repository: created and pushed to a **private** GitHub repository (18 Nov 2026)
- [ ] Figma mock-ups: skipped for now; the site uses the proposed colours. Decide in step 2.4 whether you still want them.

## Phase 1: set up the PC (you, about 1 hour) — by 19 Nov

- [x] 1.1 Install Git (done 18 Nov: portable Git in `C:\Developer\tools\git`, because the normal installer needs admin rights)
- [x] 1.2 Install GitHub CLI: `winget install --id GitHub.cli -e` (done 18 Nov)
- [x] 1.3 Sign in to GitHub: `gh auth login` (done 18 Nov; commits use the GitHub "noreply" email)
- [ ] 1.4 Install Docker Desktop: `winget install --id Docker.DockerDesktop -e`, then restart when it asks
- [ ] 1.5 Copy `archive.zip` (GUIDE, 514 MB) from the laptop to a datasets folder on the PC (outside this repository), or download it again from Kaggle
- [ ] 1.6 Tell Claude when 1.1 to 1.5 are done

## Phase 2: first run and repository (Claude with you, about 2 hours) — by 22 Nov

- [ ] 2.1 Copy `.env.example` to `.env`; fill in `APP_SECRET_KEY` and `POSTGRES_PASSWORD`
- [ ] 2.2 `docker compose up --build -d`; fix anything the first Docker build shows
- [ ] 2.3 Create your admin: `docker compose exec api python -m app.cli create-admin`; sign in at http://localhost:8080 and add your authenticator app
- [ ] 2.4 Look at every page. Say what to change: colours, wording, layout. Decide: Figma mock-ups or adjust the site directly
- [x] 2.5 (done 18 Nov, ahead of 2.1–2.4) Claude: `git init`, first commit (`.gitignore` and README are already in place), create the **private** repository `incident-grade-predictor` under your GitHub account, push. No Claude attribution.
- [ ] 2.6 Commit `frontend/package-lock.json` after the first `npm install`

## Phase 3: the model (you run, Claude drafts, about 14 hours) — 23 Nov to 6 Dec

- [x] 3.1 **First look.** Load a sample of `GUIDE_Train.csv`. Check columns, share of each grade. Verify two open questions: does `GUIDE_Test.csv` have `IncidentGrade`, and does every row of an incident carry the same grade? Done in `notebooks/01_eda.ipynb`: yes, the test file has grades; yes, one grade per incident (an incident is `OrgId` + `IncidentId`).
- [ ] 3.2 **Cleaning (your decisions).** Missing values, rows without a grade, duplicates, timestamps, column types
- [ ] 3.3 **One row per incident.** Counts of alerts and evidence, categories, entity types, detectors, time of day, how common each scrambled ID is in the training data
- [ ] 3.4 **Split by incident** into training, checking and held-back. The held-back part is the only source of demo alerts
- [ ] 3.5 **Baseline.** A simple model (for example logistic regression) so there is a number to beat
- [ ] 3.6 **LightGBM or XGBoost.** Tune to favour catching real attacks
- [ ] 3.7 **Evaluate.** Macro-F1, recall on real attacks, table of mistakes in plain words
- [ ] 3.8 **Most important factors** for the "How the model decides" page
- [ ] 3.9 **Save** the model and its preparation steps as one file in `models/` (not committed)
- [ ] 3.10 **Export the held-back alerts** to `data/held_back_alerts.jsonl` (not committed) in the shape the site expects

## Phase 4: connect the model to the site (Claude, you review, about 4 hours) — 7 to 13 Dec

- [ ] 4.1 Fix the alert fields in `backend/app/schemas.py` to match the model's features
- [ ] 4.2 Add the real scorer in `backend/app/scoring.py`; the placeholder banner disappears by itself
- [ ] 4.3 Put the real factors and scores on "How the model decides"
- [ ] 4.4 Replay held-back alerts: `docker compose run --rm sender --file ...`
- [ ] 4.5 Check that the site's "model agreed" figure is in line with the notebook's numbers
- [ ] 4.6 Install Docker Desktop on the laptop and run the whole site there once

## Phase 5: finish and harden (Claude, you test, about 5 hours) — 14 to 20 Dec

- [ ] 5.1 Wording pass: every label readable by a non-IT person
- [ ] 5.2 Security pass: try admin pages as an analyst, wrong passwords, expired session, bad syslog messages
- [ ] 5.3 Update tests for the real model
- [ ] 5.4 Secrets check of the whole Git history
- [ ] 5.5 You approve; make the repository **public**
- [ ] 5.6 README: add final numbers and two screenshots

## Phase 6: presentation (you, about 4 hours) — 21 to 24 Dec

- [ ] 6.1 Slides: problem, data, model in plain words, live demo, results, limits
- [ ] 6.2 Record a backup video of the demo
- [ ] 6.3 Full rehearsal on the laptop, on a projector if possible
- [ ] 6.4 Demo script: reset demo data → start sender → open top alert → record verdict → show overview

## If time runs short, cut in this order

The model, the queue, sign-in and the sender are never cut.

1. Activity log page (the log is still recorded)
2. Charts on the Overview page (plain counts stay)
3. TCP syslog (UDP stays)
4. Reset-demo-data button (a command does it instead)
5. Authenticator step, only as a last resort and only with your yes

## Decisions used so far (say if any should change)

| Decision | Value |
|---|---|
| One queue item | One GUIDE incident (a group of related alerts) |
| Word on the site | "Alert" |
| Lockout | 15 minutes after 5 wrong attempts |
| Idle sign-out | 15 minutes |
| Model file | Kept out of the repository |
| Presentation machine | The laptop |
| Design | Proposed colours used directly; Figma step open (2.4) |

## Not checked yet

- The Docker build and `docker compose up` (Docker is not installed on the PC)
- The production web build with Vite and the TypeScript type check (Node.js is not installed on the PC)
- PostgreSQL: the tests ran on SQLite
- How the pages look on a projector
