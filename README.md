# Incident Grade Predictor

A website that helps a security team decide **which alert to look at first**.

Security teams receive far more alerts than they can check, and most of them turn out not to be real attacks. This project receives alerts, lets a machine-learning model grade each one, and shows them in a single queue with the most likely real attacks at the top.

It is a capstone project for a data science bootcamp.

| | |
|---|---|
| **Live website** | <https://incident-grade-predictor-554470000652.europe-west1.run.app> (sign-in required) |
| **Technical report** | [`notebooks/full-notebook.ipynb`](notebooks/full-notebook.ipynb): the whole analysis in one file |
| **Presentation** | [`reports/presentation.pdf`](reports/presentation.pdf) |

![The alert queue, with the most likely real attacks at the top](reports/figures/app-queue.png)

## Results

Final model: a **random forest** that calls an incident a real attack when its chance is at least 32%. Measured once, on 303,220 incidents it never saw:

| Measure | Target | Result |
|---|---|---|
| Macro-F1 (the three grades count equally) | at least 0.75 | **0.759** |
| Real attacks caught (recall) | at least 80% | **81.1%** |
| Right when it says "real attack" (precision) | none set | 53.5% |

The price of catching 8 in 10 real attacks is that almost half of the "real attack" grades are wrong, so a person always makes the final decision.

Four models were tuned with grid search and compared on 141,422 validation incidents:

| Model | Macro-F1 | Real attacks caught |
|---|---|---|
| Logistic regression | 0.743 | 70% |
| Support vector machine (curved, RBF) | 0.770 | 60% |
| **Random forest (chosen)** | **0.780** | **71%** |
| Neural network (Keras) | 0.780 | 57% |

The model file is not in Git: without it, the site falls back to simple stand-in rules and says so on every page.

## What it does

1. **Receives alerts.** Alerts arrive over syslog, the same way a SIEM forwards them to another system.
2. **Grades each alert.** The model gives one of three grades, with a confidence percentage and a priority from 0 to 100:

   | Grade | Meaning |
   |---|---|
   | Real attack | Someone really is attacking. This needs action. |
   | Harmless | The activity really happened, but it was allowed (for example a planned security test). |
   | False alarm | The security tool raised the alert by mistake. |

3. **Shows a queue.** One list, most likely real attack first.
4. **Records the analyst's verdict.** A person opens an alert, decides what it really was, and closes it. The site then shows how often the model and the analysts agreed.

![One alert: the model's grade, the chance of each grade, and the verdict form](reports/figures/app-alert.png)

## How to use the website

1. Open the [live website](https://incident-grade-predictor-554470000652.europe-west1.run.app). If nobody has used it for a while, the first page can take about 30 seconds to load.
2. Sign in. Accounts are created by the admin; there is no public sign-up.
3. The **queue** opens with the most likely real attacks at the top. Open the first alert.
4. Read the model's grade, the chance of each grade, and what arrived with the alert.
5. Choose what the alert really was (real attack, harmless or false alarm) and close it.
6. Open **Overview** to see how often the model agreed with the analysts, and **How the model decides** to see what matters most to it.

The online copy starts with 200 incidents that the model never saw in training. An admin can add 50 more with one click, or clear the queue, on the **Test data** page. The site goes back to the first 200 whenever it restarts. To run the site on your own computer, see [Run it](#run-it).

## The data

The model is trained on **Microsoft GUIDE**, a public dataset of about one million real security incidents that security teams have already graded ([Kaggle: Microsoft Security Incident Prediction](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction)).

Three things to know:

- GUIDE contains alerts that Microsoft Defender already raised. It is not raw log text. So this site receives **alerts**, not general logs from any device.
- For the demo, a small sender script replays GUIDE alerts that the model **never saw** during training.
- The model does not read free text. No text modelling (NLP) is used anywhere.

The dataset is not stored in this repository.

## Pages

| Page | Who | What it shows |
|---|---|---|
| Sign in | Everyone | Username and password |
| Queue | Analyst, Admin | Waiting alerts, highest priority first |
| Alert | Analyst, Admin | The model's grade, what arrived with the alert, and the verdict form |
| Overview | Analyst, Admin | Counts, grades, and how often the model agreed with the analysts |
| How the model decides | Analyst, Admin | What the grades mean and which factors matter most |
| Users | Admin | Create and disable users, change roles, reset passwords |
| Test data | Admin | Two buttons: add 50 random test incidents for the model to grade, or clear all alerts |
| Connector | Admin | Whether the syslog connector is running |
| Activity log | Admin | Sign-ins and actions |

## How it is built

| Part | Technology |
|---|---|
| API, syslog listener and web server | Python, FastAPI (one program) |
| Web pages | React, TypeScript, Vite |
| Database | SQLite (one file, `site.db`) |
| Model | scikit-learn random forest with target encoding and a real-attack threshold (compared with logistic regression, an SVM and a neural network) |

Versions are pinned to the latest stable releases as of 17 November 2026 (see `backend/requirements.txt` and `frontend/package.json`).

## Run it

You need **Python 3.13 or newer** and, once, **Node.js 22.12 or newer** to build the web pages.

1. Copy `.env.example` to `.env`. The file explains each setting.
2. Install the Python packages (once):

   ```bash
   cd backend
   python -m venv .venv
   .venv\Scripts\pip install -r requirements.txt
   ```

3. Build the web pages (once, and again after changing anything in `frontend/`):

   ```bash
   cd frontend
   npm install
   npm run build
   ```

4. Create the first admin. You type the password yourself; it is not shown or stored in plain text.

   ```bash
   cd backend
   .venv\Scripts\python -m app.cli create-admin
   ```

5. Start the site, then open <http://127.0.0.1:8080> and sign in.

   ```bash
   cd backend
   .venv\Scripts\python -m app.serve
   ```

   The site loads the trained model from `models/incident_grade_rf.pkl` (made by notebook 3.0). It is about 540 MB and takes a few seconds to load.

6. In a second window, send alerts:

   ```bash
   # once: export 500 held-back test incidents (needs the notebook environment)
   python sender/export_held_back.py --count 500
   # replay them to the site, two per second
   python sender/send_alerts.py --file data/held_back_alerts.jsonl --rate 2
   ```

   The model never saw these incidents. Their real grades go to `data/held_back_truth.csv`, which the site never reads. For quick tests without the data, `python sender/send_alerts.py --synthetic 30` sends made-up alerts; they are not real data and are never used to train or judge the model.

   For the "Add 50 test incidents" button (Admin, Test data), export a larger set once:

   ```bash
   python sender/export_held_back.py --count 5000 --seed 7 --name test_pool
   ```

`Ctrl+C` stops the site.

To work on the pages with live reload, run `npm run dev` in `frontend/` while the site runs, and open <http://127.0.0.1:5173>.

## Put it online (optional)

`Dockerfile` and `.gcloudignore` build a small online demo for Google Cloud Run. It starts with held-back GUIDE incidents (200 in my demo) and one account. The account is a normal one unless `DEMO_ROLE=admin` is set. Its database is temporary, so it goes back to the start whenever a new copy of the site starts.

For visitors, `DEMO_GUEST_USER` and `DEMO_GUEST_PASSWORD` add a second account that can use the queue but not the admin pages.

You need the trained model in `models/`, and `data/demo_alerts.jsonl` and `data/test_pool.jsonl` (all stay out of Git). Then, from this folder:

```
gcloud run deploy incident-grade-predictor --source . --region europe-west1 --allow-unauthenticated --memory 4Gi --cpu 1 --min-instances 0 --max-instances 1 --set-env-vars DEMO_USER=<username>,DEMO_PASSWORD=<at least 12 characters>
```

## Security

This is treated as a security product.

- Passwords are hashed with Argon2. Nobody, including the admin, can read them.
- An account locks for 15 minutes after 5 wrong attempts. An idle session signs out after 15 minutes.
- For a demo at home, `AUTO_SIGN_IN_USER` in `.env` lets one account sign in without a password, from private network addresses only. It is **off by default**; anyone who can reach the site gets that account's rights.
- Only an admin can create accounts. Admin pages are refused by the server for everyone else.
- The website and the syslog listener answer on the local machine only, unless you change `BIND_ADDRESS` or `SYSLOG_HOST`. They are not meant to face the internet.
- Every response carries security headers (a strict Content Security Policy, no framing, no caching of pages), and large requests are refused.
- Secrets live in `.env`, which Git ignores. No passwords, keys, datasets, log files or model files are committed.

## Tests

```bash
cd backend
python -m venv .venv
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```

The tests cover sign-in, lockout, roles, the queue order, verdicts and the syslog listener (UDP and TCP).

## Folders

```
backend/    API, sign-in, queue, syslog listener, web server, tests
frontend/   the web pages (built into frontend/dist, served by the backend)
sender/     script that sends alerts over syslog
notebooks/  the model work: full-notebook (everything in one file), or 1.0 EDA and cleaning, 2.0 preprocessing, 3.0 models
data/       the GUIDE data (not in Git): raw, interim, processed
models/     the saved model (not in Git)
reports/    the presentation (PDF) and the figures
references/ data sources and papers
docs/       the project plan
```

## Author

See the GitHub account that owns this repository.
