# Incident Grade Predictor

A website that helps a security team decide **which alert to look at first**.

Security teams receive far more alerts than they can check, and most of them turn out not to be real attacks. This project receives alerts, lets a machine-learning model grade each one, and shows them in a single queue with the most likely real attacks at the top.

It is a capstone project for a data science bootcamp.

> **Status: work in progress.** The website works, but the trained model is not connected yet. Until it is, grades come from simple stand-in rules, and the site says so on every page.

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
| Sign in | Everyone | Username and password, then a code from an authenticator app |
| Queue | Analyst, Admin | Waiting alerts, highest priority first |
| Alert | Analyst, Admin | The model's grade, what arrived with the alert, and the verdict form |
| Overview | Analyst, Admin | Counts, grades, and how often the model agreed with the analysts |
| How the model decides | Analyst, Admin | What the grades mean and which factors matter most |
| Users | Admin | Create and disable users, change roles, reset passwords |
| Connector | Admin | Whether the syslog connector is running; reset the demo data |
| Activity log | Admin | Sign-ins and actions |

## How it is built

| Part | Technology |
|---|---|
| API and syslog listener | Python, FastAPI |
| Web pages | React, TypeScript, Vite |
| Database | PostgreSQL |
| Model | scikit-learn with XGBoost or LightGBM (in progress) |
| Running it | Docker Compose |

Versions are pinned to the latest stable releases as of 17 November 2026 (see `backend/requirements.txt`, `frontend/package.json` and the Dockerfiles).

## Run it

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/).

1. Copy `.env.example` to `.env` and fill in `APP_SECRET_KEY` and `POSTGRES_PASSWORD`. The file explains how.
2. Start the site:

   ```bash
   docker compose up --build -d
   ```

3. Create the first admin. You type the password yourself; it is not shown or stored in plain text.

   ```bash
   docker compose exec api python -m app.cli create-admin
   ```

4. Open <http://localhost:8080> and sign in. At the first sign-in you add an authenticator app.
5. Send some demo alerts:

   ```bash
   docker compose run --rm sender --synthetic 30
   ```

To stop: `docker compose down`.

`--synthetic` sends made-up alerts for testing the site. They are not real data and are never used to train or judge the model.

## Security

This is treated as a security product.

- Passwords are hashed with Argon2. Nobody, including the admin, can read them.
- Sign-in needs a second step with an authenticator app.
- An account locks for 15 minutes after 5 wrong attempts. An idle session signs out after 15 minutes.
- Only an admin can create accounts. Admin pages are refused by the server for everyone else.
- The website and the syslog listener answer on the local machine only, unless you change `BIND_ADDRESS`. They are not meant to face the internet.
- Secrets live in `.env`, which Git ignores. No passwords, keys, datasets, log files or model files are committed.

## Tests

```bash
cd backend
python -m venv .venv
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```

The tests cover sign-in, the authenticator step, lockout, roles, the queue order, verdicts and the syslog listener (UDP and TCP).

## Folders

```
backend/    API, sign-in, queue, syslog listener, tests
frontend/   the web pages
sender/     script that sends alerts over syslog
notebooks/  the model work (data cleaning, training, evaluation)
docs/       the project plan
```

## Author

See the GitHub account that owns this repository.
