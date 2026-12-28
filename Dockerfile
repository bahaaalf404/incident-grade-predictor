# The online demo (Google Cloud Run). At home the site runs without Docker: see README.md.

# Step 1: build the web pages.
FROM node:26-slim AS pages
WORKDIR /pages
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Step 2: the program itself.
FROM python:3.13-slim
WORKDIR /site
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/app backend/app
COPY --from=pages /pages/dist frontend/dist
COPY models/incident_grade_rf.pkl models/incident_grade_rf.pkl
COPY data/demo_alerts.jsonl data/test_pool.jsonl data/

# The database is temporary: every new copy of the site starts with the demo alerts.
ENV PYTHONUNBUFFERED=1 \
    BIND_ADDRESS=0.0.0.0 \
    WEB_PORT=8080 \
    COOKIE_SECURE=true \
    SYSLOG_ENABLED=false \
    DATABASE_URL=sqlite:////tmp/site.db \
    DEMO_ALERTS_FILE=/site/data/demo_alerts.jsonl

# Run as a normal user, not as root.
RUN useradd --create-home site
USER site
WORKDIR /site/backend
EXPOSE 8080
CMD ["python", "-m", "app.serve"]
