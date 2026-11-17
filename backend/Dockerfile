# API + syslog listener. Python 3.15 was the latest stable release on 2026-11-17.
FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app

# Run as an ordinary user, not as root.
RUN useradd --create-home --uid 10001 igp
USER igp

EXPOSE 8000
EXPOSE 5514/udp
EXPOSE 5514/tcp

# The API is reachable only from the web container, which passes on the visitor's address.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--proxy-headers", "--forwarded-allow-ips", "*"]
