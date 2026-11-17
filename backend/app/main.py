"""The API application."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request

from .config import get_settings
from .db import Base, engine
from .routers import admin, alerts, auth
from .services import ingest_from_listener
from .syslog_listener import SyslogServer

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    if len(settings.app_secret_key) < 32:
        raise RuntimeError("APP_SECRET_KEY is missing or too short. Set a long random value in .env.")
    Base.metadata.create_all(engine)
    app.state.syslog = None
    if settings.syslog_enabled:
        server = SyslogServer(settings.syslog_host, settings.syslog_port,
                              settings.syslog_max_bytes, ingest_from_listener)
        await server.start()
        app.state.syslog = server
    yield
    if app.state.syslog:
        await app.state.syslog.stop()


# The interactive API pages (/docs) are switched off: this is treated as a security product.
app = FastAPI(title="Incident Grade Predictor", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/api/health")
def health():
    return {"ok": True}


app.include_router(auth.router)
app.include_router(alerts.router)
app.include_router(admin.router)
