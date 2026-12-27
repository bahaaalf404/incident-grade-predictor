"""The application: the API, the syslog listener and the web pages, all in one program."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .config import get_settings
from .db import Base, engine
from .demo_seed import seed_demo
from .routers import admin, alerts, auth
from .scoring import get_scorer
from .services import ingest_from_listener
from .syslog_listener import SyslogServer

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

# The pages load nothing from other sites and use no inline scripts or styles.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; img-src 'self' data:; object-src 'none'; "
    "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)
BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
API_DOC_PATHS = {"docs", "redoc", "openapi.json", "docs/oauth2-redirect"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    Base.metadata.create_all(engine)
    get_scorer()  # load the trained model now, not on the first alert
    seed_demo()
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
async def limits_and_security_headers(request: Request, call_next):
    # Refuse large or unmeasured request bodies before they are read.
    if request.method in BODY_METHODS:
        length = request.headers.get("content-length")
        if length is None and request.headers.get("transfer-encoding"):
            return JSONResponse({"detail": "Send the request with a Content-Length."}, status_code=411)
        if length is not None and (not length.isdigit() or int(length) > get_settings().max_body_bytes):
            return JSONResponse({"detail": "The request is too large."}, status_code=413)

    response = await call_next(request)
    if request.url.path.startswith("/assets/") and response.status_code == 200:
        # Built files have a content hash in their name, so they can be kept for a week.
        response.headers["Cache-Control"] = "public, max-age=604800, immutable"
    else:
        response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.get("/api/health")
def health():
    return {"ok": True}


app.include_router(auth.router)
app.include_router(alerts.router)
app.include_router(admin.router)


def _serve_web_pages(app: FastAPI) -> None:
    """Serve the built pages from frontend/dist, if they have been built."""
    dist = get_settings().web_dist.resolve()
    index = dist / "index.html"
    if not index.is_file():
        logging.getLogger(__name__).warning(
            "No built web pages in %s. Run 'npm run build' in frontend/ to get the website.", dist)
        return

    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def web_page(path: str):
        # Unknown API addresses and the (switched-off) API documentation stay a plain 404.
        if path == "api" or path.startswith("api/") or path in API_DOC_PATHS:
            raise HTTPException(status_code=404)
        file = (dist / path).resolve()
        if path and file.is_file() and file.is_relative_to(dist):
            return FileResponse(file)
        # Every other address is a page inside the app.
        return FileResponse(index)


_serve_web_pages(app)
