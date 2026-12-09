"""Settings, read from environment variables or the `.env` file in the repository root."""
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# The repository root (the folder that holds backend/, frontend/ and .env).
ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", env_file_encoding="utf-8", extra="ignore")

    # One SQLite file in the repository root. Git ignores *.db files.
    database_url: str = "sqlite:///" + (ROOT / "site.db").as_posix()

    # Protects authenticator secrets stored in the database. Must be long and random.
    app_secret_key: str = ""

    # Where the website answers. 127.0.0.1 = this computer only (the safe default).
    bind_address: str = "127.0.0.1"
    web_port: int = 8080

    # The built web pages (made by "npm run build" in frontend/).
    web_dist: Path = ROOT / "frontend" / "dist"

    # Set to true when the site is served over HTTPS.
    cookie_secure: bool = False

    session_idle_minutes: int = 15
    session_max_hours: int = 8
    lockout_attempts: int = 5
    lockout_minutes: int = 15

    syslog_enabled: bool = True
    syslog_host: str = "127.0.0.1"
    syslog_port: int = 5514
    syslog_max_bytes: int = 65536

    # Largest request body the API accepts (forms and JSON only, so small is enough).
    max_body_bytes: int = 65536

    totp_issuer: str = "Incident Grade Predictor"


@lru_cache
def get_settings() -> Settings:
    return Settings()
