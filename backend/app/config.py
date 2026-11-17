"""Settings, read from environment variables (or a local .env file)."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # SQLite is only the fallback for running without Docker. Docker uses PostgreSQL.
    database_url: str = "sqlite:///./local-dev.db"

    # Protects authenticator secrets stored in the database. Must be long and random.
    app_secret_key: str = ""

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

    totp_issuer: str = "Incident Grade Predictor"


@lru_cache
def get_settings() -> Settings:
    return Settings()
