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

    # Demo setting: this account signs in without a password, from the local network only.
    # Empty = off (the safe default).
    auto_sign_in_user: str = ""

    # Online demo only (see demo_seed.py): fills an empty database when the site starts.
    demo_user: str = ""
    demo_password: str = ""
    demo_role: str = "analyst"  # or "admin"
    # A second account for visitors, always an analyst. Empty = no second account.
    demo_guest_user: str = ""
    demo_guest_password: str = ""
    demo_alerts_file: Path | None = None

    # Held-back test incidents for the "Add 50 test incidents" button (Admin, Test data).
    test_pool_file: Path = ROOT / "data" / "test_pool.jsonl"

    syslog_enabled: bool = True
    syslog_host: str = "127.0.0.1"
    syslog_port: int = 5514
    syslog_max_bytes: int = 65536

    # Largest request body the API accepts (forms and JSON only, so small is enough).
    max_body_bytes: int = 65536

    # The trained model saved by notebook 3.0. If the file is missing, the site uses
    # stand-in rules and says so on every page.
    model_path: Path = ROOT / "models" / "incident_grade_rf.pkl"


@lru_cache
def get_settings() -> Settings:
    return Settings()
