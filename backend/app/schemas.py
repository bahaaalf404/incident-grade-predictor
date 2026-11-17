"""Shapes of the data the API accepts."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AlertIn(BaseModel):
    """One incoming alert: the JSON body of a syslog message.

    One alert here is one GUIDE incident (a group of related alerts with its evidence).
    The field list is provisional. It will be fixed in phase 3 of docs/PLAN.md, once the
    model's features are chosen from the real GUIDE columns.
    """

    model_config = ConfigDict(extra="ignore")

    incident_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")
    category: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9 _-]+$")
    first_seen: datetime | None = None
    org_id: int | None = Field(default=None, ge=0)
    alert_count: int = Field(default=1, ge=1, le=100_000)
    evidence_count: int = Field(default=1, ge=1, le=1_000_000)
    detector_ids: list[int] = Field(default_factory=list, max_length=200)
    entity_types: list[str] = Field(default_factory=list, max_length=50)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=100)
    suspicion_level: str | None = Field(default=None, max_length=32)
    last_verdict: str | None = Field(default=None, max_length=32)
    country_code: int | None = Field(default=None, ge=0)
    os_family: int | None = Field(default=None, ge=0)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=16)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class VerdictIn(BaseModel):
    grade: Literal["TruePositive", "BenignPositive", "FalsePositive"]
    note: str = Field(default="", max_length=1000)


class UserCreateIn(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    role: Literal["analyst", "admin"] = "analyst"
    password: str = Field(min_length=1, max_length=256)


class UserUpdateIn(BaseModel):
    role: Literal["analyst", "admin"] | None = None
    is_active: bool | None = None


class ResetPasswordIn(BaseModel):
    new_password: str = Field(min_length=1, max_length=256)
    reset_authenticator: bool = False


class ResetDemoIn(BaseModel):
    confirm: str
