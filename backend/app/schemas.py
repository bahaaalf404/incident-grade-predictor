"""Shapes of the data the API accepts."""
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

# A GUIDE category or entity type name, such as "InitialAccess" or "CloudLogonSession".
NameKey = Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_]+$")]
Share = Annotated[float, Field(ge=0, le=1)]
Count = Annotated[int, Field(ge=0, le=1_000_000)]


class AlertIn(BaseModel):
    """One incoming alert: the JSON body of a syslog message.

    One alert here is one GUIDE incident: a group of related alerts with their evidence,
    summarised the same way as in notebook 1.0 (one row per incident). Only incident_id
    and category are required; every other field has the value of a small, single-alert
    incident when it is left out.
    """

    model_config = ConfigDict(extra="ignore")

    incident_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")
    # Category of the first alert in the incident.
    category: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9 _-]+$")
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    org_id: int | None = Field(default=None, ge=0)

    # Scrambled IDs of the first alert's detector and alert title.
    detector_id: int | None = Field(default=None, ge=0)
    alert_title_id: int | None = Field(default=None, ge=0)

    # Counts over the whole incident.
    alert_count: int = Field(default=1, ge=1, le=100_000)
    evidence_count: int = Field(default=1, ge=1, le=1_000_000)
    detector_count: Count = 1
    alert_title_count: Count = 1
    category_count: Count = 1
    entity_type_count: Count = 1
    device_count: Count = 0
    ip_count: Count = 0
    account_count: Count = 0
    file_count: Count = 0
    url_count: Count = 0
    email_count: Count = 0
    country_count: Count = 0

    # Share of the evidence (0 to 1) with each property.
    impacted_share: Share = 0.0
    mitre_share: Share = 0.0
    suspicious_share: Share = 0.0
    malicious_share: Share = 0.0
    threat_family_share: Share = 0.0

    # Share of the evidence in each alert category and each entity type.
    category_shares: dict[NameKey, Share] = Field(default_factory=dict, max_length=40)
    entity_type_shares: dict[NameKey, Share] = Field(default_factory=dict, max_length=60)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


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


class ResetDemoIn(BaseModel):
    confirm: str
