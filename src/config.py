"""Configuration et chemins uniques, indépendants du répertoire courant."""
import json
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
MODEL_PATH = ROOT / "models" / "isolation_forest.joblib"
REPORTS_DIR = ROOT / "reports"
FEATURE_COLUMNS = [
    "event_count", "unique_actions", "failed_requests", "sensitive_actions",
    "unique_source_ips", "off_hours_events", "privilege_changes",
]
PRIVILEGE_ACTIONS = frozenset({
    "AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy", "PutRolePolicy",
    "AttachGroupPolicy", "PutGroupPolicy", "CreatePolicyVersion",
    "SetDefaultPolicyVersion", "AddUserToGroup", "UpdateAssumeRolePolicy",
})
SENSITIVE_ACTIONS = PRIVILEGE_ACTIONS | frozenset({
    "CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey", "CreateUser",
    "DeleteUser", "CreateRole", "DeleteRole", "DeleteUserPolicy",
    "DetachUserPolicy", "DeleteRolePolicy", "DetachRolePolicy",
})


class RuleSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    privilege_changes: int = Field(default=3, ge=1)
    access_key_followup_events: int = Field(default=15, ge=1)
    access_denied: int = Field(default=5, ge=1)
    sensitive_ip_count: int = Field(default=2, ge=2)


class ModelSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    n_estimators: int = Field(default=200, ge=10)
    max_samples: int = Field(default=256, ge=2)
    contamination: str = "auto"
    random_state: int = 42
    validation_fpr: float = Field(default=0.02, gt=0, lt=0.5)


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    window_minutes: int = Field(default=15, ge=1, le=1440)
    business_start_hour: int = Field(default=8, ge=0, le=23)
    business_end_hour: int = Field(default=19, ge=1, le=24)
    timezone: str = "UTC"
    rules: RuleSettings = Field(default_factory=RuleSettings)
    model: ModelSettings = Field(default_factory=ModelSettings)

    @model_validator(mode="after")
    def validate_hours(self):
        if self.business_start_hour >= self.business_end_hour:
            raise ValueError("La fin des heures ouvrées doit suivre leur début.")
        if self.timezone != "UTC":
            raise ValueError("Ce laboratoire utilise des horaires UTC uniquement.")
        if self.model.contamination != "auto":
            raise ValueError("contamination doit valoir auto ; le seuil est calibré séparément.")
        return self


def get_settings() -> Settings:
    return Settings.model_validate(json.loads((ROOT / "config/settings.json").read_text(encoding="utf-8")))
