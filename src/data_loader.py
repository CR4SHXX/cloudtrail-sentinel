"""Chargement strict d'un sous-ensemble CloudTrail, sans utiliser la vérité terrain.

Les champs supplémentaires AWS sont tolérés. Une erreur invalide tout le fichier :
aucun résultat partiel silencieux ne doit modifier les métriques d'évaluation.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictStr, ValidationError, field_validator, model_validator

MAX_INPUT_BYTES = 20 * 1024 * 1024
MAX_EVENTS = 100_000


class DataValidationError(ValueError):
    """Erreur de format lisible dans la CLI comme dans Streamlit."""


class UserIdentity(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: StrictStr = Field(min_length=1)
    arn: StrictStr | None = None
    accountId: StrictStr | None = None
    principalId: StrictStr | None = None

    @model_validator(mode="after")
    def identifiable(self):
        if self.arn and self.arn.strip().startswith("arn:"):
            return self
        if self.arn:
            raise ValueError("L'ARN doit commencer par arn:.")
        if not (self.accountId and self.accountId.strip() and self.principalId and self.principalId.strip()):
            raise ValueError("Identité ambiguë : fournir un ARN ou accountId avec principalId.")
        return self


class CloudTrailEvent(BaseModel):
    model_config = ConfigDict(extra="allow")

    eventTime: AwareDatetime
    eventSource: StrictStr = Field(min_length=1)
    eventName: StrictStr = Field(min_length=1)
    eventID: StrictStr = Field(min_length=1)
    sourceIPAddress: StrictStr = Field(min_length=1)
    awsRegion: StrictStr = Field(min_length=1)
    userIdentity: UserIdentity
    userAgent: StrictStr | None = None
    requestParameters: dict[str, Any] | None = None
    responseElements: dict[str, Any] | None = None
    errorCode: StrictStr | None = None

    @field_validator("eventTime", mode="before")
    @classmethod
    def timestamp_format(cls, value):
        if not isinstance(value, (str, datetime)):
            raise ValueError("eventTime doit être une date ISO 8601 avec fuseau horaire.")
        return value

    @field_validator("eventTime")
    @classmethod
    def timestamp_utc(cls, value: datetime) -> datetime:
        return value.astimezone(timezone.utc)

    @field_validator("eventSource", "eventName", "eventID", "sourceIPAddress", "awsRegion")
    @classmethod
    def not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Le champ ne peut pas être vide.")
        return value


def _reject_json_constant(value: str) -> None:
    # Le décodeur Python tolère ces valeurs, mais la norme JSON les interdit.
    raise DataValidationError("JSON invalide : NaN et Infinity sont interdits.")


def _decode(source: Any) -> Any:
    if isinstance(source, Path):
        try:
            if source.stat().st_size > MAX_INPUT_BYTES:
                raise DataValidationError("Fichier trop volumineux (limite : 20 Mio).")
            source = source.read_bytes()
        except OSError as exc:
            raise DataValidationError(f"Lecture du fichier impossible : {source.name}.") from exc
    elif isinstance(source, str) and source.strip() and not source.lstrip().startswith(("{", "[")):
        # Une chaîne JSON primitive n'est pas une enveloppe CloudTrail valide.
        # Les chemins ne sont résolus qu'ici ; les textes JSON ne touchent pas le disque.
        if not source.lstrip().startswith(('"', "null", "true", "false")):
            try:
                candidate = Path(source)
                if candidate.is_file():
                    return _decode(candidate)
            except OSError:
                pass
    if isinstance(source, bytes):
        if len(source) > MAX_INPUT_BYTES:
            raise DataValidationError("Fichier trop volumineux (limite : 20 Mio).")
        try:
            source = source.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise DataValidationError("Le fichier doit être encodé en UTF-8.") from exc
    if isinstance(source, str):
        if not source.strip():
            raise DataValidationError("Le fichier est vide : aucun document JSON.")
        if len(source.encode("utf-8")) > MAX_INPUT_BYTES:
            raise DataValidationError("Fichier trop volumineux (limite : 20 Mio).")
        try:
            return json.loads(source.lstrip("\ufeff"), parse_constant=_reject_json_constant)
        except json.JSONDecodeError as exc:
            raise DataValidationError(f"JSON invalide à la ligne {exc.lineno}, colonne {exc.colno}.") from exc
    return source


def load_events(source: Path | str | bytes | dict | list) -> list[dict]:
    """Valide une enveloppe ``Records`` ou un tableau d'événements complet.

    Retourne des dictionnaires avec ``eventTime`` en datetime UTC. Un tableau
    vide est valide et retourne ``[]`` ; un fichier vide n'est pas du JSON.
    Une exception DataValidationError borne les erreurs sans exposer le contenu
    des journaux. Les doublons eventID sont rejetés pour éviter de gonfler les comptes.
    """
    document = _decode(source)
    if isinstance(document, dict):
        if "Records" not in document:
            raise DataValidationError("L'objet JSON doit contenir un tableau Records.")
        records = document["Records"]
    elif isinstance(document, list):
        records = document
    else:
        raise DataValidationError("Format attendu : objet avec Records ou tableau d'événements.")
    if not isinstance(records, list):
        raise DataValidationError("Records doit être un tableau JSON.")
    if len(records) > MAX_EVENTS:
        raise DataValidationError("Trop d'événements (limite : 100 000).")

    events: list[dict] = []
    seen_ids: set[str] = set()
    for index, record in enumerate(records):
        try:
            event = CloudTrailEvent.model_validate(record).model_dump()
        except ValidationError as exc:
            errors = exc.errors(include_input=False, include_url=False)
            details = "; ".join(
                f"{'.'.join(str(part) for part in err['loc']) or 'événement'} : {err['msg']}"
                for err in errors[:3]
            )
            raise DataValidationError(f"Événement {index + 1} invalide : {details}") from exc
        if event["eventID"] in seen_ids:
            raise DataValidationError(f"Événement {index + 1} : eventID dupliqué.")
        seen_ids.add(event["eventID"])
        events.append(event)
    return events
