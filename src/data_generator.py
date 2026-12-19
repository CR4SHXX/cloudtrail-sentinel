"""Jeu CloudTrail synthétique déterministe, sans connexion à AWS.

Les sept fichiers de logs ne contiennent que des champs CloudTrail. La vérité
terrain est écrite dans des sidecars ``*.labels.json`` : chaque événement est
référencé par eventID et chaque épisode possède un scénario, une identité et
des bornes temporelles. Train et validation ne contiennent que des comportements
normaux. Les dates, UUID et épisodes sont disjoints entre partitions.

L'unité générée est une session de moins de quinze minutes. Les distributions
normales sont volontairement variées : activité de lecture, administration,
maintenance, changements d'IP et pics légitimes. Des scénarios suspects subtils
recouvrent ces comportements : leurs labels décrivent l'intention simulée, pas
une garantie de séparation statistique.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
from typing import Any
from uuid import NAMESPACE_URL, uuid5


ACCOUNT = "123456789012"
READ_ACTIONS = (
    "GetUser", "ListUsers", "ListRoles", "GetRole", "ListAttachedUserPolicies",
    "GetPolicy", "ListPolicies", "ListAccessKeys", "GetAccountSummary",
    "ListGroupsForUser", "GetPolicyVersion", "ListRolePolicies",
)
PRIVILEGE_ACTIONS = ("AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy")
IDENTITIES = tuple(f"analyst-{index:02d}" for index in range(1, 11)) + (
    "admin-platform", "admin-security",
)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _arn(user: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:user/{user}"


def _request(action: str, user: str, index: int) -> dict[str, Any]:
    """Paramètres de lecture et de modification cohérents avec l'API simulée."""
    policy = "arn:aws:iam::aws:policy/ReadOnlyAccess"
    if action in {"GetUser", "ListAttachedUserPolicies", "ListAccessKeys", "ListGroupsForUser"}:
        return {"userName": user}
    if action in {"GetRole", "ListRolePolicies"}:
        return {"roleName": "LabAuditRole"}
    if action in {"GetPolicy", "GetPolicyVersion"}:
        parameters: dict[str, Any] = {"policyArn": policy}
        if action == "GetPolicyVersion":
            parameters["versionId"] = "v1"
        return parameters
    if action == "AttachUserPolicy":
        return {"userName": user, "policyArn": policy}
    if action == "AttachRolePolicy":
        return {"roleName": "LabAuditRole", "policyArn": policy}
    if action == "PutUserPolicy":
        return {
            "userName": user,
            "policyName": f"LabAuditPolicy{index % 3}",
            "policyDocument": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "iam:List*", "Resource": "*"}],
            }, separators=(",", ":")),
        }
    if action == "CreateAccessKey":
        return {"userName": user}
    return {}


class _Dataset:
    def __init__(self, name: str, seed: int):
        self.name = name
        self.seed = seed
        self.rng = random.Random(f"cloudtrail-sentinel:{seed}:{name}")
        self.events: list[dict[str, Any]] = []
        self.labels: dict[str, dict[str, Any]] = {}
        self.scenarios: list[dict[str, Any]] = []
        self.occupied: set[tuple[str, datetime]] = set()

    def add_session(
        self,
        user: str,
        window: datetime,
        actions: list[str],
        *,
        scenario_type: str = "normal",
        is_anomaly: bool = False,
        denied_indices: set[int] | None = None,
        ip_count: int = 1,
        external_ip: bool = False,
        elevated_policy: bool = False,
    ) -> None:
        if (user, window) in self.occupied:
            raise ValueError(f"Fenêtre déjà utilisée pour {user}: {window}")
        self.occupied.add((user, window))
        session_index = len(self.scenarios)
        scenario_id = f"{self.name}-{session_index:05d}"
        start = window + timedelta(seconds=self.rng.randint(20, 110))
        duration = self.rng.randint(240, 650)
        # Deux événements au minimum ; les offsets sont strictement croissants.
        offsets = sorted(self.rng.sample(range(duration + 1), len(actions) - 2)) if len(actions) > 2 else []
        offsets = [0, *offsets, duration] if len(actions) >= 2 else [0]
        # Les collisions internes sont exclues pour préserver la causalité de R02.
        if len(set(offsets)) != len(offsets):
            offsets = sorted(self.rng.sample(range(1, duration), len(actions) - 2))
            offsets = [0, *offsets, duration]
        user_index = IDENTITIES.index(user) if user in IDENTITIES else 0
        ips = [
            f"{'203.0.113' if external_ip else '192.0.2'}.{10 + (user_index * 3 + i) % 230}"
            for i in range(ip_count)
        ]
        denied_indices = denied_indices or set()
        for index, (action, offset) in enumerate(zip(actions, offsets)):
            timestamp = start + timedelta(seconds=offset)
            event_id = str(uuid5(NAMESPACE_URL, f"sentinel:{self.seed}:{scenario_id}:{index}"))
            request = _request(action, user, index)
            if elevated_policy and action in {"AttachUserPolicy", "AttachRolePolicy"}:
                request["policyArn"] = "arn:aws:iam::aws:policy/AdministratorAccess"
            if elevated_policy and action == "PutUserPolicy":
                request["policyDocument"] = json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                }, separators=(",", ":"))
            event: dict[str, Any] = {
                "eventVersion": "1.09",
                "eventTime": _iso(timestamp),
                "eventSource": "iam.amazonaws.com",
                "eventName": action,
                "awsRegion": "us-east-1",
                "sourceIPAddress": ips[min(ip_count - 1, index * ip_count // len(actions))],
                "userAgent": "aws-cli/2.17.0 Python/3.11 Windows/10" if user_index % 3 else "console.amazonaws.com",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": "AIDA" + hashlib.sha256(user.encode()).hexdigest()[:17].upper(),
                    "arn": _arn(user),
                    "accountId": ACCOUNT,
                    "userName": user,
                },
                "requestParameters": request,
                "responseElements": None,
                "eventID": event_id,
                "eventType": "AwsApiCall",
                "managementEvent": True,
                "readOnly": action in READ_ACTIONS,
                "recipientAccountId": ACCOUNT,
            }
            if index in denied_indices:
                event["errorCode"] = "AccessDenied"
                event["errorMessage"] = "Simulated laboratory permission denied"
            elif action == "CreateAccessKey":
                # Clé strictement fictive ; aucun secret n'est généré.
                event["responseElements"] = {"accessKey": {
                    "userName": user,
                    "accessKeyId": "AKIA" + hashlib.sha256(event_id.encode()).hexdigest()[:16].upper(),
                    "status": "Active",
                    "createDate": _iso(timestamp),
                }}
            self.events.append(event)
            self.labels[event_id] = {
                "is_anomaly": is_anomaly,
                "scenario_id": scenario_id,
                "scenario_type": scenario_type,
            }
        self.scenarios.append({
            "scenario_id": scenario_id,
            "scenario_type": scenario_type,
            "identity": _arn(user),
            "start": _iso(start),
            "end": _iso(start + timedelta(seconds=offsets[-1])),
            "is_anomaly": is_anomaly,
        })

    def normal_days(self, first_day: datetime, days: int) -> None:
        rng = self.rng
        for day_index in range(days):
            day = first_day + timedelta(days=day_index)
            for user in IDENTITIES:
                admin = user.startswith("admin-")
                # Sessions diurnes distinctes, sans chronologie uniforme.
                slots = rng.sample(range(8 * 4, 19 * 4), rng.randint(2, 4))
                if rng.random() < 0.06:
                    slots.append(rng.choice([4, 5, 6, 7, 20, 21, 22]) * 4 + rng.randrange(4))
                for slot in slots:
                    window = day + timedelta(minutes=slot * 15)
                    kind = "normal"
                    count = rng.randint(3, 13)
                    actions = [rng.choice(READ_ACTIONS[:7]) for _ in range(count)]
                    ip_count = 2 if rng.random() < 0.04 else 1
                    denied: set[int] = set()
                    if rng.random() < 0.05:
                        kind = "normal_peak"
                        count = rng.randint(22, 40)
                        actions = [rng.choice(READ_ACTIONS) for _ in range(count)]
                    elif admin and rng.random() < 0.42:
                        kind = "authorized_admin"
                        change_count = rng.randint(1, 4)
                        indices = rng.sample(range(count), min(change_count, count))
                        for index in indices:
                            actions[index] = rng.choice(PRIVILEGE_ACTIONS)
                        if rng.random() < 0.22:
                            actions[0] = "CreateAccessKey"
                    if ip_count > 1:
                        kind = "authorized_ip_rotation" if kind == "normal" else kind
                    if rng.random() < 0.10:
                        denied = set(rng.sample(range(len(actions)), rng.randint(1, min(3, len(actions)))))
                    self.add_session(user, window, actions, scenario_type=kind,
                                     denied_indices=denied, ip_count=ip_count)

    def suspicious(self, first_day: datetime, repetitions: int = 10) -> None:
        """Dix répétitions par famille, dont deux de faible intensité."""
        rng = self.rng
        for family in ("A", "B", "C"):
            for index in range(repetitions):
                user = IDENTITIES[(index * 3 + ord(family)) % 10]
                day = first_day + timedelta(days=index % 5)
                subtle = index % 5 == 4
                hour = rng.choice([9, 11, 14, 16]) if subtle else rng.choice([2, 3, 20, 21, 23])
                window = day + timedelta(hours=hour, minutes=15 * rng.randrange(4))
                while (user, window) in self.occupied:
                    window += timedelta(minutes=15)
                    if window.date() != day.date():
                        window = day + timedelta(hours=1)
                if family == "A":
                    count = rng.randint(5, 8) if subtle else rng.randint(14, 26)
                    actions = [rng.choice(READ_ACTIONS[:7]) for _ in range(count)]
                    changes = 2 if subtle else rng.randint(5, 9)
                    for action_index in rng.sample(range(count), changes):
                        actions[action_index] = PRIVILEGE_ACTIONS[action_index % 3]
                    self.add_session(user, window, actions, scenario_type="A", is_anomaly=True,
                                     ip_count=1 if subtle else rng.choice([1, 2]),
                                     external_ip=True, elevated_policy=True)
                elif family == "B":
                    count = rng.randint(7, 11) if subtle else rng.randint(22, 36)
                    actions = ["CreateAccessKey"] + [rng.choice(READ_ACTIONS) for _ in range(count - 1)]
                    self.add_session(user, window, actions, scenario_type="B", is_anomaly=True,
                                     ip_count=1 if subtle else rng.choice([2, 3]), external_ip=True)
                else:
                    count = rng.randint(9, 13) if subtle else rng.randint(42, 75)
                    actions = [rng.choice(READ_ACTIONS) for _ in range(count)]
                    denied_count = 2 if subtle else rng.randint(8, 21)
                    self.add_session(user, window, actions, scenario_type="C", is_anomaly=True,
                                     denied_indices=set(rng.sample(range(count), denied_count)),
                                     ip_count=1 if subtle else rng.choice([1, 2, 3]), external_ip=True)

    def write(self, output_dir: Path) -> dict[str, Any]:
        self.events.sort(key=lambda event: (event["eventTime"], event["eventID"]))
        log_path = output_dir / f"{self.name}.json"
        label_path = output_dir / f"{self.name}.labels.json"
        log_path.write_text(json.dumps({"Records": self.events}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        label_path.write_text(json.dumps({
            "dataset": self.name,
            "events": self.labels,
            "scenarios": self.scenarios,
        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return {
            "events": len(self.events),
            "identities": len({event["userIdentity"]["arn"] for event in self.events}),
            "sessions": len(self.scenarios),
            "anomalous_events": sum(label["is_anomaly"] for label in self.labels.values()),
            "scenario_counts": dict(sorted(Counter(item["scenario_type"] for item in self.scenarios).items())),
            "first_event": self.events[0]["eventTime"] if self.events else None,
            "last_event": self.events[-1]["eventTime"] if self.events else None,
            "sha256": hashlib.sha256(log_path.read_bytes()).hexdigest(),
            "labels_sha256": hashlib.sha256(label_path.read_bytes()).hexdigest(),
        }


def mixed_demo(seed: int) -> bytes:
    """Simulation indépendante des partitions expérimentales, générée en mémoire."""
    demo = _Dataset("demo_mixte", seed)
    rng = demo.rng
    start = datetime(2026, 4, 13, 9, tzinfo=timezone.utc)
    unusual = set(rng.sample(range(1, 8), 2) + rng.sample(range(8, 24), rng.randint(3, 6)))
    for index in range(24):
        user = rng.choice(IDENTITIES)
        window = start + timedelta(minutes=15 * index)
        if index in unusual:
            count = rng.randint(18, 45)
            demo.add_session(user, window, rng.choices(READ_ACTIONS, k=count),
                             scenario_type="C", is_anomaly=True, external_ip=True,
                             denied_indices=set(rng.sample(range(count), rng.randint(6, 14))))
        else:
            demo.add_session(user, window, rng.choices(READ_ACTIONS, k=rng.randint(4, 10)))
    return json.dumps({"Records": demo.events}).encode()


def generate_all(output_dir: str | Path, seed: int = 42) -> dict[str, Any]:
    """Écrit les partitions et démonstrations ; retourne le manifeste mesuré."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    datasets = []
    for name, first_day, days in (
        ("train", datetime(2026, 1, 5, tzinfo=timezone.utc), 14),
        ("validation", datetime(2026, 2, 2, tzinfo=timezone.utc), 5),
        ("test", datetime(2026, 3, 2, tzinfo=timezone.utc), 5),
    ):
        dataset = _Dataset(name, seed)
        dataset.normal_days(first_day, days)
        if name == "test":
            dataset.suspicious(first_day)
        datasets.append(dataset)

    # Les démonstrations ont leurs propres événements et dates, distincts du test.
    demo_day = datetime(2026, 4, 6, tzinfo=timezone.utc)
    normal = _Dataset("demo_normal", seed)
    normal.add_session("analyst-01", demo_day + timedelta(hours=10),
                       ["GetUser", "ListUsers", "GetRole", "GetPolicy", "ListRoles", "GetUser"])
    normal.add_session("admin-platform", demo_day + timedelta(hours=11),
                       ["GetUser", "AttachUserPolicy", "ListAttachedUserPolicies", "ListRoles", "GetPolicy"],
                       scenario_type="authorized_admin")
    datasets.append(normal)
    demos = {
        "a": ["GetUser", "AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy"] * 4,
        "b": ["CreateAccessKey"] + [READ_ACTIONS[i % len(READ_ACTIONS)] for i in range(29)],
        "c": [READ_ACTIONS[i % len(READ_ACTIONS)] for i in range(60)],
    }
    for name, actions in demos.items():
        demo = _Dataset(f"demo_{name}", seed)
        demo.add_session("analyst-03", demo_day + timedelta(days=ord(name) - ord("a") + 1, hours=2),
                         actions, scenario_type=name.upper(), is_anomaly=True,
                         denied_indices=set(range(0, 36, 2)) if name == "c" else None,
                         ip_count=3 if name in {"b", "c"} else 2,
                         external_ip=True, elevated_policy=name == "a")
        datasets.append(demo)

    # Vérifie les invariants du protocole avant d'écrire le moindre fichier de logs.
    all_ids = [event["eventID"] for dataset in datasets for event in dataset.events]
    if len(all_ids) != len(set(all_ids)):
        raise AssertionError("Des eventID sont partagés entre les jeux.")
    manifest: dict[str, Any] = {
        "generator_version": 1,
        "seed": seed,
        "timezone": "UTC",
        "window_minutes": 15,
        "synthetic_only": True,
        "note": "Labels séparés. Train/validation normaux. Test figé, scénarios subtils inclus.",
        "datasets": {dataset.name: dataset.write(output_dir) for dataset in datasets},
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest
