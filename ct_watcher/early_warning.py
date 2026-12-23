"""Early-warning candidate records, registration batches and alert decisions."""

from __future__ import annotations

import csv
import os
import threading
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence

from .config import EARLY_WARNINGS_CSV_FILE, PathInput
from .models import EarlyWarningProfile
from .registration_history import (
    parse_registration_time,
    registration_is_at_most_days_old,
    registration_is_newer,
)

COLUMNS = [
    "alert_timestamp",
    "level",
    "domain",
    "reg_date",
    "registrar",
    "nameservers_list",
    "all_ips",
    "matched_ips",
    "cert_not_before",
    "issuer",
    "serial_number",
    "sha256",
    "profile",
    "batch_id",
]
_LIST_COLUMNS = {"nameservers_list", "all_ips", "matched_ips"}
_csv_lock = threading.Lock()


@dataclass(frozen=True)
class EarlyWarningRecord:
    alert_timestamp: str
    level: str
    domain: str
    reg_date: str
    registrar: str
    nameservers_list: List[str]
    all_ips: List[str]
    matched_ips: List[str]
    cert_not_before: str
    issuer: str
    serial_number: str
    sha256: str
    profile: str
    batch_id: str

    def as_csv_row(self) -> Dict[str, str]:
        row: Dict[str, str] = {}
        for column in COLUMNS:
            value = getattr(self, column)
            if column in _LIST_COLUMNS:
                row[column] = "|".join(value)
            else:
                row[column] = "" if value is None else str(value)
        return row


@dataclass(frozen=True)
class CandidateData:
    """The data gathered for one certificate/domain check."""

    domain: str
    reg_date: str
    registrar: str
    nameservers_list: List[str]
    all_ips: List[str]
    matched_ips: List[str]
    cert_not_before: str
    issuer: str
    serial_number: str
    sha256: str


@dataclass(frozen=True)
class PendingAlert:
    batch_id: str
    level: str
    records: List[EarlyWarningRecord]

    def merged_with(self, other: "PendingAlert") -> "PendingAlert":
        by_domain = {record.domain: record for record in self.records}
        for record in other.records:
            by_domain[record.domain] = record
        level = "LIKELY" if "LIKELY" in (self.level, other.level) else "POSSIBLE"
        return PendingAlert(self.batch_id, level, list(by_domain.values()))


def _record_from_row(row: Dict[str, str]) -> EarlyWarningRecord:
    return EarlyWarningRecord(
        alert_timestamp=row.get("alert_timestamp", ""),
        level=row.get("level", ""),
        domain=row.get("domain", ""),
        reg_date=row.get("reg_date", ""),
        registrar=row.get("registrar", ""),
        nameservers_list=[x for x in row.get("nameservers_list", "").split("|") if x],
        all_ips=[x for x in row.get("all_ips", "").split("|") if x],
        matched_ips=[x for x in row.get("matched_ips", "").split("|") if x],
        cert_not_before=row.get("cert_not_before", ""),
        issuer=row.get("issuer", ""),
        serial_number=row.get("serial_number", ""),
        sha256=row.get("sha256", ""),
        profile=row.get("profile", ""),
        batch_id=row.get("batch_id", ""),
    )


def load_early_warning_records(path: PathInput) -> List[EarlyWarningRecord]:
    """Read the append-only early-warning record history."""
    if not os.path.exists(path):
        return []
    with open(path, "r", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != COLUMNS:
            raise ValueError(f"{path}: unexpected early_warnings.csv header")
        return [_record_from_row(row) for row in reader]


def _append_records(path: PathInput, records: Sequence[EarlyWarningRecord]) -> None:
    parent = os.path.dirname(os.fspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with _csv_lock:
        write_header = not os.path.exists(path) or os.path.getsize(path) == 0
        if not write_header:
            with open(path, "r", newline="") as f:
                existing = next(csv.reader(f), [])
            if existing != COLUMNS:
                raise ValueError(f"{path}: unexpected early_warnings.csv header")
        with open(path, "a", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=COLUMNS)
            if write_header:
                writer.writeheader()
            for record in records:
                writer.writerow(record.as_csv_row())


def _record_for(
    data: CandidateData,
    *,
    level: str,
    profile: str,
    batch_id: str,
    timestamp: str,
) -> EarlyWarningRecord:
    return EarlyWarningRecord(
        alert_timestamp=timestamp,
        level=level,
        domain=data.domain,
        reg_date=data.reg_date,
        registrar=data.registrar,
        nameservers_list=list(data.nameservers_list),
        all_ips=list(data.all_ips),
        matched_ips=list(data.matched_ips),
        cert_not_before=data.cert_not_before,
        issuer=data.issuer,
        serial_number=data.serial_number,
        sha256=data.sha256,
        profile=profile,
        batch_id=batch_id,
    )


def _possible_conditions_met(
    record: EarlyWarningRecord, profile: EarlyWarningProfile, now: datetime
) -> bool:
    if record.matched_ips:
        return False
    registration = parse_registration_time(record.reg_date)
    if registration is None:
        return False
    if not registration_is_at_most_days_old(registration, now, profile.max_age_days):
        return False
    if profile.registrars is not None:
        registrar = (record.registrar or "").lower()
        if not registrar or not any(value in registrar for value in profile.registrars):
            return False
    return True


class EarlyWarningStore:
    """Historical records and the registration-batch/alert rules."""

    def __init__(self, path: PathInput = EARLY_WARNINGS_CSV_FILE):
        self.path = path
        self.records: List[EarlyWarningRecord] = []
        self.by_domain: Dict[str, List[EarlyWarningRecord]] = {}
        self.batches: Dict[str, List[EarlyWarningRecord]] = {}
        self._lock = threading.RLock()

    def load(self) -> None:
        with self._lock:
            self.records = load_early_warning_records(self.path)
            self.by_domain = {}
            self.batches = {}
            for record in self.records:
                self._index(record)

    def _index(self, record: EarlyWarningRecord) -> None:
        self.by_domain.setdefault(record.domain, []).append(record)
        self.batches.setdefault(record.batch_id, []).append(record)

    def add_records(self, records: Sequence[EarlyWarningRecord]) -> None:
        with self._lock:
            _append_records(self.path, records)
            for record in records:
                self.records.append(record)
                self._index(record)

    def _find_batch(self, profile: EarlyWarningProfile, reg_time) -> Optional[str]:
        if reg_time is None or not reg_time.has_time:
            return None
        best: Optional[tuple[float, str]] = None
        for batch_id, records in self.batches.items():
            if not records or records[0].profile != profile.name:
                continue
            times = [
                parsed
                for record in records
                if (parsed := parse_registration_time(record.reg_date)) is not None
                and parsed.has_time
            ]
            if not times:
                continue
            earliest = min(t.dt for t in times)
            latest = max(t.dt for t in times)
            new_earliest = min(earliest, reg_time.dt)
            new_latest = max(latest, reg_time.dt)
            span = (new_latest - new_earliest).total_seconds()
            if span > profile.batch_window_seconds:
                continue
            distance = min(abs((reg_time.dt - t.dt).total_seconds()) for t in times)
            candidate = (distance, batch_id)
            if best is None or candidate < best:
                best = candidate
        return best[1] if best is not None else None

    def _latest_by_domain(
        self, records: Sequence[EarlyWarningRecord], current: EarlyWarningRecord
    ) -> Dict[str, EarlyWarningRecord]:
        latest = {record.domain: record for record in records}
        latest[current.domain] = current
        return latest

    def _prior_has_level(self, domain: str, level: str) -> bool:
        return any(record.level == level for record in self.by_domain.get(domain, []))

    def _prior_latest_registration(self, domain: str):
        latest = None
        for record in self.by_domain.get(domain, []):
            parsed = parse_registration_time(record.reg_date)
            if parsed is None:
                continue
            if latest is None or parsed.dt > latest.dt:
                latest = parsed
        return latest

    def record_check(
        self,
        data: CandidateData,
        profile: EarlyWarningProfile,
        *,
        possible_alerts: bool,
        now: datetime,
    ) -> Optional[PendingAlert]:
        """Apply the batch rules, append outcome rows, and return an alert if due."""
        with self._lock:
            return self._record_check_locked(
                data, profile, possible_alerts=possible_alerts, now=now
            )

    def _record_check_locked(
        self,
        data: CandidateData,
        profile: EarlyWarningProfile,
        *,
        possible_alerts: bool,
        now: datetime,
    ) -> Optional[PendingAlert]:
        reg_time = parse_registration_time(data.reg_date)
        batch_id = self._find_batch(profile, reg_time)
        if batch_id is None:
            batch_id = uuid.uuid4().hex

        timestamp = now.astimezone(timezone.utc).isoformat()
        candidate = _record_for(
            data, level="LOGGED", profile=profile.name, batch_id=batch_id, timestamp=timestamp
        )
        batch_records = self.batches.get(batch_id, [])
        latest = self._latest_by_domain(batch_records, candidate)

        group_likely = any(record.matched_ips for record in latest.values())
        effective_level = "LIKELY" if group_likely else "POSSIBLE"
        eligible_count = sum(
            1 for record in latest.values() if _possible_conditions_met(record, profile, now)
        )

        current_possible = _possible_conditions_met(candidate, profile, now)
        current_reg = parse_registration_time(data.reg_date)
        prior_reg = self._prior_latest_registration(data.domain)
        is_newer = (
            current_reg is not None
            and prior_reg is not None
            and registration_is_newer(current_reg, prior_reg)
        )

        alert = False
        if effective_level == "LIKELY":
            alert = is_newer or not self._prior_has_level(data.domain, "LIKELY")
        elif current_possible and possible_alerts:
            newly_qualified = not self._prior_has_level(
                data.domain, "POSSIBLE"
            ) and not self._prior_has_level(data.domain, "LIKELY")
            alert = is_newer or (newly_qualified and eligible_count >= profile.min_batch_size)

        if not alert:
            logged = replace(candidate, level="LOGGED")
            self.add_records([logged])
            return None

        alert_records: List[EarlyWarningRecord] = []
        rows_to_add: List[EarlyWarningRecord] = []
        existing_batch_rows = self.batches.get(batch_id, [])
        for domain, existing in sorted(latest.items()):
            source = candidate if domain == data.domain else existing
            alert_record = replace(
                source,
                alert_timestamp=timestamp,
                level=effective_level,
            )
            alert_records.append(alert_record)
            already_recorded = False
            for old in existing_batch_rows:
                if old.domain != domain or old.level != effective_level:
                    continue
                old_reg = parse_registration_time(old.reg_date)
                new_reg = parse_registration_time(alert_record.reg_date)
                if (
                    old_reg is None
                    or new_reg is None
                    or not registration_is_newer(new_reg, old_reg)
                ):
                    already_recorded = True
                    break
            if not already_recorded:
                rows_to_add.append(alert_record)
        self.add_records(rows_to_add)
        return PendingAlert(batch_id=batch_id, level=effective_level, records=alert_records)
