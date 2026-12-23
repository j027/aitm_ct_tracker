"""Registration-date parsing and recorded-date lookup shared by the watcher and expiry checker."""

from __future__ import annotations

import csv
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

from .config import ALERTS_CSV_FILE, EARLY_WARNINGS_CSV_FILE, PathInput
from .utils import get_base_domain

_ISO_DATETIME_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[T ](?P<time>\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<fraction>\d+))?(?P<tz>Z|[+-]\d{2}:?\d{2})?$"
)


@dataclass(frozen=True)
class RegistrationTime:
    """A parsed registration timestamp, retaining whether a time was supplied."""

    raw: str
    dt: datetime
    has_time: bool


def parse_registration_time(raw: str | None) -> Optional[RegistrationTime]:
    """Parse an RDAP/WHOIS registration value.

    RDAP normally supplies a full timestamp; WHOIS and some RDAP servers only
    supply a calendar date. A date-only value is represented at midnight UTC
    for sorting, with ``has_time=False`` so callers do not treat it as a
    precise instant.
    """
    if raw is None:
        return None
    value = raw.strip()
    if not value:
        return None

    has_time = "T" in value or " " in value
    try:
        if has_time:
            match = _ISO_DATETIME_RE.match(value)
            if match is None:
                return None
            fraction = (match.group("fraction") or "")[:6].ljust(6, "0")
            time_part = match.group("time")
            if match.group("fraction") is not None:
                time_part += f".{fraction}"
            tz = match.group("tz") or "+00:00"
            if tz == "Z":
                tz = "+00:00"
            elif ":" not in tz:
                tz = f"{tz[:3]}:{tz[3:]}"
            parsed = datetime.fromisoformat(f"{match.group('date')}T{time_part}{tz}")
            parsed = parsed.astimezone(timezone.utc)
        else:
            parsed = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return RegistrationTime(raw=value, dt=parsed, has_time=has_time)


def registration_is_at_most_days_old(
    registration: RegistrationTime, now: datetime, max_age_days: float
) -> bool:
    """Return whether a registration is within the configured age limit.

    A date-only registration is treated as valid through the end of that UTC
    day; otherwise the omitted time would make an otherwise current domain
    look older than it is.
    """
    cutoff = now - timedelta(days=max_age_days)
    if registration.has_time:
        return registration.dt >= cutoff
    end_of_day = registration.dt + timedelta(days=1)
    return end_of_day >= cutoff


def registration_is_newer(current: RegistrationTime, previous: RegistrationTime) -> bool:
    """Compare dates without inventing precision that either side lacks."""
    if current.has_time and previous.has_time:
        return current.dt > previous.dt
    return current.dt.date() > previous.dt.date()


def registration_fits_batch(
    first: RegistrationTime, second: RegistrationTime, window_seconds: int
) -> bool:
    """Both timestamps must have times and fit within one inclusive span."""
    if not first.has_time or not second.has_time:
        return False
    return abs((first.dt - second.dt).total_seconds()) <= window_seconds


def _earlier(current: RegistrationTime, candidate: RegistrationTime) -> RegistrationTime:
    if candidate.dt < current.dt:
        return candidate
    return current


def load_recorded_registrations(
    alerts_path: PathInput = ALERTS_CSV_FILE,
    warnings_path: PathInput = EARLY_WARNINGS_CSV_FILE,
) -> Dict[str, RegistrationTime]:
    """Return the earliest parseable recorded registration date per domain."""
    recorded: Dict[str, RegistrationTime] = {}
    for path in (alerts_path, warnings_path):
        if not os.path.exists(path):
            continue
        with open(path, "r", newline="") as f:
            for row in csv.DictReader(f):
                domain = (row.get("domain") or "").strip().lower()
                row_path = str(path)
                if not domain:
                    if row.get("reg_date"):
                        raise ValueError(f"{row_path}: row has reg_date but no domain")
                    continue
                parsed = parse_registration_time(row.get("reg_date"))
                if parsed is None:
                    if (row.get("reg_date") or "").strip():
                        raise ValueError(
                            f"{row_path}: invalid reg_date {row.get('reg_date')!r} for {domain}"
                        )
                    continue
                base = get_base_domain(domain)
                existing = recorded.get(base)
                recorded[base] = parsed if existing is None else _earlier(existing, parsed)
    return recorded


def recorded_registration_for(
    domain: str,
    alerts_path: PathInput = ALERTS_CSV_FILE,
    warnings_path: PathInput = EARLY_WARNINGS_CSV_FILE,
) -> Optional[RegistrationTime]:
    """Look up one domain's earliest recorded registration date."""
    return load_recorded_registrations(alerts_path, warnings_path).get(get_base_domain(domain))


def is_reregistered_after_recorded(
    domain: str,
    current_raw: str | None,
    alerts_path: PathInput = ALERTS_CSV_FILE,
    warnings_path: PathInput = EARLY_WARNINGS_CSV_FILE,
) -> bool:
    """True when the current registry date is strictly later than the record."""
    current = parse_registration_time(current_raw)
    if current is None:
        return False
    recorded = recorded_registration_for(domain, alerts_path, warnings_path)
    if recorded is None:
        return False
    return registration_is_newer(current, recorded)
