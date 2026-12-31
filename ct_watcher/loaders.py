"""File loading functions for CT Watcher."""

import csv
import io
import json
import os
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import (
    ALERTS_CSV_FILE,
    KNOWN_DOMAINS_FILE,
    TARGETS_FILE,
    EMAIL_TEMPLATE_FILE,
    DISCORD_EMAIL_TEMPLATE_FILE,
    ATTACKER_IPS_FILE,
    KNOWN_IPS_FILE,
    MAX_CERT_AGE_SECONDS,
    WATCHED_ORG_IDS_FILE,
    NOISE_WORDS_FILE,
    EARLY_WARNING_PROFILES_FILE,
    PathInput,
)
from .console import log
from .models import EarlyWarningProfile, NoiseDictionary
from .utils import normalize_serial

DEFAULT_EMAIL_TEMPLATE = """To the Security Team,

I detected new SSL certificate registrations matching known AitM
phishing patterns that appear to be targeting your organization.

{IDENTIFIER}

IOCs:
{IOCS_LIST}

Context: Likely staging for a credential harvesting campaign. Recommended block on network edge.

Regards"""

_EXACT_NOISE_WORD_RE = re.compile(r"^[0-9a-z]{5,8}$")
_NOISE_PATTERN_RE = re.compile(r"^[a-z]{1,7}#$")


def load_noise_words(filepath: PathInput = NOISE_WORDS_FILE) -> NoiseDictionary:
    """Load the api-<id> false-positive dictionary.

    Expected format: one exact word (5-8 characters) per line, or ``word#``
    to match one or more trailing digits. Blank lines and lines starting
    with ``#`` are ignored. Missing or malformed files raise so a typo
    cannot silently disable noise filtering.
    """
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Noise dictionary not found: {filepath}")

    words: Set[str] = set()
    patterns: List[re.Pattern] = []
    seen: Set[str] = set()

    with open(filepath, "r") as f:
        for line_number, raw_line in enumerate(f, start=1):
            entry = raw_line.strip().lower()
            if not entry or entry.startswith("#"):
                continue
            if entry in seen:
                raise ValueError(f"{filepath}:{line_number}: duplicate entry {entry!r}")
            seen.add(entry)

            if entry.endswith("#"):
                if not _NOISE_PATTERN_RE.fullmatch(entry):
                    raise ValueError(
                        f"{filepath}:{line_number}: invalid pattern {entry!r}; "
                        "expected 1-7 lowercase letters followed by '#'"
                    )
                base = entry[:-1]
                patterns.append(re.compile(rf"^{re.escape(base)}\d+$"))
            else:
                if not _EXACT_NOISE_WORD_RE.fullmatch(entry):
                    raise ValueError(
                        f"{filepath}:{line_number}: invalid word {entry!r}; "
                        "expected 5-8 lowercase letters/digits"
                    )
                words.add(entry)

    if not words and not patterns:
        raise ValueError(f"Noise dictionary is empty: {filepath}")

    log(f"[*] Loaded {len(words)} noise words and {len(patterns)} digit patterns")
    return NoiseDictionary(frozenset(words), tuple(patterns))


def load_known_attacker_domains(filepath: PathInput = KNOWN_DOMAINS_FILE) -> Set[str]:
    """Load known attacker domains from file and un-defang them.

    Expected format: one domain per line, defanged like littlenuggetsco[.]com
    """
    domains = set()
    if not os.path.exists(filepath):
        log(f"[*] No known domains file found at {filepath}")
        return domains

    try:
        with open(filepath, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                # Un-defang: replace [.] with .
                domain = line.replace("[.]", ".").replace("[dot]", ".").lower()
                domains.add(domain)
        log(f"[*] Loaded {len(domains)} known attacker domains")
    except Exception as e:
        log(f"[!] Error loading known domains: {e}")

    return domains


def _normalize_exclude_domains(target_key: str, value: Dict[str, Any]) -> List[str]:
    """Validate and normalize a target's ``exclude_domains`` suffix list."""
    if "exclude_domains" not in value:
        return []

    raw = value["exclude_domains"]
    if not isinstance(raw, list):
        raise ValueError(f"{target_key}: exclude_domains must be a list")

    normalized: List[str] = []
    for entry in raw:
        if not isinstance(entry, str):
            raise ValueError(f"{target_key}: exclude_domains entries must be strings")

        domain = entry.strip().lower().rstrip(".")
        if not domain:
            raise ValueError(f"{target_key}: exclude_domains contains an empty entry")
        if domain.startswith(".") or "*" in domain or "/" in domain or ":" in domain:
            raise ValueError(f"{target_key}: invalid exclude_domains entry {entry!r}")
        if any(c.isspace() for c in domain):
            raise ValueError(f"{target_key}: invalid exclude_domains entry {entry!r}")
        if domain not in normalized:
            normalized.append(domain)

    return normalized


def _validate_keywords(target_key: str, value: Dict[str, Any]) -> Optional[List[str]]:
    """Validate ``keywords`` when present. Returns None when omitted."""
    if "keywords" not in value:
        return None

    keywords = value["keywords"]
    if not isinstance(keywords, list) or not keywords:
        raise ValueError(f"{target_key}: keywords must be a non-empty list")
    if any(not isinstance(k, str) or not k.strip() for k in keywords):
        raise ValueError(f"{target_key}: keywords entries must be non-empty strings")

    return [k.strip() for k in keywords]


def load_target_mapping(
    filepath: PathInput = TARGETS_FILE,
) -> tuple[Dict[str, Dict[str, str]], Dict[str, Dict[str, Any]]]:
    """Load target organization mapping from JSON file.

    Returns (duo_targets, keyword_targets).  Entries without ``"type":
    "keyword"`` are treated as Duo targets (backwards compatible).  Entries
    with ``"type": "keyword"`` are keyword-based targets suitable for
    organizations that may not use Duo, or may only use it for some users.

    Duo format::

        {"hex_id": {"name": "Org Name", "email": "email@example.com",
         "keywords": ["word1"], "exclude_domains": ["example.edu"]}}

    Keyword format::

        {"keyword_id": {"type": "keyword", "name": "Org Name",
         "email": "email@example.com", "keywords": ["word1", "word2"],
         "exclude_domains": ["example.edu"]}}

    ``exclude_domains`` is only valid for targets with keywords. It lists
    domain suffixes whose keyword matches should be ignored.
    """
    duo_targets: Dict[str, Dict[str, str]] = {}
    keyword_targets: Dict[str, Dict[str, Any]] = {}

    if not os.path.exists(filepath):
        log(f"[*] No targets file found at {filepath}")
        return duo_targets, keyword_targets

    try:
        with open(filepath, "r") as f:
            mapping: Dict[str, Dict[str, Any]] = json.load(f)
    except Exception as e:
        log(f"[!] Error loading targets: {e}")
        return duo_targets, keyword_targets

    if not isinstance(mapping, dict):
        raise ValueError(f"{filepath}: targets file must contain a JSON object")

    duo_count = 0
    kw_count = 0
    for key, value in mapping.items():
        if not isinstance(value, dict):
            raise ValueError(f"{key}: target entry must be an object")

        excludes = _normalize_exclude_domains(key, value)
        keywords = _validate_keywords(key, value)

        if value.get("type") == "keyword":
            if keywords is not None:
                value["keywords"] = keywords
            value["exclude_domains"] = excludes
            keyword_targets[key] = value
            kw_count += 1
            continue

        duo_targets[key] = {k: v for k, v in value.items() if k != "type"}
        duo_count += 1

        if keywords:
            kw_key = keywords[0]
            if kw_key not in keyword_targets:
                keyword_targets[kw_key] = {
                    "type": "keyword",
                    "name": value["name"],
                    "email": value.get("email", ""),
                    "keywords": keywords,
                    "exclude_domains": excludes,
                }
        elif excludes:
            raise ValueError(f"{key}: exclude_domains requires keywords")

    log(f"[*] Loaded {duo_count} Duo + {kw_count} keyword targets ({len(mapping)} total)")

    return duo_targets, keyword_targets


def load_email_template(filepath: PathInput = EMAIL_TEMPLATE_FILE) -> str:
    """Load email body template from file. Returns default template if file not found."""
    if not os.path.exists(filepath):
        log(f"[*] No email template found at {filepath}, using default")
        return DEFAULT_EMAIL_TEMPLATE

    try:
        with open(filepath, "r") as f:
            return f.read()
    except Exception as e:
        log(f"[!] Error loading email template: {e}, using default")
        return DEFAULT_EMAIL_TEMPLATE


def load_discord_email_template(
    filepath: PathInput = DISCORD_EMAIL_TEMPLATE_FILE,
) -> Optional[str]:
    """Load the optional Discord mailto template.

    Returns None when the override is unavailable so callers use the standard
    email template. A file that exists but is empty is treated as an intentional
    empty template and returned as ``""`` instead of falling back.
    """
    if not os.path.exists(filepath):
        log(f"[*] No Discord email template found at {filepath}, using standard template")
        return None

    try:
        with open(filepath, "r") as f:
            return f.read()
    except Exception as e:
        log(f"[!] Error loading Discord email template: {e}, using standard template")
        return None


def load_attacker_ips(filepath: PathInput = ATTACKER_IPS_FILE) -> Dict[str, Any]:
    """Load attacker IPs from JSON file."""
    default_structure = {"ips": {}, "last_updated": None}

    if not os.path.exists(filepath):
        return default_structure

    try:
        with open(filepath, "r") as f:
            data = json.load(f)
        # Ensure the expected structure exists
        if "ips" not in data:
            data["ips"] = {}
        if "last_updated" not in data:
            data["last_updated"] = None
        log(f"[*] Loaded {len(data.get('ips', {}))} tracked attacker IPs")
        return data
    except Exception as e:
        log(f"[!] Error loading attacker IPs: {e}")
        return default_structure


def load_known_attacker_ips(filepath: PathInput = KNOWN_IPS_FILE) -> Set[str]:
    """Load manually curated confirmed attacker IPs from file.

    Expected format: one IP per line, comments allowed with '#'.
    """
    known_ips: Set[str] = set()
    if not os.path.exists(filepath):
        log(f"[*] No known attacker IP file found at {filepath}")
        return known_ips

    invalid_count = 0
    try:
        with open(filepath, "r") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue

                try:
                    ip = ipaddress.ip_address(line)
                    known_ips.add(str(ip))
                except ValueError:
                    invalid_count += 1

        log(f"[*] Loaded {len(known_ips)} confirmed attacker IPs")
        if invalid_count:
            log(f"[~] Skipped {invalid_count} invalid IP entries in {filepath}")
    except Exception as e:
        log(f"[!] Error loading known attacker IPs: {e}")

    return known_ips


def load_watched_org_ids(filepath: PathInput = WATCHED_ORG_IDS_FILE) -> Set[str]:
    """Load watched organization identifiers from file.

    Expected format: one target ID per line (a Duo ID or keyword target ID
    from targets.json). Lines starting with '#' and blank lines are ignored.
    Watched IDs resolve to organization identity at check time, so Duo and
    keyword identifiers for the same target match interchangeably.
    """
    watched: Set[str] = set()
    if not os.path.exists(filepath):
        return watched

    try:
        with open(filepath, "r") as f:
            for raw_line in f:
                line = raw_line.strip().lower()
                if not line or line.startswith("#"):
                    continue
                watched.add(line)
        if watched:
            log(f"[*] Loaded {len(watched)} watched org IDs")
    except Exception as e:
        log(f"[!] Error loading watched org IDs: {e}")

    return watched


_TAIL_CHUNK_BYTES = 64 * 1024
_RECORD_START_RE = re.compile(rb"^\d{4}-\d{2}-\d{2}T", re.MULTILINE)


def _parse_alert_timestamp(value: str, filepath: PathInput) -> datetime:
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError as e:
        raise ValueError(f"{filepath}: invalid alert_timestamp {value!r}") from e
    if timestamp.tzinfo is None:
        raise ValueError(f"{filepath}: alert_timestamp is missing timezone: {value!r}")
    return timestamp


def _read_recent_alert_rows(filepath: PathInput, cutoff: datetime) -> List[Dict[str, str]]:
    """Read rows at the end of alerts.csv back to ``cutoff``.

    The file is append-only in chronological order, so scanning backwards
    stops as soon as a row older than ``cutoff`` is encountered instead of
    parsing the whole history.
    """
    with open(filepath, "rb") as f:
        header_line = f.readline()
        if not header_line.strip():
            return []
        header = next(csv.reader([header_line.decode("utf-8").rstrip("\r\n")]))
        missing = {"alert_timestamp", "serial_number"} - set(header)
        if missing:
            raise ValueError(f"{filepath}: alerts CSV header is missing columns: {sorted(missing)}")

        header_end = f.tell()
        f.seek(0, os.SEEK_END)
        file_size = f.tell()
        chunk_size = _TAIL_CHUNK_BYTES

        while True:
            start = max(header_end, file_size - chunk_size)
            f.seek(start)
            raw = f.read()
            if start > header_end:
                match = _RECORD_START_RE.search(raw)
                if match is None:
                    chunk_size *= 2
                    continue
                raw = raw[match.start() :]
            text = header_line.decode("utf-8") + raw.decode("utf-8")
            rows = list(csv.DictReader(io.StringIO(text), restval=""))
            if start == header_end or not rows:
                break
            first_timestamp = _parse_alert_timestamp(rows[0]["alert_timestamp"], filepath)
            if first_timestamp < cutoff:
                break
            chunk_size *= 2

    recent_rows = []
    for row in rows:
        timestamp = _parse_alert_timestamp(row.get("alert_timestamp") or "", filepath)
        if timestamp >= cutoff:
            recent_rows.append(row)
    return recent_rows


def load_recent_alerted_certificates(
    filepath: PathInput = ALERTS_CSV_FILE,
    max_age_seconds: int = MAX_CERT_AGE_SECONDS,
) -> Tuple[Set[str], Set[str]]:
    """Load recently alerted certificate identities from alerts.csv.

    Returns ``(cert_ids, serials)`` where ``cert_ids`` are ``issuer|serial``
    identities for rows that logged an issuer, and ``serials`` contains every
    recent normalized serial (covering legacy rows written before the issuer
    column existed).
    """
    if not os.path.exists(filepath):
        return set(), set()

    cutoff = datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)
    rows = _read_recent_alert_rows(filepath, cutoff)

    cert_ids: Set[str] = set()
    serials: Set[str] = set()
    for row in rows:
        serial = normalize_serial(row.get("serial_number") or "")
        if not serial:
            raise ValueError(f"{filepath}: alert row is missing serial_number")
        serials.add(serial)
        issuer = (row.get("issuer") or "").strip()
        if issuer:
            cert_ids.add(f"{issuer}|{serial}")

    if serials:
        log(f"[*] Loaded {len(serials)} recent alerted serials from {filepath}")
    return cert_ids, serials


def _require_number(profile_name: str, key: str, value: Any, *, integer: bool) -> float:
    if isinstance(value, bool):
        raise ValueError(f"early warning profile {profile_name!r}: {key} must be a number")
    if integer:
        if not isinstance(value, int):
            raise ValueError(f"early warning profile {profile_name!r}: {key} must be an integer")
    elif not isinstance(value, (int, float)):
        raise ValueError(f"early warning profile {profile_name!r}: {key} must be a number")
    return value


def load_early_warning_profiles(
    filepath: PathInput = EARLY_WARNING_PROFILES_FILE,
) -> Dict[str, EarlyWarningProfile]:
    """Load and strictly validate the early-warning profile configuration.

    A missing file disables the feature. Invalid profiles raise ``ValueError``.
    """
    if not os.path.exists(filepath):
        return {}

    with open(filepath, "r") as f:
        raw = json.load(f)

    if not isinstance(raw, dict):
        raise ValueError(f"{filepath}: expected a JSON object of profiles")

    required = {
        "nameservers",
        "max_age_days",
        "batch_window_seconds",
        "min_batch_size",
    }
    allowed = required | {"registrars"}
    profiles: Dict[str, EarlyWarningProfile] = {}

    for name, body in raw.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{filepath}: profile names must be non-empty strings")
        if not isinstance(body, dict):
            raise ValueError(f"early warning profile {name!r}: expected an object")
        unknown = set(body) - allowed
        if unknown:
            raise ValueError(
                f"early warning profile {name!r}: unknown key(s) {', '.join(sorted(unknown))}"
            )
        missing = required - set(body)
        if missing:
            raise ValueError(
                f"early warning profile {name!r}: missing key(s) {', '.join(sorted(missing))}"
            )

        nameservers_raw = body["nameservers"]
        if not isinstance(nameservers_raw, list) or not nameservers_raw:
            raise ValueError(
                f"early warning profile {name!r}: nameservers must be a non-empty list"
            )
        nameservers: Set[str] = set()
        for value in nameservers_raw:
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"early warning profile {name!r}: nameservers must contain strings"
                )
            normalized = value.strip().lower().rstrip(".")
            if normalized in nameservers:
                raise ValueError(
                    f"early warning profile {name!r}: duplicate nameserver {normalized!r}"
                )
            nameservers.add(normalized)

        max_age_days = _require_number(name, "max_age_days", body["max_age_days"], integer=False)
        if max_age_days < 0:
            raise ValueError(f"early warning profile {name!r}: max_age_days must be non-negative")

        window = _require_number(
            name, "batch_window_seconds", body["batch_window_seconds"], integer=True
        )
        if window <= 0:
            raise ValueError(
                f"early warning profile {name!r}: batch_window_seconds must be positive"
            )

        min_batch = _require_number(name, "min_batch_size", body["min_batch_size"], integer=True)
        if min_batch < 1:
            raise ValueError(f"early warning profile {name!r}: min_batch_size must be at least 1")

        registrars: Optional[Tuple[str, ...]] = None
        if "registrars" in body:
            registrars_raw = body["registrars"]
            if not isinstance(registrars_raw, list) or not registrars_raw:
                raise ValueError(
                    f"early warning profile {name!r}: registrars must be a non-empty list"
                )
            normalized_registrars = []
            for value in registrars_raw:
                if not isinstance(value, str) or not value.strip():
                    raise ValueError(
                        f"early warning profile {name!r}: registrars must contain strings"
                    )
                normalized_registrars.append(value.strip().lower())
            registrars = tuple(normalized_registrars)

        profiles[name] = EarlyWarningProfile(
            name=name,
            nameservers=frozenset(nameservers),
            max_age_days=float(max_age_days),
            batch_window_seconds=window,
            min_batch_size=min_batch,
            registrars=registrars,
        )

    return profiles
